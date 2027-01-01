//! When a folder syncs: triggers, no overlapping passes, backoff, shutdown (docs/client.md,
//! "Sync loop" and "Offline and errors").
//!
//! [`run_folder`] drives one folder. It knows nothing about the engine: a [`Pass`] runs one
//! sync and says how it went, so the scheduling is tested with a fake pass and paused time.
//!
//! - A pass runs at start, on every [`Trigger`], and on a timer (every
//!   [`PERIODIC`], every [`PERIODIC_OFFLINE`] while the event socket is down).
//! - Passes never overlap: triggers that arrive during a pass wait in the channel and cause
//!   exactly one more pass.
//! - A failed pass is retried after a backoff from [`BACKOFF_MIN`] doubling up to
//!   [`BACKOFF_MAX`], with jitter; a success resets it. While backing off, watcher and
//!   remote triggers only mark the folder dirty; `oxidrive sync` and a reconnect of the
//!   event socket try at once.
//! - The mass-delete brake is never lifted here: only [`Trigger::Manual`] with
//!   `allow_mass_delete` passes it on, for that one pass.
//! - On stop, a running pass gets [`SHUTDOWN_GRACE`] to finish, then it is dropped.
//! - Storage full ([`PassOutcome::Full`], docs/storage-usage.md section 5): not a failure, so no
//!   backoff and no retry storm; the engine keeps the uploads queued. They are let through
//!   again ([`Pass::resume_uploads`]) on [`Trigger::StorageFreed`] or after [`FULL_RECHECK`]
//!   in case an event was missed; a still-full server then costs one refused request.
//! - Halted ([`PassOutcome::Halted`], DR-136): the server serves a different chain than another
//!   trusted device signed. Not a failure either (no backoff): the engine refuses to sync until
//!   the user resumes, the periodic passes keep the status current. Warned once per episode.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxisoft_drive_proto::{Name, NodeId};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep_until, timeout};

use crate::ipc::{FolderState, FullStorage, HaltAlarm};

/// Time between passes when nothing happens.
pub const PERIODIC: Duration = Duration::from_mins(10);
/// Time between passes while the event socket is down (remote changes go unnoticed).
pub const PERIODIC_OFFLINE: Duration = Duration::from_mins(1);
/// First retry delay after a failed pass.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Longest retry delay.
pub const BACKOFF_MAX: Duration = Duration::from_mins(5);
/// How long a running pass may take to finish after a stop.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
/// While storage is full, how long until uploads are tried again without a `Storage` event.
pub const FULL_RECHECK: Duration = Duration::from_mins(10);

/// How one pass ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassOutcome {
    /// The folder is in sync.
    Synced,
    /// The mass-delete brake stopped the pass.
    MassDeleteBlocked {
        /// How many files the pass would have deleted.
        deletes: u64,
    },
    /// The pass failed (offline, server error, disk error).
    Failed(String),
    /// Everything synced except file content: storage is full, those uploads wait.
    Full {
        /// Which storage is full.
        storage: FullStorage,
    },
    /// The collection is halted: the server forked or withholds (DR-136).
    Halted(HaltAlarm),
}

/// One sync of one folder.
pub trait Pass: Send {
    /// Runs one pass; `allow_mass_delete` lifts the brake for this pass only.
    fn run(&mut self, allow_mass_delete: bool) -> impl Future<Output = PassOutcome> + Send;

    /// Lets the next pass try uploading file content again after [`PassOutcome::Full`].
    fn resume_uploads(&mut self) {}

    /// When another trusted device last confirmed this folder's head, in seconds since the
    /// Unix epoch (DR-136 freshness), as of the last pass.
    fn confirmed(&self) -> Option<u64> {
        None
    }

    /// The folder's collection as of the last pass, without keys or chunk lists (DR-125:
    /// what `oxidrive ls` and `oxidrive pin` answer from); `None` before the engine is open.
    fn listing(&self) -> Option<Arc<oxisoft_drive_core::RemoteState>> {
        None
    }

    /// Writes the content of file `node` (last synced version) to the new file `target`
    /// without touching the synced folder (DR-125: `oxidrive get`); the number of bytes
    /// written, or why not, for the user.
    fn export(
        &mut self,
        node: NodeId,
        target: PathBuf,
    ) -> impl Future<Output = Result<u64, String>> + Send {
        let _ = (node, target);
        async { Err("this folder can't export files".to_owned()) }
    }

    /// Adds the local file `source` to the collection as the new file `name` in folder
    /// `parent` (`None`: the root) without touching the synced folder (DR-125: `oxidrive
    /// put`); the number of bytes read, or why not, for the user.
    fn import(
        &mut self,
        parent: Option<NodeId>,
        name: Name,
        source: PathBuf,
    ) -> impl Future<Output = Result<u64, String>> + Send {
        let _ = (parent, name, source);
        async { Err("this folder can't import files".to_owned()) }
    }
}

/// One transfer a folder's task runs between passes, never during one.
#[derive(Debug)]
pub enum Transfer {
    /// [`Pass::export`] (`oxidrive get`).
    Export {
        /// The file.
        node: NodeId,
        /// The new local file to write.
        target: PathBuf,
        /// Gets the result.
        reply: oneshot::Sender<Result<u64, String>>,
    },
    /// [`Pass::import`] (`oxidrive put`).
    Import {
        /// The folder to add the file to (`None`: the root).
        parent: Option<NodeId>,
        /// The new file's name.
        name: Name,
        /// The local file to read.
        source: PathBuf,
        /// Gets the result.
        reply: oneshot::Sender<Result<u64, String>>,
    },
}

/// Why a folder should sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The folder watcher saw local changes.
    Local,
    /// The event socket reported a remote change for this collection.
    Remote,
    /// The event socket (re)connected: events may have been missed.
    Connected,
    /// The event socket went down: poll more often until it is back.
    Disconnected,
    /// The event socket reported storage under 100 %: paused uploads may go again.
    StorageFreed,
    /// `oxidrive sync`.
    Manual {
        /// Lift the mass-delete brake for this pass.
        allow_mass_delete: bool,
    },
}

/// What `oxidrive status` shows for a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderView {
    /// What the folder is doing.
    pub state: FolderState,
    /// When the last pass succeeded, in seconds since the Unix epoch.
    pub last_sync: Option<u64>,
    /// When another trusted device last confirmed the head, in seconds since the Unix epoch.
    pub confirmed: Option<u64>,
    /// The collection as of the last pass, without keys or chunk lists ([`Pass::listing`]).
    pub listing: Option<Arc<oxisoft_drive_core::RemoteState>>,
}

impl Default for FolderView {
    fn default() -> Self {
        Self {
            state: FolderState::Idle,
            last_sync: None,
            confirmed: None,
            listing: None,
        }
    }
}

/// Spreads retries of many devices apart: maps a delay to one between half and all of it.
pub type Jitter = Box<dyn FnMut(Duration) -> Duration + Send>;

/// Jitter from the standard library's per-process random hash keys (no extra dependency;
/// the spread only has to differ between devices and tries, not be unpredictable).
pub fn std_jitter() -> Jitter {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    let keys = RandomState::new();
    let mut counter = 0_u64;
    Box::new(move |delay| {
        counter = counter.wrapping_add(1);
        let draw = keys.hash_one(counter);
        // 0.5 ..= 1.0 of the delay, in thousandths.
        let thousandths = 500 + u32::try_from(draw % 501).unwrap_or(500);
        delay * thousandths / 1000
    })
}

/// The next backoff delay after `current` (doubling, capped).
#[must_use]
pub fn next_backoff(current: Option<Duration>) -> Duration {
    current.map_or(BACKOFF_MIN, |d| (d * 2).min(BACKOFF_MAX))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What the loop is waiting for next.
struct Plan {
    /// A trigger arrived that still needs a pass.
    dirty: bool,
    /// Lift the brake on the next pass.
    allow_mass_delete: bool,
    /// The current backoff after failures.
    backoff: Option<Duration>,
    /// No pass before this moment (set while backing off).
    retry_at: Option<Instant>,
    /// The event socket is connected.
    online: bool,
    /// When the periodic pass is due.
    periodic_at: Instant,
    /// Set while storage is full (the engine holds the content uploads).
    full: Option<FullPause>,
}

/// Storage is full: when the held uploads may try again.
struct FullPause {
    /// A `Storage` event under 100 arrived: let them through on the next pass.
    resume_now: bool,
    /// Without an event, let them through on the first pass from this moment.
    recheck_at: Instant,
}

impl Plan {
    fn period(&self) -> Duration {
        if self.online {
            PERIODIC
        } else {
            PERIODIC_OFFLINE
        }
    }

    fn apply(&mut self, trigger: Trigger) {
        match trigger {
            Trigger::Local | Trigger::Remote => self.dirty = true,
            Trigger::Connected => {
                self.online = true;
                self.dirty = true;
                self.retry_at = None;
            }
            Trigger::Disconnected => {
                self.online = false;
                self.periodic_at = self.periodic_at.min(Instant::now() + PERIODIC_OFFLINE);
            }
            Trigger::StorageFreed => {
                if let Some(full) = &mut self.full {
                    full.resume_now = true;
                    self.dirty = true;
                }
            }
            Trigger::Manual { allow_mass_delete } => {
                self.dirty = true;
                self.retry_at = None;
                self.allow_mass_delete |= allow_mass_delete;
            }
        }
    }

    /// The moment the next pass may run, if one is wanted.
    fn next_pass(&self) -> Instant {
        let wanted = if self.dirty {
            Instant::now()
        } else {
            self.full
                .as_ref()
                .map_or(self.periodic_at, |f| f.recheck_at.min(self.periodic_at))
        };
        self.retry_at.map_or(wanted, |retry| wanted.max(retry))
    }
}

/// Drives one folder until `stop` turns true (or its sender is dropped). Once every
/// trigger sender is gone the timer alone keeps the folder in sync.
///
/// The event socket is assumed down at start (the caller sends [`Trigger::Connected`]
/// once it connects), so the timer polls every [`PERIODIC_OFFLINE`] until then.
pub async fn run_folder<P: Pass>(
    mut pass: P,
    mut triggers: mpsc::Receiver<Trigger>,
    mut transfers: mpsc::Receiver<Transfer>,
    view: watch::Sender<FolderView>,
    mut stop: watch::Receiver<bool>,
    mut jitter: Jitter,
) {
    let mut plan = Plan {
        dirty: true,
        allow_mass_delete: false,
        backoff: None,
        retry_at: None,
        online: false,
        periodic_at: Instant::now() + PERIODIC_OFFLINE,
        full: None,
    };
    let mut triggers_open = true;
    let mut transfers_open = true;
    loop {
        if *stop.borrow() {
            return;
        }
        // Wait for the next pass, a trigger or the stop.
        let due = plan.next_pass();
        if due > Instant::now() {
            tokio::select! {
                () = sleep_until(due) => plan.dirty = true,
                trigger = triggers.recv(), if triggers_open => {
                    match trigger {
                        Some(trigger) => plan.apply(trigger),
                        None => triggers_open = false,
                    }
                    continue;
                }
                transfer = transfers.recv(), if transfers_open => {
                    let Some(transfer) = transfer else {
                        transfers_open = false;
                        continue;
                    };
                    // Between passes only: the engine is never shared. A stop drops the
                    // transfer (an export's temporary file goes with it; an import commits
                    // all or nothing).
                    let import = matches!(transfer, Transfer::Import { .. });
                    let (mut run, reply): (TransferRun<'_>, _) = match transfer {
                        Transfer::Export { node, target, reply } => {
                            (Box::pin(pass.export(node, target)), reply)
                        }
                        Transfer::Import { parent, name, source, reply } => {
                            (Box::pin(pass.import(parent, name, source)), reply)
                        }
                    };
                    let result = tokio::select! {
                        result = &mut run => result,
                        _ = stop.changed() => return,
                    };
                    drop(run);
                    if import && result.is_ok() {
                        // The synced folder gets the new file on the next pass, right away.
                        plan.dirty = true;
                    }
                    let _ = reply.send(result);
                    publish(&pass, &view);
                    continue;
                }
                changed = stop.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    continue;
                }
            }
        }

        // Space came back (event) or the re-check is due: let the uploads try again.
        if let Some(full) = &mut plan.full {
            let now = Instant::now();
            if full.resume_now || full.recheck_at <= now {
                full.resume_now = false;
                full.recheck_at = now + FULL_RECHECK;
                pass.resume_uploads();
            }
        }

        // Run one pass; triggers arriving meanwhile stay queued.
        let allow = std::mem::take(&mut plan.allow_mass_delete);
        plan.dirty = false;
        view.send_modify(|v| v.state = FolderState::Syncing);
        let outcome = {
            let run = pass.run(allow);
            tokio::pin!(run);
            tokio::select! {
                outcome = &mut run => outcome,
                _ = stop.changed() => {
                    let _ = timeout(SHUTDOWN_GRACE, run).await;
                    return;
                }
            }
        };
        record(&mut plan, outcome, &view, &mut jitter);
        publish(&pass, &view);
        // Collect what came in during the pass: one more pass covers all of it.
        while let Ok(trigger) = triggers.try_recv() {
            plan.apply(trigger);
        }
    }
}

/// A running transfer: export and import are different futures.
type TransferRun<'a> = std::pin::Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;

/// Shows the pass's confirmed time and listing in the folder view (only a change wakes the
/// watchers).
fn publish<P: Pass>(pass: &P, view: &watch::Sender<FolderView>) {
    let confirmed = pass.confirmed();
    let listing = pass.listing();
    view.send_if_modified(|v| {
        let changed = v.confirmed != confirmed
            || match (&v.listing, &listing) {
                (Some(old), Some(new)) => !Arc::ptr_eq(old, new),
                (None, None) => false,
                _ => true,
            };
        v.confirmed = confirmed;
        v.listing = listing;
        changed
    });
}

/// Updates the plan and the folder view after one pass.
fn record(
    plan: &mut Plan,
    outcome: PassOutcome,
    view: &watch::Sender<FolderView>,
    jitter: &mut Jitter,
) {
    let now = Instant::now();
    plan.periodic_at = now + plan.period();
    match outcome {
        PassOutcome::Synced => {
            plan.backoff = None;
            plan.retry_at = None;
            if plan.full.take().is_some() {
                tracing::info!("storage has space again: uploads resumed");
            }
            view.send_modify(|v| {
                v.state = FolderState::Idle;
                v.last_sync = Some(now_secs());
            });
        }
        PassOutcome::MassDeleteBlocked { deletes } => {
            // Not an error to retry: it waits for the user (or a change that undoes it).
            plan.backoff = None;
            plan.retry_at = None;
            view.send_modify(|v| v.state = FolderState::BlockedMassDelete { deletes });
        }
        PassOutcome::Full { storage } => {
            // Not an error to retry: the engine holds the uploads until space comes back.
            plan.backoff = None;
            plan.retry_at = None;
            if plan.full.is_none() {
                plan.full = Some(FullPause {
                    resume_now: false,
                    recheck_at: now + FULL_RECHECK,
                });
                // Once per episode: the hook for the desktop notifier.
                match storage {
                    FullStorage::Account => tracing::warn!(
                        "storage quota full: uploads paused, everything else keeps syncing"
                    ),
                    FullStorage::Server => tracing::warn!(
                        "server disk full: uploads paused, everything else keeps syncing"
                    ),
                }
            }
            view.send_modify(|v| {
                v.state = FolderState::Full { storage };
                v.last_sync = Some(now_secs());
            });
        }
        PassOutcome::Halted(alarm) => {
            // Not an error to retry: only the user can resume a halted collection.
            plan.backoff = None;
            plan.retry_at = None;
            let first = !matches!(view.borrow().state, FolderState::Halted { .. });
            if first {
                // Once per episode: the hook for the desktop notifier.
                tracing::error!(
                    ?alarm,
                    "sync halted: the server serves a different chain than another device signed"
                );
            }
            view.send_modify(|v| v.state = FolderState::Halted { alarm });
        }
        PassOutcome::Failed(error) => {
            let backoff = next_backoff(plan.backoff);
            plan.backoff = Some(backoff);
            let delay = jitter(backoff);
            plan.retry_at = Some(now + delay);
            plan.dirty = true;
            tracing::warn!("sync failed, retrying in {} s: {error}", delay.as_secs());
            view.send_modify(|v| {
                v.state = FolderState::Retrying {
                    in_secs: delay.as_secs(),
                    error,
                };
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A pass that records its calls and answers from a script (then `Synced`).
    #[derive(Clone, Default)]
    struct Fake {
        calls: Arc<Mutex<Vec<(Instant, bool)>>>,
        script: Arc<Mutex<VecDeque<PassOutcome>>>,
        took: Duration,
        resumes: Arc<Mutex<Vec<Instant>>>,
    }

    impl Fake {
        fn scripted(outcomes: impl IntoIterator<Item = PassOutcome>) -> Self {
            Self {
                script: Arc::new(Mutex::new(outcomes.into_iter().collect())),
                ..Self::default()
            }
        }

        fn calls(&self) -> Vec<(Instant, bool)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Pass for Fake {
        async fn run(&mut self, allow: bool) -> PassOutcome {
            self.calls.lock().unwrap().push((Instant::now(), allow));
            tokio::time::sleep(self.took).await;
            self.script
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(PassOutcome::Synced)
        }

        fn resume_uploads(&mut self) {
            self.resumes.lock().unwrap().push(Instant::now());
        }

        fn confirmed(&self) -> Option<u64> {
            Some(u64::try_from(self.calls.lock().unwrap().len()).unwrap())
        }
    }

    struct Rig {
        triggers: mpsc::Sender<Trigger>,
        view: watch::Receiver<FolderView>,
        stop: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
        start: Instant,
    }

    fn rig(fake: &Fake) -> Rig {
        let (triggers, rx) = mpsc::channel(16);
        let (view_tx, view) = watch::channel(FolderView::default());
        let (stop, stop_rx) = watch::channel(false);
        let start = Instant::now();
        // No exports here: the closed channel must not disturb the scheduling.
        let (_, transfers_rx) = mpsc::channel(1);
        let task = tokio::spawn(run_folder(
            fake.clone(),
            rx,
            transfers_rx,
            view_tx,
            stop_rx,
            Box::new(|d| d),
        ));
        Rig {
            triggers,
            view,
            stop,
            task,
            start,
        }
    }

    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn backoff_doubles_up_to_the_cap() {
        let mut delay = None;
        let mut seen = Vec::new();
        for _ in 0..12 {
            let next = next_backoff(delay);
            seen.push(next.as_secs());
            delay = Some(next);
        }
        assert_eq!(seen, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300]);
    }

    #[test]
    fn jitter_stays_between_half_and_all() {
        let mut jitter = std_jitter();
        let base = Duration::from_secs(100);
        let draws: Vec<Duration> = (0..200).map(|_| jitter(base)).collect();
        assert!(draws.iter().all(|d| *d >= base / 2 && *d <= base));
        // It does spread.
        assert!(draws.iter().any(|d| *d != draws[0]));
    }

    #[tokio::test(start_paused = true)]
    async fn syncs_at_start_then_on_triggers() {
        let fake = Fake::default();
        let rig = rig(&fake);
        settle().await;
        assert_eq!(fake.calls().len(), 1);
        assert_eq!(rig.view.borrow().state, FolderState::Idle);
        assert!(rig.view.borrow().last_sync.is_some());

        rig.triggers.send(Trigger::Local).await.unwrap();
        settle().await;
        rig.triggers.send(Trigger::Remote).await.unwrap();
        settle().await;
        assert_eq!(fake.calls().len(), 3);
        rig.stop.send(true).unwrap();
        rig.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn triggers_during_a_pass_cause_one_more_pass() {
        let fake = Fake {
            took: Duration::from_secs(5),
            ..Fake::default()
        };
        let rig = rig(&fake);
        settle().await;
        // The first pass is running: three triggers queue up.
        for _ in 0..3 {
            rig.triggers.send(Trigger::Local).await.unwrap();
        }
        assert_eq!(rig.view.borrow().state, FolderState::Syncing);
        tokio::time::sleep(Duration::from_secs(30)).await;
        let calls = fake.calls();
        assert_eq!(calls.len(), 2, "one extra pass, not three");
        // No overlap: the second pass starts after the first one ended.
        assert!(calls[1].0 >= calls[0].0 + Duration::from_secs(5));
        rig.stop.send(true).unwrap();
        rig.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_halt_waits_for_the_user_without_backoff_and_shows_freshness() {
        // DR-136: a halted collection isn't retried with backoff; the periodic pass keeps
        // the status current, and the view carries the pass's freshness.
        let alarm = HaltAlarm::Withheld {
            device: "ab".into(),
            seq: 4,
            ours: Some(2),
        };
        let halted = || PassOutcome::Halted(alarm.clone());
        let fake = Fake::scripted([halted(), halted(), halted()]);
        let rig = rig(&fake);
        settle().await;
        assert_eq!(
            rig.view.borrow().state,
            FolderState::Halted {
                alarm: alarm.clone()
            }
        );
        assert_eq!(rig.view.borrow().confirmed, Some(1));
        assert_eq!(rig.view.borrow().last_sync, None, "a halt is no sync");
        tokio::time::sleep(Duration::from_secs(50)).await;
        assert_eq!(fake.calls().len(), 1, "no backoff retries while halted");
        tokio::time::sleep(PERIODIC_OFFLINE).await;
        assert_eq!(fake.calls().len(), 2, "the periodic pass still runs");
        assert_eq!(rig.view.borrow().confirmed, Some(2));
        rig.stop.send(true).unwrap();
        rig.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn full_storage_pauses_without_backoff_and_resumes() {
        let full = || PassOutcome::Full {
            storage: FullStorage::Server,
        };
        let fake = Fake::scripted([full(), full(), full(), PassOutcome::Synced]);
        let rig = rig(&fake);
        let offsets = |times: Vec<Instant>| -> Vec<u64> {
            times.iter().map(|at| (*at - rig.start).as_secs()).collect()
        };
        settle().await;
        let paused = FolderState::Full {
            storage: FullStorage::Server,
        };
        assert_eq!(rig.view.borrow().state, paused);
        assert!(rig.view.borrow().last_sync.is_some(), "the rest synced");
        rig.triggers.send(Trigger::Connected).await.unwrap();
        settle().await;
        // No backoff retries while full: nothing more until something happens.
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(fake.calls().len(), 2);
        assert!(fake.resumes.lock().unwrap().is_empty());

        // A Storage event under 100: uploads are let through before the next pass (still full).
        rig.triggers.send(Trigger::StorageFreed).await.unwrap();
        settle().await;
        assert_eq!(fake.calls().len(), 3);
        assert_eq!(offsets(fake.resumes.lock().unwrap().clone()), [30]);
        assert_eq!(rig.view.borrow().state, paused);

        // No event: the re-check lets them through after FULL_RECHECK; now there is space.
        tokio::time::sleep(FULL_RECHECK + Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(offsets(fake.resumes.lock().unwrap().clone()), [30, 630]);
        assert_eq!(fake.calls().len(), 4);
        assert_eq!(rig.view.borrow().state, FolderState::Idle);

        // Not full any more: a Storage event costs no pass.
        rig.triggers.send(Trigger::StorageFreed).await.unwrap();
        settle().await;
        assert_eq!(fake.calls().len(), 4);
        assert_eq!(fake.resumes.lock().unwrap().len(), 2);
        rig.stop.send(true).unwrap();
        rig.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn failures_back_off_and_success_resets() {
        let fail = || PassOutcome::Failed("offline".into());
        let fake = Fake::scripted([fail(), fail(), fail(), PassOutcome::Synced, fail()]);
        let rig = rig(&fake);
        settle().await;
        assert_eq!(
            rig.view.borrow().state,
            FolderState::Retrying {
                in_secs: 1,
                error: "offline".into()
            }
        );
        // Watcher changes while backing off wait for the retry.
        rig.triggers.send(Trigger::Local).await.unwrap();
        settle().await;
        assert_eq!(fake.calls().len(), 1);

        tokio::time::sleep(Duration::from_secs(10)).await;
        let offsets: Vec<u64> = fake
            .calls()
            .iter()
            .map(|(at, _)| (*at - rig.start).as_secs())
            .collect();
        // Fail at 0, retry after 1 s, then 2 s, then 4 s: success at 7.
        assert_eq!(offsets, [0, 1, 3, 7]);
        assert_eq!(rig.view.borrow().state, FolderState::Idle);

        // The next failure starts again at 1 s.
        rig.triggers.send(Trigger::Local).await.unwrap();
        settle().await;
        assert_eq!(
            rig.view.borrow().state,
            FolderState::Retrying {
                in_secs: 1,
                error: "offline".into()
            }
        );
        rig.stop.send(true).unwrap();
        rig.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn manual_sync_and_reconnect_skip_the_backoff() {
        let fail = || PassOutcome::Failed("offline".into());
        let fake = Fake::scripted([fail(), fail(), fail(), fail(), fail(), fail()]);
        let rig = rig(&fake);
        // Let the backoff grow to 8 s.
        tokio::time::sleep(Duration::from_millis(7_500)).await;
        assert_eq!(fake.calls().len(), 4);
        rig.triggers
            .send(Trigger::Manual {
                allow_mass_delete: false,
            })
            .await
            .unwrap();
        settle().await;
        assert_eq!(fake.calls().len(), 5);
        rig.triggers.send(Trigger::Connected).await.unwrap();
        settle().await;
        assert_eq!(fake.calls().len(), 6);
        rig.stop.send(true).unwrap();
        rig.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_brake_waits_for_the_user() {
        let fake = Fake::scripted([
            PassOutcome::MassDeleteBlocked { deletes: 40 },
            PassOutcome::MassDeleteBlocked { deletes: 40 },
        ]);
        let rig = rig(&fake);
        settle().await;
        assert_eq!(
            rig.view.borrow().state,
            FolderState::BlockedMassDelete { deletes: 40 }
        );
        // No automatic retry soon after (only the periodic pass, which keeps the brake on).
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(fake.calls().len(), 1);
        // A plain sync keeps the brake; only --allow-mass-delete lifts it, for one pass.
        rig.triggers
            .send(Trigger::Manual {
                allow_mass_delete: false,
            })
            .await
            .unwrap();
        settle().await;
        rig.triggers
            .send(Trigger::Manual {
                allow_mass_delete: true,
            })
            .await
            .unwrap();
        settle().await;
        rig.triggers.send(Trigger::Local).await.unwrap();
        settle().await;
        let allows: Vec<bool> = fake.calls().iter().map(|(_, allow)| *allow).collect();
        assert_eq!(allows, [false, false, true, false]);
        assert_eq!(rig.view.borrow().state, FolderState::Idle);
        rig.stop.send(true).unwrap();
        rig.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_timer_polls_faster_while_offline() {
        let fake = Fake::default();
        let rig = rig(&fake);
        settle().await;
        // Offline at start: every minute.
        tokio::time::sleep(Duration::from_secs(150)).await;
        assert_eq!(fake.calls().len(), 3);
        rig.triggers.send(Trigger::Connected).await.unwrap();
        settle().await;
        assert_eq!(fake.calls().len(), 4);
        // Online: nothing for ten minutes.
        tokio::time::sleep(Duration::from_mins(9)).await;
        assert_eq!(fake.calls().len(), 4);
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(fake.calls().len(), 5);
        // Going offline brings the next poll within a minute.
        rig.triggers.send(Trigger::Disconnected).await.unwrap();
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(fake.calls().len(), 6);
        rig.stop.send(true).unwrap();
        rig.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn stop_lets_a_pass_finish_within_the_grace() {
        let fake = Fake {
            took: Duration::from_secs(10),
            ..Fake::default()
        };
        let rig = rig(&fake);
        settle().await;
        rig.stop.send(true).unwrap();
        let before = Instant::now();
        rig.task.await.unwrap();
        assert_eq!(Instant::now() - before, Duration::from_secs(10));
        assert_eq!(fake.calls().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn stop_drops_a_pass_past_the_grace() {
        let fake = Fake {
            took: Duration::from_secs(3600),
            ..Fake::default()
        };
        let rig = rig(&fake);
        settle().await;
        rig.stop.send(true).unwrap();
        let before = Instant::now();
        rig.task.await.unwrap();
        assert_eq!(Instant::now() - before, SHUTDOWN_GRACE);
    }
}
