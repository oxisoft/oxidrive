//! One task per synced folder: opens the folder's engine, retrying with backoff while that
//! fails (offline at boot, server down), then drives it with [`schedule::run_folder`]. The
//! daemon keeps a [`FolderTask`] per folder to trigger passes, read the folder's view for
//! `oxidrive status` and stop it.

use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use oxisoft_drive_proto::{Name, NodeId};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

use crate::ipc::FolderState;
use crate::schedule::{self, FolderView, Jitter, Pass, SHUTDOWN_GRACE, Transfer, Trigger};

/// How many triggers wait for a folder; more are dropped (one pass covers them all).
pub const TRIGGER_QUEUE: usize = 16;

/// How many transfers (`oxidrive get`/`put`) may wait for a folder; more wait for room.
pub const EXPORT_QUEUE: usize = 4;

/// While a folder can't open, the shortest time between two opens, even when
/// `oxidrive sync` asks for one sooner (each open signs in).
pub const OPEN_RETRY_FLOOR: Duration = Duration::from_secs(10);

/// A running folder.
#[derive(Debug)]
pub struct FolderTask {
    triggers: mpsc::Sender<Trigger>,
    exports: mpsc::Sender<Transfer>,
    view: watch::Receiver<FolderView>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl FolderTask {
    /// Spawns the folder's task: `open` builds its [`Pass`] (called again after each
    /// failure, with backoff), then the scheduler runs it until stopped. `open` gets a
    /// sender of the folder's triggers for what should wake the pass (its watcher and
    /// event socket, [`crate::feeds`]).
    pub fn spawn<P, O, F>(open: O, jitter: Jitter) -> Self
    where
        P: Pass + 'static,
        O: FnMut(mpsc::Sender<Trigger>) -> F + Send + 'static,
        F: Future<Output = Result<P, String>> + Send + 'static,
    {
        let (triggers, trigger_rx) = mpsc::channel(TRIGGER_QUEUE);
        let (exports, export_rx) = mpsc::channel(EXPORT_QUEUE);
        let (view_tx, view) = watch::channel(FolderView::default());
        let (stop, stop_rx) = watch::channel(false);
        // Weak: a folder still opening must not keep its own trigger channel open.
        let feed = triggers.downgrade();
        let task = tokio::spawn(supervise(
            open, feed, trigger_rx, export_rx, view_tx, stop_rx, jitter,
        ));
        Self {
            triggers,
            exports,
            view,
            stop,
            task,
        }
    }

    /// What the folder is doing now.
    #[must_use]
    pub fn view(&self) -> FolderView {
        self.view.borrow().clone()
    }

    #[must_use = "false means the folder's task has ended"]
    /// Asks for a pass; `false` once the task has ended. A full queue already holds a
    /// pending pass, so the trigger is dropped then.
    pub fn trigger(&self, trigger: Trigger) -> bool {
        !matches!(
            self.triggers.try_send(trigger),
            Err(mpsc::error::TrySendError::Closed(_))
        )
    }

    /// Writes file `node` of the folder's collection to the new local file `target`, between
    /// two passes ([`Pass::export`]); the bytes written, or why not.
    ///
    /// # Errors
    /// What the export reports, or that the folder stopped.
    /// The future owns what it needs, so the caller may drop its handle (and any lock on
    /// it) before awaiting.
    pub fn export(
        &self,
        node: NodeId,
        target: PathBuf,
    ) -> impl Future<Output = Result<u64, String>> + Send + use<> {
        let exports = self.exports.clone();
        async move {
            let stopped = || "the folder stopped before the file was saved".to_owned();
            let (reply, result) = oneshot::channel();
            exports
                .send(Transfer::Export {
                    node,
                    target,
                    reply,
                })
                .await
                .map_err(|_| stopped())?;
            result.await.map_err(|_| stopped())?
        }
    }

    /// Adds the local file `source` to the folder's collection as `name` in folder `parent`,
    /// between two passes ([`Pass::import`]); the bytes read, or why not.
    ///
    /// # Errors
    /// What the import reports, or that the folder stopped.
    /// The future owns what it needs, like [`Self::export`].
    pub fn import(
        &self,
        parent: Option<NodeId>,
        name: Name,
        source: PathBuf,
    ) -> impl Future<Output = Result<u64, String>> + Send + use<> {
        let exports = self.exports.clone();
        async move {
            let stopped = || "the folder stopped before the file was added".to_owned();
            let (reply, result) = oneshot::channel();
            exports
                .send(Transfer::Import {
                    parent,
                    name,
                    source,
                    reply,
                })
                .await
                .map_err(|_| stopped())?;
            result.await.map_err(|_| stopped())?
        }
    }

    /// Tells the task to stop without waiting for it: a running pass gets
    /// [`SHUTDOWN_GRACE`] to finish on its own.
    pub fn signal_stop(&self) {
        let _ = self.stop.send(true);
    }

    /// Stops the task and waits for it (at most a little longer than the grace a running
    /// pass gets).
    pub async fn stop(self) {
        self.signal_stop();
        self.join().await;
    }

    /// Waits for a task told to stop.
    pub async fn join(self) {
        let mut task = self.task;
        if tokio::time::timeout(SHUTDOWN_GRACE + Duration::from_secs(1), &mut task)
            .await
            .is_err()
        {
            task.abort();
        }
    }
}

async fn supervise<P, O, F>(
    mut open: O,
    feed: mpsc::WeakSender<Trigger>,
    mut triggers: mpsc::Receiver<Trigger>,
    exports: mpsc::Receiver<Transfer>,
    view: watch::Sender<FolderView>,
    mut stop: watch::Receiver<bool>,
    mut jitter: Jitter,
) where
    P: Pass,
    O: FnMut(mpsc::Sender<Trigger>) -> F,
    F: Future<Output = Result<P, String>>,
{
    let mut backoff = None;
    let pass = loop {
        if *stop.borrow() {
            return;
        }
        // Every sender gone: the folder's handle was dropped, nobody waits for it.
        let Some(sender) = feed.upgrade() else {
            return;
        };
        let opened_at = Instant::now();
        view.send_modify(|v| v.state = FolderState::Syncing);
        let opened = tokio::select! {
            opened = open(sender) => opened,
            _ = stop.changed() => return,
        };
        match opened {
            Ok(pass) => break pass,
            Err(error) => {
                let delay = schedule::next_backoff(backoff);
                backoff = Some(delay);
                let delay = jitter(delay);
                tracing::warn!(%error, retry_in_s = delay.as_secs(), "can't open the folder");
                view.send_modify(|v| {
                    v.state = FolderState::Retrying {
                        in_secs: delay.as_secs(),
                        error,
                    };
                });
                if wait_to_retry(opened_at, delay, &mut triggers, &mut stop).await {
                    return;
                }
            }
        }
    };
    tracing::info!("folder opened");
    schedule::run_folder(pass, triggers, exports, view, stop, jitter).await;
}

/// Waits out a failed open's backoff `delay`; `true` = stop. `oxidrive sync` and a
/// reconnect of the event socket retry early, but never sooner than [`OPEN_RETRY_FLOOR`]
/// after the last open began: every open signs in, and a burst of `oxidrive sync` would
/// otherwise run into the server's sign-in rate limit. Watcher and remote triggers wait
/// for the timer (the first pass after opening covers them). Triggers are not kept.
async fn wait_to_retry(
    opened_at: Instant,
    delay: Duration,
    triggers: &mut mpsc::Receiver<Trigger>,
    stop: &mut watch::Receiver<bool>,
) -> bool {
    let deadline = Instant::now() + delay;
    let earliest = (opened_at + OPEN_RETRY_FLOOR).min(deadline);
    let mut retry_at = deadline;
    let mut open = true;
    loop {
        tokio::select! {
            () = sleep_until(retry_at) => return false,
            trigger = triggers.recv(), if open => match trigger {
                Some(Trigger::Manual { .. } | Trigger::Connected) => retry_at = earliest,
                Some(_) => {}
                // Nobody can trigger any more: the timer alone retries.
                None => open = false,
            },
            _ = stop.changed() => return true,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::schedule::PassOutcome;

    struct Counting(Arc<AtomicUsize>);

    impl Pass for Counting {
        fn run(&mut self, _allow_mass_delete: bool) -> impl Future<Output = PassOutcome> + Send {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::future::ready(PassOutcome::Synced)
        }
    }

    fn no_jitter() -> Jitter {
        Box::new(|delay| delay)
    }

    /// A task whose `open` fails `failures` times; returns it, the open count and the
    /// pass count.
    fn task(failures: usize) -> (FolderTask, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let opens = Arc::new(AtomicUsize::new(0));
        let passes = Arc::new(AtomicUsize::new(0));
        let (o, p) = (Arc::clone(&opens), Arc::clone(&passes));
        let task = FolderTask::spawn(
            move |_triggers| {
                let n = o.fetch_add(1, Ordering::SeqCst);
                let p = Arc::clone(&p);
                async move {
                    if n < failures {
                        Err(format!("offline {n}"))
                    } else {
                        Ok(Counting(p))
                    }
                }
            },
            no_jitter(),
        );
        (task, opens, passes)
    }

    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_open_retries_with_backoff_then_syncs() {
        let (task, opens, passes) = task(2);
        settle().await;
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert_eq!(
            task.view().state,
            FolderState::Retrying {
                in_secs: schedule::next_backoff(None).as_secs(),
                error: "offline 0".into(),
            }
        );
        // The first retry comes after the shortest backoff, the second after double that.
        tokio::time::sleep(schedule::next_backoff(None)).await;
        settle().await;
        assert_eq!(opens.load(Ordering::SeqCst), 2);
        assert!(matches!(
            task.view().state,
            FolderState::Retrying { ref error, .. } if error == "offline 1"
        ));
        tokio::time::sleep(schedule::next_backoff(Some(schedule::next_backoff(None)))).await;
        settle().await;
        assert_eq!(opens.load(Ordering::SeqCst), 3);
        // Opened: the first pass runs at once.
        assert_eq!(passes.load(Ordering::SeqCst), 1);
        assert_eq!(task.view().state, FolderState::Idle);
        assert!(task.view().last_sync.is_some());
        task.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn sync_retries_the_open_early_but_not_before_the_floor() {
        let (task, opens, passes) = task(6);
        settle().await;
        // Fail until the backoff (16 s) is longer than the floor: opens at 0, 1, 3, 7, 15 s.
        let mut backoff = None;
        for n in 2..=5 {
            let delay = schedule::next_backoff(backoff);
            backoff = Some(delay);
            tokio::time::sleep(delay).await;
            settle().await;
            assert_eq!(opens.load(Ordering::SeqCst), n);
        }
        let manual = Trigger::Manual {
            allow_mass_delete: false,
        };
        // `oxidrive sync` right after an open waits for the floor, not the 16 s timer.
        assert!(task.trigger(manual));
        settle().await;
        tokio::time::sleep(OPEN_RETRY_FLOOR.saturating_sub(Duration::from_secs(1))).await;
        settle().await;
        assert_eq!(opens.load(Ordering::SeqCst), 5);
        tokio::time::sleep(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(opens.load(Ordering::SeqCst), 6);
        // Watcher and remote changes don't retry early; past the floor a sync retries at once.
        assert!(task.trigger(Trigger::Local));
        assert!(task.trigger(Trigger::Remote));
        settle().await;
        tokio::time::sleep(OPEN_RETRY_FLOOR).await;
        settle().await;
        assert_eq!(opens.load(Ordering::SeqCst), 6);
        assert!(task.trigger(manual));
        settle().await;
        assert_eq!(opens.load(Ordering::SeqCst), 7);
        assert_eq!(passes.load(Ordering::SeqCst), 1);
        // Running: a manual trigger runs one more pass.
        assert!(task.trigger(manual));
        settle().await;
        assert_eq!(passes.load(Ordering::SeqCst), 2);
        task.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_reconnect_retries_the_open_early() {
        let (task, opens, _) = task(usize::MAX);
        settle().await;
        let mut backoff = None;
        for n in 2..=5 {
            let delay = schedule::next_backoff(backoff);
            backoff = Some(delay);
            tokio::time::sleep(delay).await;
            settle().await;
            assert_eq!(opens.load(Ordering::SeqCst), n);
        }
        assert!(task.trigger(Trigger::Connected));
        settle().await;
        tokio::time::sleep(OPEN_RETRY_FLOOR).await;
        settle().await;
        assert_eq!(opens.load(Ordering::SeqCst), 6);
        task.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn stop_ends_the_task_while_it_waits_to_retry() {
        let (task, opens, passes) = task(usize::MAX);
        settle().await;
        let view = task.view.clone();
        let triggers = task.triggers.clone();
        let before = Instant::now();
        task.stop().await;
        // No backoff wait: the stop ends the task at once.
        assert_eq!(Instant::now(), before);
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert_eq!(passes.load(Ordering::SeqCst), 0);
        assert!(matches!(view.borrow().state, FolderState::Retrying { .. }));
        assert!(triggers.is_closed());
    }
}
