//! [`FolderWatcher`]: real folder changes, debounced into [`Changes`] for the daemon (DR-112).
//!
//! The engine's scan is the source of truth (core executor §1): what the watcher reports are
//! hints that something under a path changed, so the daemon knows when to run a sync pass. It
//! uses the platform's native API through `notify` (inotify on Linux, `FSEvents` on macOS,
//! `ReadDirectoryChangesW` on Windows), watching the whole tree.
//!
//! - Bursts are debounced: a batch ends once the folder has been quiet for the debounce time,
//!   or at the latest after [`MAX_BATCH_FACTOR`] times that, so a busy folder still syncs.
//! - Renames are reported as pairs when the platform links both halves (inotify cookies,
//!   Windows' consecutive old-name/new-name events); both paths are always in
//!   [`Changes::paths`] too.
//! - Anything the watcher can't describe sets [`Changes::rescan`]: a kernel queue overflow, a
//!   backend error, an event on the root itself, a name that isn't a valid [`Name`].
//! - The engine's own folder (`.oxidrive`) is left out, so its temporary files never wake the
//!   daemon.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as _};
use oxisoft_drive_core::{RelPath, is_engine_path};
use oxisoft_drive_proto::Name;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::Instant;

/// A batch closes at the latest after this many debounce periods, even if events keep coming.
pub const MAX_BATCH_FACTOR: u32 = 10;

/// A rename whose both halves were seen.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rename {
    /// The old path.
    pub from: RelPath,
    /// The new path.
    pub to: RelPath,
}

/// What changed in one debounced batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    /// Paths that were created, modified, removed, or renamed (both sides).
    pub paths: BTreeSet<RelPath>,
    /// Renames whose old and new path are both known, in the order they happened.
    pub renames: Vec<Rename>,
    /// Events were lost or couldn't be described: scan the whole folder.
    pub rescan: bool,
}

impl Changes {
    /// Whether the batch carries nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.renames.is_empty() && !self.rescan
    }
}

/// The watcher couldn't start.
#[derive(Debug, thiserror::Error)]
#[error("folder watcher: {0}")]
pub struct WatchError(String);

/// Watches a synced folder and its whole tree.
#[derive(Debug)]
pub struct FolderWatcher {
    // Kept alive: dropping it stops the OS watch and closes the channel.
    _watcher: RecommendedWatcher,
    events: UnboundedReceiver<notify::Result<Event>>,
    translator: Translator,
    debounce: Duration,
}

impl FolderWatcher {
    /// Starts watching `root` recursively. A batch ends after `debounce` without events.
    ///
    /// # Errors
    ///
    /// The folder doesn't exist or the platform refused the watch (for example, Linux's
    /// inotify watch limit).
    pub fn new(root: &Path, debounce: Duration) -> Result<Self, WatchError> {
        let (sender, events) = unbounded_channel();
        let mut watcher = notify::recommended_watcher(move |event| {
            // The receiver is gone only when the watcher is being dropped.
            let _ = sender.send(event);
        })
        .map_err(|error| WatchError(error.to_string()))?;
        watcher
            .watch(root, RecursiveMode::Recursive)
            .map_err(|error| WatchError(error.to_string()))?;
        Ok(Self {
            _watcher: watcher,
            events,
            translator: Translator::new(root),
            debounce,
        })
    }

    /// Waits for the next non-empty batch of changes. `None` once the watch has ended.
    pub async fn next(&mut self) -> Option<Changes> {
        collect(&mut self.events, &self.translator, self.debounce).await
    }
}

/// The batching behind [`FolderWatcher::next`], on the raw event channel (unit-tested with
/// paused time).
async fn collect(
    events: &mut UnboundedReceiver<notify::Result<Event>>,
    translator: &Translator,
    debounce: Duration,
) -> Option<Changes> {
    loop {
        let first = events.recv().await?;
        let mut batch = Batch::default();
        translator.absorb(first, &mut batch);
        let limit = Instant::now() + debounce * MAX_BATCH_FACTOR;
        loop {
            let quiet = (Instant::now() + debounce).min(limit);
            match tokio::time::timeout_at(quiet, events.recv()).await {
                Ok(Some(event)) => translator.absorb(event, &mut batch),
                Ok(None) | Err(_) => break,
            }
        }
        let changes = batch.finish();
        if !changes.is_empty() {
            return Some(changes);
        }
    }
}

/// A batch being collected: the changes plus rename halves still waiting for their partner.
#[derive(Debug, Default)]
struct Batch {
    changes: Changes,
    /// Old-name halves by the backend's tracker (inotify cookie, `FSEvents` event id).
    tracked_from: BTreeMap<usize, RelPath>,
    /// An old-name half without a tracker; only the very next event can complete it (Windows).
    untracked_from: Option<RelPath>,
}

impl Batch {
    fn finish(self) -> Changes {
        self.changes
    }
}

/// Turns native events into relative paths.
#[derive(Debug)]
struct Translator {
    /// The root as given and, if different, as the OS spells it (macOS reports `/private/var`
    /// for `/var`).
    roots: Vec<PathBuf>,
}

/// Where a native path points.
#[derive(Debug, PartialEq, Eq)]
enum Located {
    /// Inside the folder, outside the engine's own folder.
    Synced(RelPath),
    /// The engine's own folder or inside it.
    Engine,
    /// Not describable: the root itself, outside the root, or an invalid name.
    Unknown,
}

impl Translator {
    fn new(root: &Path) -> Self {
        let mut roots = vec![root.to_path_buf()];
        if let Ok(canonical) = root.canonicalize()
            && canonical != root
        {
            roots.push(canonical);
        }
        Self { roots }
    }

    fn locate(&self, path: &Path) -> Located {
        let Some(relative) = self
            .roots
            .iter()
            .find_map(|root| path.strip_prefix(root).ok())
        else {
            return Located::Unknown;
        };
        let mut rel = RelPath::root();
        for component in relative.components() {
            let Component::Normal(part) = component else {
                return Located::Unknown;
            };
            let Some(name) = part.to_str().and_then(|part| Name::new(part).ok()) else {
                return Located::Unknown;
            };
            rel = rel.join(name);
        }
        if rel.is_root() {
            Located::Unknown
        } else if is_engine_path(&rel) {
            Located::Engine
        } else {
            Located::Synced(rel)
        }
    }

    /// Records one native path as changed. Returns it when it is a synced path.
    fn touch(&self, path: &Path, batch: &mut Batch) -> Option<RelPath> {
        match self.locate(path) {
            Located::Synced(rel) => {
                batch.changes.paths.insert(rel.clone());
                Some(rel)
            }
            Located::Engine => None,
            Located::Unknown => {
                batch.changes.rescan = true;
                None
            }
        }
    }

    fn pair(from: Option<RelPath>, to: Option<RelPath>, batch: &mut Batch) {
        if let (Some(from), Some(to)) = (from, to) {
            batch.changes.renames.push(Rename { from, to });
        }
    }

    fn absorb(&self, event: notify::Result<Event>, batch: &mut Batch) {
        let Ok(event) = event else {
            batch.changes.rescan = true;
            batch.untracked_from = None;
            return;
        };
        if event.need_rescan() {
            batch.changes.rescan = true;
        }
        // An untracked old name pairs only with the event right after it.
        let pending = batch.untracked_from.take();
        match event.kind {
            EventKind::Access(_) => batch.untracked_from = pending,
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
                let from = event.paths.first().and_then(|path| self.touch(path, batch));
                let to = event.paths.get(1).and_then(|path| self.touch(path, batch));
                Self::pair(from, to, batch);
                for path in event.paths.iter().skip(2) {
                    self.touch(path, batch);
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
                let mut from = None;
                for path in &event.paths {
                    from = self.touch(path, batch);
                }
                match (event.tracker(), from) {
                    (Some(tracker), Some(from)) => {
                        batch.tracked_from.insert(tracker, from);
                    }
                    (None, from) => batch.untracked_from = from,
                    (Some(_), None) => {}
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
                let mut to = None;
                for path in &event.paths {
                    to = self.touch(path, batch);
                }
                let from = match event.tracker() {
                    Some(tracker) => batch.tracked_from.remove(&tracker),
                    None => pending,
                };
                Self::pair(from, to, batch);
            }
            _ => {
                for path in &event.paths {
                    self.touch(path, batch);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use notify::event::{AccessKind, CreateKind, DataChange, Flag, RemoveKind};

    use super::*;

    fn root() -> PathBuf {
        PathBuf::from("/watched/root")
    }

    fn translator() -> Translator {
        Translator {
            roots: vec![root(), PathBuf::from("/private/watched/root")],
        }
    }

    fn native(rel: &str) -> PathBuf {
        root().join(rel)
    }

    fn rel(path: &str) -> RelPath {
        RelPath::parse(path).unwrap()
    }

    fn event(kind: EventKind, paths: &[&str]) -> Event {
        paths
            .iter()
            .fold(Event::new(kind), |event, path| event.add_path(native(path)))
    }

    fn run(events: Vec<notify::Result<Event>>) -> Changes {
        let translator = translator();
        let mut batch = Batch::default();
        for event in events {
            translator.absorb(event, &mut batch);
        }
        batch.finish()
    }

    const FROM: EventKind = EventKind::Modify(ModifyKind::Name(RenameMode::From));
    const TO: EventKind = EventKind::Modify(ModifyKind::Name(RenameMode::To));
    const BOTH: EventKind = EventKind::Modify(ModifyKind::Name(RenameMode::Both));

    #[test]
    fn locates_paths() {
        let translator = translator();
        assert_eq!(
            translator.locate(&native("a/b.txt")),
            Located::Synced(rel("a/b.txt"))
        );
        assert_eq!(
            translator.locate(Path::new("/private/watched/root/c")),
            Located::Synced(rel("c"))
        );
        assert_eq!(
            translator.locate(&native(".oxidrive/tmp/1")),
            Located::Engine
        );
        assert_eq!(translator.locate(&native(".oxidrive")), Located::Engine);
        assert_eq!(translator.locate(&root()), Located::Unknown);
        assert_eq!(
            translator.locate(Path::new("/elsewhere/x")),
            Located::Unknown
        );
        assert_eq!(translator.locate(&native("a/../b")), Located::Unknown);
    }

    #[test]
    fn plain_events_record_their_paths() {
        let changes = run(vec![
            Ok(event(EventKind::Create(CreateKind::File), &["new.txt"])),
            Ok(event(
                EventKind::Modify(ModifyKind::Data(DataChange::Content)),
                &["dir/edit.txt"],
            )),
            Ok(event(EventKind::Remove(RemoveKind::Any), &["gone"])),
        ]);
        assert_eq!(
            changes.paths,
            BTreeSet::from([rel("new.txt"), rel("dir/edit.txt"), rel("gone")])
        );
        assert_eq!(changes.renames, Vec::<Rename>::new());
        assert!(!changes.rescan);
    }

    #[test]
    fn access_events_are_ignored() {
        let changes = run(vec![Ok(event(
            EventKind::Access(AccessKind::Any),
            &["read.txt"],
        ))]);
        assert!(changes.is_empty());
    }

    #[test]
    fn engine_folder_is_left_out() {
        let changes = run(vec![Ok(event(
            EventKind::Create(CreateKind::File),
            &[".oxidrive/tmp/7"],
        ))]);
        assert!(changes.is_empty());
    }

    #[test]
    fn overflow_and_errors_ask_for_a_rescan() {
        let overflow = Event::new(EventKind::Other).set_flag(Flag::Rescan);
        assert!(run(vec![Ok(overflow)]).rescan);
        assert!(run(vec![Err(notify::Error::generic("boom"))]).rescan);
        assert!(
            run(vec![Ok(event(
                EventKind::Remove(RemoveKind::Folder),
                &[""]
            ))])
            .rescan
        );
        let outside = Event::new(EventKind::Any).add_path(PathBuf::from("/elsewhere"));
        assert!(run(vec![Ok(outside)]).rescan);
    }

    #[test]
    fn both_halves_in_one_event_pair_up() {
        let changes = run(vec![Ok(event(BOTH, &["old", "new"]))]);
        assert_eq!(changes.paths, BTreeSet::from([rel("old"), rel("new")]));
        assert_eq!(
            changes.renames,
            vec![Rename {
                from: rel("old"),
                to: rel("new"),
            }]
        );
    }

    #[test]
    fn extra_paths_of_a_rename_are_still_recorded() {
        let changes = run(vec![Ok(event(BOTH, &["old", "new", "third"]))]);
        assert!(changes.paths.contains(&rel("third")));
        assert_eq!(changes.renames.len(), 1);
    }

    #[test]
    fn rename_into_the_engine_folder_is_no_pair() {
        let changes = run(vec![Ok(event(BOTH, &["file", ".oxidrive/tmp/1"]))]);
        assert_eq!(changes.paths, BTreeSet::from([rel("file")]));
        assert_eq!(changes.renames, Vec::<Rename>::new());
    }

    #[test]
    fn tracked_halves_pair_by_tracker() {
        let changes = run(vec![
            Ok(event(FROM, &["a"]).set_tracker(1)),
            Ok(event(FROM, &["b"]).set_tracker(2)),
            Ok(event(EventKind::Create(CreateKind::File), &["noise"])),
            Ok(event(TO, &["b2"]).set_tracker(2)),
            Ok(event(TO, &["a2"]).set_tracker(1)),
        ]);
        assert_eq!(
            changes.renames,
            vec![
                Rename {
                    from: rel("b"),
                    to: rel("b2"),
                },
                Rename {
                    from: rel("a"),
                    to: rel("a2"),
                },
            ]
        );
        assert_eq!(changes.paths.len(), 5);
    }

    #[test]
    fn unmatched_tracker_is_no_pair() {
        let changes = run(vec![
            Ok(event(FROM, &["a"]).set_tracker(1)),
            Ok(event(TO, &["z"]).set_tracker(9)),
        ]);
        assert_eq!(changes.renames, Vec::<Rename>::new());
        assert_eq!(changes.paths, BTreeSet::from([rel("a"), rel("z")]));
    }

    #[test]
    fn untracked_halves_pair_only_when_adjacent() {
        let adjacent = run(vec![Ok(event(FROM, &["a"])), Ok(event(TO, &["b"]))]);
        assert_eq!(
            adjacent.renames,
            vec![Rename {
                from: rel("a"),
                to: rel("b"),
            }]
        );

        let separated = run(vec![
            Ok(event(FROM, &["a"])),
            Ok(event(EventKind::Create(CreateKind::File), &["x"])),
            Ok(event(TO, &["b"])),
        ]);
        assert_eq!(separated.renames, Vec::<Rename>::new());

        // Access events in between don't break the pair.
        let with_access = run(vec![
            Ok(event(FROM, &["a"])),
            Ok(event(EventKind::Access(AccessKind::Any), &["a"])),
            Ok(event(TO, &["b"])),
        ]);
        assert_eq!(with_access.renames.len(), 1);

        let after_error = run(vec![
            Ok(event(FROM, &["a"])),
            Err(notify::Error::generic("lost")),
            Ok(event(TO, &["b"])),
        ]);
        assert_eq!(after_error.renames, Vec::<Rename>::new());
        assert!(after_error.rescan);
    }

    #[test]
    fn a_lone_new_name_is_just_a_change() {
        let changes = run(vec![Ok(event(TO, &["moved-in"]))]);
        assert_eq!(changes.paths, BTreeSet::from([rel("moved-in")]));
        assert_eq!(changes.renames, Vec::<Rename>::new());
    }

    #[test]
    fn empty_batch_is_empty() {
        assert!(Changes::default().is_empty());
        let rescan = Changes {
            rescan: true,
            ..Changes::default()
        };
        assert!(!rescan.is_empty());
        let renamed = Changes {
            renames: vec![Rename {
                from: rel("a"),
                to: rel("b"),
            }],
            ..Changes::default()
        };
        assert!(!renamed.is_empty());
    }

    /// Sends a created-file event for each `(after, name)`, `after` counted from the previous
    /// send, then keeps the channel open for `linger` before closing it.
    fn feed(
        steps: Vec<(u64, String)>,
        linger: Duration,
    ) -> UnboundedReceiver<notify::Result<Event>> {
        let (sender, events) = unbounded_channel();
        tokio::spawn(async move {
            for (after, name) in steps {
                tokio::time::sleep(Duration::from_millis(after)).await;
                let event = event(EventKind::Create(CreateKind::File), &[name.as_str()]);
                sender.send(Ok(event)).unwrap();
            }
            tokio::time::sleep(linger).await;
        });
        events
    }

    fn names(names: &[&str]) -> BTreeSet<RelPath> {
        names.iter().map(|name| rel(name)).collect()
    }

    const DEBOUNCE: Duration = Duration::from_millis(100);

    #[tokio::test(start_paused = true)]
    async fn events_closer_than_the_debounce_share_a_batch() {
        let steps = [(0, "a"), (90, "b"), (90, "c"), (1_000, "d")];
        let steps = steps.map(|(after, name)| (after, name.to_owned())).to_vec();
        let mut events = feed(steps, Duration::from_secs(1));
        let translator = translator();
        let start = Instant::now();

        let first = collect(&mut events, &translator, DEBOUNCE).await.unwrap();
        assert_eq!(first.paths, names(&["a", "b", "c"]));
        // c came at 180 ms, then the folder was quiet for one debounce.
        assert_eq!(start.elapsed(), Duration::from_millis(280));

        let second = collect(&mut events, &translator, DEBOUNCE).await.unwrap();
        assert_eq!(second.paths, names(&["d"]));
        assert_eq!(start.elapsed(), Duration::from_millis(1_280));

        assert_eq!(collect(&mut events, &translator, DEBOUNCE).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_busy_folder_still_gets_a_batch_at_the_cap() {
        // An event every 60 ms never leaves the folder quiet for 100 ms.
        let steps = (0..40).map(|i| (if i == 0 { 0 } else { 60 }, format!("f{i}")));
        let mut events = feed(steps.collect(), Duration::ZERO);
        let translator = translator();
        let start = Instant::now();

        let first = collect(&mut events, &translator, DEBOUNCE).await.unwrap();
        // The batch closes at 10 x 100 ms: events at 0, 60, ..., 960 ms.
        assert_eq!(start.elapsed(), DEBOUNCE * MAX_BATCH_FACTOR);
        let expected: Vec<String> = (0..17).map(|i| format!("f{i}")).collect();
        let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
        assert_eq!(first.paths, names(&expected));

        // The next batch is capped the same way; the last one ends when the events stop.
        let second = collect(&mut events, &translator, DEBOUNCE).await.unwrap();
        assert_eq!(second.paths.len(), 17);
        let last = collect(&mut events, &translator, DEBOUNCE).await.unwrap();
        assert_eq!(last.paths.len(), 6);
    }

    #[tokio::test(start_paused = true)]
    async fn batches_with_nothing_to_report_are_skipped() {
        let (sender, mut events) = unbounded_channel();
        let quiet = event(EventKind::Access(AccessKind::Any), &["read.txt"]);
        sender.send(Ok(quiet)).unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let real = event(EventKind::Create(CreateKind::File), &["new.txt"]);
            sender.send(Ok(real)).unwrap();
        });
        let changes = collect(&mut events, &translator(), DEBOUNCE).await.unwrap();
        assert_eq!(changes.paths, names(&["new.txt"]));
    }
}
