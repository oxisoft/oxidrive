//! What wakes a running folder besides its timer and `oxidrive sync` (docs/client.md, "Sync
//! loop"): the folder watcher ([`Trigger::Local`]) and the server's event socket
//! ([`Trigger::Remote`], [`Trigger::Connected`], [`Trigger::Disconnected`],
//! [`Trigger::StorageFreed`]). Both start once the folder's engine is open and run as long
//! as its [`Fed`] pass lives, so a stopped folder takes them down with it.
//!
//! A watcher that can't start (a missing folder, Linux's inotify watch limit) is logged and
//! left out: the periodic passes still cover local changes.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use oxisoft_drive_client::FolderWatcher;
use oxisoft_drive_client::http::{Events, Notice, Session};
use oxisoft_drive_proto::CollectionId;
use oxisoft_drive_proto::api::{Event, level};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::schedule::{Pass, PassOutcome, Trigger};

/// How long a folder must be quiet before the watcher's batch wakes a pass.
pub const WATCH_DEBOUNCE: Duration = Duration::from_secs(1);

/// The trigger an event-socket notice means for the folder syncing `collection`, if any.
#[must_use]
pub fn notice_trigger(notice: &Notice, collection: &CollectionId) -> Option<Trigger> {
    match notice {
        Notice::Connected => Some(Trigger::Connected),
        Notice::Disconnected(_) => Some(Trigger::Disconnected),
        Notice::Event(event) => match event {
            // A new head or a waiting inbox item of this collection: a pass fetches it.
            Event::Head { collection: c, .. } | Event::Inbox { collection: c } => {
                (c == collection).then_some(Trigger::Remote)
            }
            // A changed device list or a new key epoch: the next pass follows it.
            Event::Devices { .. } | Event::Keys { .. } => Some(Trigger::Remote),
            // Another device's attestation: the periodic pass reads it.
            Event::Attestation { .. } => None,
            // Under 100 % again: paused uploads may go (ignored unless the folder is full).
            Event::Storage {
                account_percent,
                server_percent,
            } => match level(*account_percent, *server_percent) {
                Some((percent, _)) if percent >= 100 => None,
                _ => Some(Trigger::StorageFreed),
            },
        },
    }
}

/// How many folders' event sockets are connected right now, shared by every folder of the
/// daemon: `oxidrive status` reports the link as connected while any is.
#[derive(Debug, Clone, Default)]
pub struct Links(Arc<AtomicUsize>);

impl Links {
    /// Whether any folder's event socket is connected.
    #[must_use]
    pub fn any(&self) -> bool {
        self.0.load(Ordering::SeqCst) > 0
    }
}

/// One folder's share of [`Links`]: counted while its socket is up, and no longer once the
/// socket drops or its feed stops (dropped with the aborted task).
#[derive(Debug)]
struct Link {
    links: Links,
    up: bool,
}

impl Link {
    fn new(links: Links) -> Self {
        Self { links, up: false }
    }

    fn set(&mut self, up: bool) {
        if up == self.up {
            return;
        }
        if up {
            self.links.0.fetch_add(1, Ordering::SeqCst);
        } else {
            self.links.0.fetch_sub(1, Ordering::SeqCst);
        }
        self.up = up;
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.set(false);
    }
}

/// The watcher and event-socket tasks of one folder; dropping it stops them.
#[derive(Debug, Default)]
pub struct Feeds {
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Feeds {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Starts the feeds of the folder at `root` syncing `collection`: its watcher and the
/// event socket of `session`, both sending into `triggers`; the socket counts in `links`
/// while it is connected. Needs a tokio runtime.
#[must_use]
pub fn start(
    root: &Path,
    collection: CollectionId,
    session: Arc<Session>,
    triggers: &mpsc::Sender<Trigger>,
    links: &Links,
) -> Feeds {
    let mut feeds = watch(root, triggers);
    let mut events = Events::start(session);
    let sender = triggers.clone();
    let mut link = Link::new(links.clone());
    feeds.tasks.push(tokio::spawn(async move {
        while let Some(notice) = events.next().await {
            match &notice {
                Notice::Connected => link.set(true),
                Notice::Disconnected(reason) => {
                    link.set(false);
                    tracing::info!(%reason, "event socket down, polling every minute");
                }
                Notice::Event(_) => {}
            }
            if let Some(trigger) = notice_trigger(&notice, &collection)
                && sender.send(trigger).await.is_err()
            {
                return;
            }
        }
    }));
    feeds
}

/// Feeds with only the watcher of `root` (none if it can't start).
fn watch(root: &Path, triggers: &mpsc::Sender<Trigger>) -> Feeds {
    let mut feeds = Feeds::default();
    match FolderWatcher::new(root, WATCH_DEBOUNCE) {
        Ok(mut watcher) => {
            let sender = triggers.clone();
            feeds.tasks.push(tokio::spawn(async move {
                while watcher.next().await.is_some() {
                    if sender.send(Trigger::Local).await.is_err() {
                        return;
                    }
                }
            }));
        }
        Err(error) => {
            tracing::warn!(%error, folder = %root.display(), "no folder watcher: local changes sync on the timer");
        }
    }
    feeds
}

/// A pass with the feeds that wake it: they live and die with the pass.
#[derive(Debug)]
pub struct Fed<P> {
    pass: P,
    _feeds: Feeds,
}

impl<P> Fed<P> {
    /// `pass` woken by `feeds`.
    pub fn new(pass: P, feeds: Feeds) -> Self {
        Self {
            pass,
            _feeds: feeds,
        }
    }
}

impl<P: Pass> Pass for Fed<P> {
    fn run(&mut self, allow_mass_delete: bool) -> impl Future<Output = PassOutcome> + Send {
        self.pass.run(allow_mass_delete)
    }

    fn resume_uploads(&mut self) {
        self.pass.resume_uploads();
    }

    fn confirmed(&self) -> Option<u64> {
        self.pass.confirmed()
    }

    fn listing(&self) -> Option<Arc<oxisoft_drive_core::RemoteState>> {
        self.pass.listing()
    }

    fn export(
        &mut self,
        node: oxisoft_drive_proto::NodeId,
        target: std::path::PathBuf,
    ) -> impl Future<Output = Result<u64, String>> + Send {
        self.pass.export(node, target)
    }

    fn import(
        &mut self,
        parent: Option<oxisoft_drive_proto::NodeId>,
        name: oxisoft_drive_proto::Name,
        source: std::path::PathBuf,
    ) -> impl Future<Output = Result<u64, String>> + Send {
        self.pass.import(parent, name, source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collection(byte: u8) -> CollectionId {
        CollectionId::from_bytes([byte; oxisoft_drive_proto::ID_LEN])
    }

    fn event(event: Event) -> Option<Trigger> {
        notice_trigger(&Notice::Event(event), &collection(1))
    }

    fn storage(account_percent: Option<u8>, server_percent: Option<u8>) -> Option<Trigger> {
        event(Event::Storage {
            account_percent,
            server_percent,
        })
    }

    #[test]
    fn the_socket_state_becomes_a_trigger() {
        let ours = collection(1);
        assert_eq!(
            notice_trigger(&Notice::Connected, &ours),
            Some(Trigger::Connected)
        );
        assert_eq!(
            notice_trigger(&Notice::Disconnected("gone".into()), &ours),
            Some(Trigger::Disconnected)
        );
    }

    #[test]
    fn only_this_collections_changes_wake_it() {
        let head = |c| Event::Head {
            collection: c,
            seq: 7,
        };
        assert_eq!(event(head(collection(1))), Some(Trigger::Remote));
        assert_eq!(event(head(collection(2))), None);
        assert_eq!(
            event(Event::Inbox {
                collection: collection(1)
            }),
            Some(Trigger::Remote)
        );
        assert_eq!(
            event(Event::Inbox {
                collection: collection(2)
            }),
            None
        );
        assert_eq!(
            event(Event::Attestation {
                collection: collection(1)
            }),
            None
        );
        // Account-wide changes concern every folder.
        assert_eq!(
            event(Event::Devices {
                version: 3,
                by_recovery: false
            }),
            Some(Trigger::Remote)
        );
        assert_eq!(event(Event::Keys { epoch: 2 }), Some(Trigger::Remote));
    }

    #[test]
    fn storage_under_full_frees_the_uploads() {
        assert_eq!(storage(Some(95), None), Some(Trigger::StorageFreed));
        assert_eq!(storage(None, None), Some(Trigger::StorageFreed));
        assert_eq!(storage(Some(80), Some(99)), Some(Trigger::StorageFreed));
        assert_eq!(storage(Some(100), None), None);
        assert_eq!(storage(Some(80), Some(100)), None);
        assert_eq!(storage(None, Some(100)), None);
    }

    #[test]
    fn links_count_each_socket_once_until_dropped() {
        let links = Links::default();
        let count = || links.0.load(Ordering::SeqCst);
        assert!(!links.any());
        let mut a = Link::new(links.clone());
        let mut b = Link::new(links.clone());
        a.set(true);
        a.set(true);
        assert!(links.any());
        assert_eq!(count(), 1);
        b.set(true);
        assert_eq!(count(), 2);
        a.set(false);
        a.set(false);
        assert_eq!(count(), 1);
        assert!(links.any(), "b is still up");
        drop(b);
        assert_eq!(count(), 0);
        assert!(!links.any());
        a.set(true);
        drop(a);
        assert_eq!(count(), 0);
        // A link that never came up takes nothing away when dropped.
        let mut c = Link::new(links.clone());
        c.set(true);
        drop(Link::new(links.clone()));
        assert_eq!(count(), 1);
    }

    #[tokio::test]
    async fn the_watcher_wakes_the_folder_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let (sender, mut triggers) = mpsc::channel(4);
        let feeds = watch(dir.path(), &sender);
        drop(sender);
        assert_eq!(feeds.tasks.len(), 1);
        // Give the native watch a moment to arm, then change the folder.
        tokio::time::sleep(Duration::from_millis(200)).await;
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        let woke = tokio::time::timeout(Duration::from_secs(20), triggers.recv()).await;
        assert_eq!(woke.unwrap(), Some(Trigger::Local));
        // Dropping the feeds stops the watcher: its sender goes, the channel closes.
        drop(feeds);
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            while triggers.recv().await.is_some() {}
        })
        .await;
        assert!(closed.is_ok());
    }

    #[tokio::test]
    async fn a_missing_folder_runs_without_a_watcher() {
        let dir = tempfile::tempdir().unwrap();
        let (sender, _triggers) = mpsc::channel(4);
        let feeds = watch(&dir.path().join("gone"), &sender);
        assert!(feeds.tasks.is_empty());
    }
}
