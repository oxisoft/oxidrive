//! Listing and pin offline over the replayed collection (DR-125 stage 3b).
//!
//! The account tree is the engine's [`RemoteState`]: every verified, decrypted node. These
//! functions answer `list` and `pin_offline` from it without touching the server, so the
//! caller refreshes the state first (one `RemoteState::refresh` per screen). Account paths
//! are `/`-separated names under the collection root (`/Photos/2027`, `/` = the root).
//!
//! Offline pins are kept per device and by node, not by path: a pinned folder stays pinned
//! when it is renamed or moved, and everything below it counts as offline. A pin whose node
//! is deleted is dropped by [`Pins::retain_live`]. The device keeps its pins in a
//! [`PinStore`] (one record per collection, [`Pins::encode`] form), so they survive a restart.
//!
//! Errors are [`DriveError::NotFound`] without the path: a listing of an unknown, deleted
//! or invalid path and of a file all answer the same.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use oxisoft_drive_core::{RelPath, RemoteKind, RemoteState};
use oxisoft_drive_proto::{CollectionId, ID_LEN, NodeId};

use crate::{DriveError, Entry, EntryKind};

/// Parses an account path: `/` or the empty string is the root, one leading and one trailing
/// `/` are optional, every component must be a valid name.
///
/// # Errors
///
/// [`DriveError::NotFound`] for an invalid path (empty component, invalid name).
pub fn parse_account_path(path: &str) -> Result<RelPath, DriveError> {
    let inner = path.strip_prefix('/').unwrap_or(path);
    // A trailing `/` only after a name: `//` stays invalid instead of meaning the root.
    let inner = match inner.strip_suffix('/') {
        Some(stripped) if !stripped.is_empty() => stripped,
        _ => inner,
    };
    RelPath::parse(inner).map_err(|_| DriveError::NotFound)
}

/// The live node at `path`: `Ok(None)` for the root.
///
/// Two live entries with one name in one folder should not exist; if a server shows them,
/// the lowest node ID wins, so every device resolves the same one.
///
/// # Errors
///
/// [`DriveError::NotFound`] if a component is missing or deleted, or passes through a file.
pub fn resolve(state: &RemoteState, path: &RelPath) -> Result<Option<NodeId>, DriveError> {
    let mut at: Option<NodeId> = None;
    for name in path.components() {
        if let Some(parent) = at
            && !is_folder(state, parent)
        {
            return Err(DriveError::NotFound);
        }
        at = Some(
            state
                .entries
                .iter()
                .find(|(_, entry)| {
                    entry.node.parent == at
                        && entry.node.name == *name
                        && !matches!(entry.node.kind, RemoteKind::Deleted)
                })
                .map(|(id, _)| *id)
                .ok_or(DriveError::NotFound)?,
        );
    }
    Ok(at)
}

fn is_folder(state: &RemoteState, node: NodeId) -> bool {
    state
        .entries
        .get(&node)
        .is_some_and(|entry| matches!(entry.node.kind, RemoteKind::Folder))
}

/// This device's offline choices: the whole account, or single nodes with everything below
/// them. Plain data (node IDs), never a key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pins {
    everything: bool,
    nodes: BTreeSet<NodeId>,
}

impl Pins {
    /// Nothing pinned.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins (`keep`) or unpins `node` (`None` = the root: the whole account).
    /// Unpinning a node below a pinned folder does not override the folder's pin.
    pub fn set(&mut self, node: Option<NodeId>, keep: bool) {
        match (node, keep) {
            (None, keep) => self.everything = keep,
            (Some(node), true) => {
                self.nodes.insert(node);
            }
            (Some(node), false) => {
                self.nodes.remove(&node);
            }
        }
    }

    /// Whether `node` is kept offline: itself, a folder above it, or the whole account.
    /// Walks at most as many parents as the state has nodes, so a parent cycle in a damaged
    /// state ends.
    #[must_use]
    pub fn is_offline(&self, state: &RemoteState, node: NodeId) -> bool {
        if self.everything {
            return true;
        }
        let mut at = Some(node);
        for _ in 0..=state.entries.len() {
            let Some(current) = at else {
                return false;
            };
            if self.nodes.contains(&current) {
                return true;
            }
            at = state
                .entries
                .get(&current)
                .and_then(|entry| entry.node.parent);
        }
        false
    }

    /// Drops pins of nodes that are deleted or unknown now.
    pub fn retain_live(&mut self, state: &RemoteState) {
        self.nodes.retain(|node| {
            state
                .entries
                .get(node)
                .is_some_and(|entry| !matches!(entry.node.kind, RemoteKind::Deleted))
        });
    }

    /// The pinned nodes (without the whole-account pin), for the device's local store.
    pub fn nodes(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.nodes.iter().copied()
    }

    /// Whether the whole account is pinned.
    #[must_use]
    pub const fn everything(&self) -> bool {
        self.everything
    }

    /// The stored form, version 1: the version byte, `1` if the whole account is pinned
    /// (else `0`), then every pinned node ID ([`ID_LEN`] bytes each) in ascending order.
    /// Node IDs only: no names, no keys.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(2 + self.nodes.len() * ID_LEN);
        bytes.push(PINS_VERSION);
        bytes.push(u8::from(self.everything));
        for node in &self.nodes {
            bytes.extend_from_slice(node.as_bytes());
        }
        bytes
    }

    /// Reads the [`Pins::encode`] form. Only the canonical form is accepted (known version,
    /// flag `0` or `1`, whole IDs strictly ascending), so one set of pins has one encoding.
    ///
    /// # Errors
    ///
    /// [`DriveError::Local`] for anything else (damaged or foreign data).
    pub fn decode(bytes: &[u8]) -> Result<Self, DriveError> {
        let damaged = || DriveError::Local("the offline pins are damaged".to_owned());
        let [version, everything, ids @ ..] = bytes else {
            return Err(damaged());
        };
        let (ids, rest) = ids.as_chunks::<ID_LEN>();
        if *version != PINS_VERSION || !rest.is_empty() {
            return Err(damaged());
        }
        let everything = match everything {
            0 => false,
            1 => true,
            _ => return Err(damaged()),
        };
        let mut nodes = BTreeSet::new();
        let mut last: Option<NodeId> = None;
        for chunk in ids {
            let node = NodeId::from_bytes(*chunk);
            if last.is_some_and(|last| last >= node) {
                return Err(damaged());
            }
            last = Some(node);
            nodes.insert(node);
        }
        Ok(Self { everything, nodes })
    }
}

/// The version byte of [`Pins::encode`].
const PINS_VERSION: u8 = 1;

/// Where a front end keeps this device's offline pins, one record per collection (the daemon
/// brings a file in its state directory, the mobile app its own storage). Pins are not
/// secret, but they say what matters to the user, so a store keeps them on the device.
pub trait PinStore: Send + Sync {
    /// The stored [`Pins::encode`] bytes of `collection`, or `None` if nothing is stored.
    ///
    /// # Errors
    ///
    /// [`DriveError::Local`] if the store fails.
    fn load(&self, collection: CollectionId) -> Result<Option<Vec<u8>>, DriveError>;

    /// Replaces the stored bytes of `collection`; a failed save keeps the earlier ones.
    ///
    /// # Errors
    ///
    /// [`DriveError::Local`] if the store fails.
    fn save(&self, collection: CollectionId, pins: &[u8]) -> Result<(), DriveError>;
}

/// A [`PinStore`] in memory, for tests: pins stored here last one run.
#[derive(Debug, Default)]
pub struct MemoryPinStore {
    records: Mutex<BTreeMap<CollectionId, Vec<u8>>>,
}

impl PinStore for MemoryPinStore {
    fn load(&self, collection: CollectionId) -> Result<Option<Vec<u8>>, DriveError> {
        let records = self.records.lock().map_err(|_| poisoned())?;
        Ok(records.get(&collection).cloned())
    }

    fn save(&self, collection: CollectionId, pins: &[u8]) -> Result<(), DriveError> {
        let mut records = self.records.lock().map_err(|_| poisoned())?;
        records.insert(collection, pins.to_vec());
        Ok(())
    }
}

fn poisoned() -> DriveError {
    DriveError::Local("the pin store lock is poisoned".to_owned())
}

/// This device's pins of `collection` from `store`, without pins of nodes deleted since
/// (nothing stored = nothing pinned).
///
/// # Errors
///
/// [`DriveError::Local`] if the store fails or holds damaged data.
pub fn load_pins(
    store: &impl PinStore,
    collection: CollectionId,
    state: &RemoteState,
) -> Result<Pins, DriveError> {
    let mut pins = match store.load(collection)? {
        Some(bytes) => Pins::decode(&bytes)?,
        None => Pins::new(),
    };
    pins.retain_live(state);
    Ok(pins)
}

/// [`pin_offline`] against the stored pins of `collection`: loads them, applies the change,
/// drops pins of deleted nodes and stores the result. Nothing is stored when `path` is not
/// found.
///
/// # Errors
///
/// [`DriveError::NotFound`] as [`pin_offline`]; [`DriveError::Local`] if the store fails or
/// holds damaged data.
pub fn pin_offline_stored(
    store: &impl PinStore,
    collection: CollectionId,
    state: &RemoteState,
    path: &str,
    keep: bool,
) -> Result<Pins, DriveError> {
    let mut pins = load_pins(store, collection, state)?;
    pin_offline(state, &mut pins, path, keep)?;
    store.save(collection, &pins.encode())?;
    Ok(pins)
}

/// The live entries directly inside the folder at `path`: folders first, then files, each by
/// name.
///
/// # Errors
///
/// [`DriveError::NotFound`] if `path` is invalid, missing, deleted or a file.
pub fn list(state: &RemoteState, path: &str, pins: &Pins) -> Result<Vec<Entry>, DriveError> {
    let folder = resolve(state, &parse_account_path(path)?)?;
    if let Some(node) = folder
        && !is_folder(state, node)
    {
        return Err(DriveError::NotFound);
    }
    let mut entries: Vec<Entry> = state
        .entries
        .iter()
        .filter(|(_, entry)| entry.node.parent == folder)
        .filter_map(|(id, entry)| {
            let (kind, size) = match entry.node.kind {
                RemoteKind::Folder => (EntryKind::Folder, 0),
                RemoteKind::File { size, .. } => (EntryKind::File, size),
                RemoteKind::Deleted => return None,
            };
            let modified = entry
                .file
                .as_ref()
                .map_or(0, |file| file.mtime_ms.div_euclid(1000));
            Some(Entry {
                name: entry.node.name.as_str().to_owned(),
                kind,
                size,
                modified,
                offline: pins.is_offline(state, *id),
            })
        })
        .collect();
    entries.sort_by(|a, b| match (a.kind, b.kind) {
        (EntryKind::Folder, EntryKind::File) => Ordering::Less,
        (EntryKind::File, EntryKind::Folder) => Ordering::Greater,
        _ => a.name.cmp(&b.name),
    });
    Ok(entries)
}

/// Pins or unpins `path` in `pins`; the root pins the whole account.
///
/// # Errors
///
/// [`DriveError::NotFound`] if `path` is invalid, missing or deleted.
pub fn pin_offline(
    state: &RemoteState,
    pins: &mut Pins,
    path: &str,
    keep: bool,
) -> Result<(), DriveError> {
    let node = resolve(state, &parse_account_path(path)?)?;
    pins.set(node, keep);
    Ok(())
}

#[cfg(test)]
mod tests {
    use oxisoft_drive_core::{FileMeta, RemoteEntry, RemoteNode};
    use oxisoft_drive_proto::{ContentHash, DeviceId, Name, Version};

    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 16])
    }

    fn put(state: &mut RemoteState, node: u8, parent: Option<u8>, name: &str, kind: RemoteKind) {
        let file = matches!(kind, RemoteKind::File { .. }).then(|| FileMeta {
            chunks: Vec::new(),
            mtime_ms: 1_798_761_600_999,
            executable: false,
            epoch: 1,
            content_key: None,
        });
        state.apply(
            id(node),
            RemoteEntry {
                node: RemoteNode {
                    parent: parent.map(id),
                    name: Name::new(name).unwrap(),
                    kind,
                    version: Version {
                        device: DeviceId::from_bytes([1; 16]),
                        counter: 1,
                    },
                },
                file,
                key: None,
                key_gen: 0,
            },
        );
    }

    fn file(size: u64) -> RemoteKind {
        RemoteKind::File {
            content: ContentHash(oxisoft_drive_crypto::hash::hash(b"c")),
            size,
        }
    }

    /// `/Photos/2027/a.jpg`, `/Photos/b.jpg`, `/notes.txt`, `/Old` (deleted), `/Old2/x`
    /// with `/Old2` deleted.
    fn sample() -> RemoteState {
        let mut state = RemoteState::default();
        put(&mut state, 1, None, "Photos", RemoteKind::Folder);
        put(&mut state, 2, Some(1), "2027", RemoteKind::Folder);
        put(&mut state, 3, Some(2), "a.jpg", file(10));
        put(&mut state, 4, Some(1), "b.jpg", file(20));
        put(&mut state, 5, None, "notes.txt", file(3));
        put(&mut state, 6, None, "Old", RemoteKind::Deleted);
        put(&mut state, 7, None, "Old2", RemoteKind::Folder);
        put(&mut state, 8, Some(7), "x", file(1));
        put(&mut state, 7, None, "Old2", RemoteKind::Deleted);
        state
    }

    fn names(entries: &[Entry]) -> Vec<&str> {
        entries.iter().map(|entry| entry.name.as_str()).collect()
    }

    #[test]
    fn paths_parse_with_optional_slashes_and_reject_bad_components() {
        assert!(parse_account_path("/").unwrap().is_root());
        assert!(parse_account_path("").unwrap().is_root());
        for path in ["/Photos/2027", "Photos/2027", "/Photos/2027/"] {
            assert_eq!(parse_account_path(path).unwrap().components().len(), 2);
        }
        for path in ["//", "/a//b", "/a/../b", "/a/./b"] {
            assert_eq!(
                parse_account_path(path),
                Err(DriveError::NotFound),
                "{path}"
            );
        }
    }

    #[test]
    fn listing_shows_live_children_folders_first() {
        let state = sample();
        let pins = Pins::new();
        let root = list(&state, "/", &pins).unwrap();
        assert_eq!(names(&root), ["Photos", "notes.txt"]);
        assert_eq!(root[0].kind, EntryKind::Folder);
        assert_eq!((root[0].size, root[0].modified), (0, 0));
        assert_eq!(root[1].kind, EntryKind::File);
        assert_eq!((root[1].size, root[1].modified), (3, 1_798_761_600));
        assert!(!root[1].offline);
        let photos = list(&state, "/Photos", &pins).unwrap();
        assert_eq!(names(&photos), ["2027", "b.jpg"]);
        assert_eq!(
            names(&list(&state, "Photos/2027/", &pins).unwrap()),
            ["a.jpg"]
        );
    }

    // A file, a deleted node, a child of a deleted folder, a missing name and an invalid
    // path all answer NotFound, with nothing that names the path.
    #[test]
    fn unknown_deleted_and_file_paths_are_not_found() {
        let state = sample();
        let pins = Pins::new();
        for path in [
            "/notes.txt",
            "/Old",
            "/Old2/x",
            "/Nope",
            "/Photos/Nope",
            "/notes.txt/x",
            "/a//b",
        ] {
            assert_eq!(
                list(&state, path, &pins),
                Err(DriveError::NotFound),
                "{path}"
            );
        }
    }

    #[test]
    fn duplicate_live_names_resolve_to_the_lowest_node() {
        let mut state = sample();
        put(&mut state, 9, None, "Dup", RemoteKind::Folder);
        put(&mut state, 10, Some(9), "in9", file(1));
        put(&mut state, 11, None, "Dup", RemoteKind::Folder);
        put(&mut state, 12, Some(11), "in11", file(1));
        let path = parse_account_path("/Dup").unwrap();
        assert_eq!(resolve(&state, &path), Ok(Some(id(9))));
        assert_eq!(names(&list(&state, "/Dup", &Pins::new()).unwrap()), ["in9"]);
    }

    #[test]
    fn a_pinned_folder_keeps_everything_below_it_offline_and_follows_moves() {
        let mut state = sample();
        let mut pins = Pins::new();
        pin_offline(&state, &mut pins, "/Photos/2027", true).unwrap();
        let listed = |state: &RemoteState, pins: &Pins, path| {
            list(state, path, pins)
                .unwrap()
                .into_iter()
                .map(|entry| (entry.name, entry.offline))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            listed(&state, &pins, "/Photos"),
            [("2027".to_owned(), true), ("b.jpg".to_owned(), false)]
        );
        assert_eq!(
            listed(&state, &pins, "/Photos/2027"),
            [("a.jpg".to_owned(), true)]
        );
        // Unpinning a file inside the pinned folder does not override the folder.
        pin_offline(&state, &mut pins, "/Photos/2027/a.jpg", false).unwrap();
        assert!(pins.is_offline(&state, id(3)));
        // The pin is by node: renamed and moved to the root, it stays pinned.
        put(&mut state, 2, None, "Archive", RemoteKind::Folder);
        assert_eq!(
            listed(&state, &pins, "/Archive"),
            [("a.jpg".to_owned(), true)]
        );
        // Unpinned, nothing is offline any more.
        pin_offline(&state, &mut pins, "/Archive", false).unwrap();
        assert!(!pins.is_offline(&state, id(3)));
        assert_eq!(pins.nodes().count(), 0);
    }

    #[test]
    fn the_root_pin_keeps_the_whole_account_offline() {
        let state = sample();
        let mut pins = Pins::new();
        pin_offline(&state, &mut pins, "/", true).unwrap();
        assert!(pins.everything());
        assert!(
            list(&state, "/Photos/2027", &pins)
                .unwrap()
                .iter()
                .all(|e| e.offline)
        );
        pin_offline(&state, &mut pins, "", false).unwrap();
        assert!(!pins.everything());
        assert!(!pins.is_offline(&state, id(3)));
    }

    #[test]
    fn pins_of_missing_paths_fail_and_deleted_pins_are_dropped() {
        let mut state = sample();
        let mut pins = Pins::new();
        assert_eq!(
            pin_offline(&state, &mut pins, "/Old", true),
            Err(DriveError::NotFound)
        );
        pin_offline(&state, &mut pins, "/notes.txt", true).unwrap();
        pin_offline(&state, &mut pins, "/Photos", true).unwrap();
        put(&mut state, 5, None, "notes.txt", RemoteKind::Deleted);
        pins.retain_live(&state);
        assert_eq!(pins.nodes().collect::<Vec<_>>(), [id(1)]);
    }

    // A damaged state whose parents form a cycle must not hang the offline check.
    #[test]
    fn a_parent_cycle_ends_the_offline_walk() {
        let mut state = RemoteState::default();
        put(&mut state, 1, Some(2), "a", RemoteKind::Folder);
        put(&mut state, 2, Some(1), "b", RemoteKind::Folder);
        let mut pins = Pins::new();
        pins.set(Some(id(9)), true);
        assert!(!pins.is_offline(&state, id(1)));
        pins.set(Some(id(2)), true);
        assert!(pins.is_offline(&state, id(1)));
    }

    #[test]
    fn pins_encode_canonically_and_round_trip() {
        let mut pins = Pins::new();
        assert_eq!(pins.encode(), [1, 0]);
        pins.set(Some(id(9)), true);
        pins.set(Some(id(2)), true);
        pins.set(None, true);
        let bytes = pins.encode();
        assert_eq!(bytes.len(), 2 + 2 * ID_LEN);
        assert_eq!(&bytes[..3], &[1, 1, 2]);
        assert_eq!(bytes[2 + ID_LEN], 9);
        assert_eq!(Pins::decode(&bytes), Ok(pins));
        assert_eq!(Pins::decode(&[1, 0]), Ok(Pins::new()));
    }

    #[test]
    fn damaged_pins_are_refused_without_names() {
        let ids = |nodes: [u8; 2]| nodes.map(|n| *id(n).as_bytes()).concat();
        let with = |head: &[u8], ids: &[u8]| [head, ids].concat();
        let two = ids([2, 9]);
        assert!(Pins::decode(&with(&[1, 0], &two)).is_ok());
        for bad in [
            Vec::new(),
            vec![1],
            vec![2, 0],
            vec![0, 0],
            vec![1, 2],
            with(&[1, 0], &two[..=ID_LEN]),
            with(&[1, 0], &ids([9, 2])),
            with(&[1, 0], &ids([2, 2])),
        ] {
            assert_eq!(
                Pins::decode(&bad),
                Err(DriveError::Local("the offline pins are damaged".to_owned())),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn stored_pins_survive_per_collection_and_drop_deleted_nodes() {
        let state = sample();
        let store = MemoryPinStore::default();
        let photos = CollectionId::from_bytes([1; 16]);
        let other = CollectionId::from_bytes([2; 16]);
        assert_eq!(load_pins(&store, photos, &state), Ok(Pins::new()));

        let pins = pin_offline_stored(&store, photos, &state, "/Photos", true).unwrap();
        assert!(pins.is_offline(&state, id(3)));
        assert_eq!(load_pins(&store, photos, &state), Ok(pins.clone()));
        assert_eq!(load_pins(&store, other, &state), Ok(Pins::new()));

        // Not found: the store keeps what it had.
        assert_eq!(
            pin_offline_stored(&store, photos, &state, "/nope", true),
            Err(DriveError::NotFound)
        );
        assert_eq!(store.load(photos).unwrap(), Some(pins.encode()));

        // A pin of a node deleted since is dropped on load and on the next save.
        let mut later = state.clone();
        put(&mut later, 1, None, "Photos", RemoteKind::Deleted);
        assert_eq!(load_pins(&store, photos, &later), Ok(Pins::new()));
        let pins = pin_offline_stored(&store, photos, &later, "/notes.txt", true).unwrap();
        assert_eq!(pins.nodes().collect::<Vec<_>>(), [id(5)]);
        assert_eq!(store.load(photos).unwrap(), Some(pins.encode()));

        // Unpinning stores the empty set; damaged bytes are refused.
        let pins = pin_offline_stored(&store, photos, &later, "/notes.txt", false).unwrap();
        assert_eq!(pins, Pins::new());
        assert_eq!(store.load(photos).unwrap(), Some(vec![1, 0]));
        store.save(photos, &[7]).unwrap();
        assert!(matches!(
            load_pins(&store, photos, &later),
            Err(DriveError::Local(_))
        ));
    }
}
