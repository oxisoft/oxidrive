//! The collection's state, replayed from verified commits (sync protocol §1, §7).

use std::collections::BTreeMap;

use oxisoft_drive_crypto::keys::{CollectionKey, NodeKey};
use oxisoft_drive_crypto::sign::VerifyingKey;
use oxisoft_drive_proto::api::Head;
use oxisoft_drive_proto::{
    ChunkRef, CollectionId, DeviceId, NodeId, NodeKind, NodePayload, RecordContext, RecordKey,
    verify_chain,
};

use crate::error::EngineError;
use crate::model::{RemoteKind, RemoteNode, RemoteTree};
use crate::traits::{IndexTxn, ServerApi};

/// How many commits to fetch per request.
const PAGE: u32 = 256;

/// What the engine keeps about a file node beyond the tree: how to download it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    /// Its chunks, in order.
    pub chunks: Vec<ChunkRef>,
    /// Modification time to give the downloaded file.
    pub mtime_ms: i64,
    /// Executable bit to give it.
    pub executable: bool,
    /// Key epoch of the chunks: their IDs and the content hash use this epoch's keys. The
    /// record's own epoch unless a key rotation rewrote the record ([`oxisoft_drive_proto::ContentSeal`]).
    pub epoch: u32,
    /// The file key the chunks are sealed under when a key rotation gave the node a new one
    /// (`None` = the node's own key).
    pub content_key: Option<RecordKey>,
}

/// One node as currently committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    /// Parent, name, kind and version.
    pub node: RemoteNode,
    /// For files: how to download them.
    pub file: Option<FileMeta>,
    /// The node's own key (DR-121): a folder's key seals its children's records, a file's
    /// key derives its content keys. A tombstone keeps the key the node had, so records
    /// still sealed under a deleted folder open.
    pub key: Option<RecordKey>,
    /// Key generation of the record (raised by a future branch rotation).
    pub key_gen: u32,
}

impl RemoteEntry {
    /// The entry a decrypted payload (from a record of key epoch `epoch`) describes.
    #[must_use]
    pub fn from_payload(payload: &NodePayload, epoch: u32) -> Self {
        let (kind, file) = match &payload.kind {
            NodeKind::File(info) => (
                RemoteKind::File {
                    content: info.content_hash,
                    size: info.size,
                },
                Some(FileMeta {
                    chunks: info.chunks.clone(),
                    mtime_ms: info.mtime_ms,
                    executable: info.executable,
                    epoch: info.sealed.as_ref().map_or(epoch, |seal| seal.epoch),
                    content_key: info.sealed.as_ref().map(|seal| seal.key.clone()),
                }),
            ),
            NodeKind::Folder => (RemoteKind::Folder, None),
            NodeKind::Deleted => (RemoteKind::Deleted, None),
        };
        Self {
            node: RemoteNode {
                parent: payload.parent,
                name: payload.name.clone(),
                kind,
                version: payload.version,
            },
            file,
            key: payload.key.clone(),
            key_gen: payload.key_gen,
        }
    }
}

/// The collection's keys, one per epoch.
#[derive(Debug)]
pub struct CollectionKeys {
    current: CollectionKey,
    older: BTreeMap<u32, CollectionKey>,
}

impl CollectionKeys {
    /// Keys starting with one epoch.
    #[must_use]
    pub const fn new(key: CollectionKey) -> Self {
        Self {
            current: key,
            older: BTreeMap::new(),
        }
    }

    /// Adds another epoch's key; the newest epoch becomes the current one.
    pub fn add(&mut self, key: CollectionKey) {
        if key.epoch() > self.current.epoch() {
            let previous = std::mem::replace(&mut self.current, key);
            self.older.insert(previous.epoch(), previous);
        } else {
            self.older.insert(key.epoch(), key);
        }
    }

    /// The newest key, used for everything written now.
    #[must_use]
    pub const fn current(&self) -> &CollectionKey {
        &self.current
    }

    /// The key of an epoch.
    ///
    /// # Errors
    ///
    /// [`EngineError::MissingKey`] if this device doesn't have it.
    pub fn get(&self, epoch: u32) -> Result<&CollectionKey, EngineError> {
        if self.current.epoch() == epoch {
            return Ok(&self.current);
        }
        self.older
            .get(&epoch)
            .ok_or(EngineError::MissingKey { epoch })
    }
}

/// The replayed collection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteState {
    /// The newest verified head.
    pub head: Option<Head>,
    /// Every node, including tombstones.
    pub entries: BTreeMap<NodeId, RemoteEntry>,
}

impl RemoteState {
    /// The tree the reconciler compares against.
    #[must_use]
    pub fn tree(&self) -> RemoteTree {
        self.entries
            .iter()
            .map(|(id, entry)| (*id, entry.node.clone()))
            .collect()
    }

    /// A copy for listing (DR-125): the same head, tree and file sizes and times, but no
    /// node key, no content key and no chunk list, so whoever holds it for `list` and
    /// `pin offline` holds nothing that opens a record or a chunk.
    #[must_use]
    pub fn without_keys(&self) -> Self {
        Self {
            head: self.head,
            entries: self
                .entries
                .iter()
                .map(|(id, entry)| {
                    let file = entry.file.as_ref().map(|file| FileMeta {
                        chunks: Vec::new(),
                        mtime_ms: file.mtime_ms,
                        executable: file.executable,
                        epoch: file.epoch,
                        content_key: None,
                    });
                    let listed = RemoteEntry {
                        node: entry.node.clone(),
                        file,
                        key: None,
                        key_gen: entry.key_gen,
                    };
                    (*id, listed)
                })
                .collect(),
        }
    }

    /// Records one committed change. A tombstone carries no key of its own: it keeps the
    /// key the node had.
    pub fn apply(&mut self, node: NodeId, mut entry: RemoteEntry) {
        if entry.key.is_none()
            && let Some(old) = self.entries.get(&node)
        {
            entry.key.clone_from(&old.key);
        }
        self.entries.insert(node, entry);
    }

    /// The key that seals the records of `parent`'s children: the collection root key for
    /// `None`, else the folder's own key.
    ///
    /// # Errors
    ///
    /// [`EngineError::MissingNodeKey`] if `parent` isn't a known folder (or deleted folder)
    /// with a key.
    pub fn parent_key(
        &self,
        parent: Option<NodeId>,
        collection: &CollectionKey,
    ) -> Result<NodeKey, EngineError> {
        let Some(parent) = parent else {
            return Ok(collection.root());
        };
        match self.entries.get(&parent) {
            Some(entry)
                if matches!(entry.node.kind, RemoteKind::Folder | RemoteKind::Deleted)
                    && entry.file.is_none() =>
            {
                entry
                    .key
                    .as_ref()
                    .map(RecordKey::to_folder_key)
                    .ok_or(EngineError::MissingNodeKey { node: parent })
            }
            _ => Err(EngineError::MissingNodeKey { node: parent }),
        }
    }

    /// Fetches, verifies and replays every commit after the known head. Returns the index
    /// transaction recording what changed (remote entries and the new head).
    ///
    /// # Errors
    ///
    /// Server errors, a chain that doesn't verify, a record that doesn't open, or a key epoch
    /// this device doesn't have.
    pub async fn refresh<S: ServerApi>(
        &mut self,
        server: &S,
        collection: CollectionId,
        keys: &CollectionKeys,
        trusted: &BTreeMap<DeviceId, VerifyingKey>,
    ) -> Result<IndexTxn, EngineError> {
        let mut txn = IndexTxn::default();
        loop {
            let after = self.head.map_or(0, |head| head.seq);
            let page = server.commits_after(collection, after, PAGE).await?;
            if page.commits.is_empty() {
                break;
            }
            let previous = self.head.map(|head| (head.seq, head.hash));
            let headers = verify_chain(collection, previous, &page.commits, |device| {
                trusted.get(device).cloned()
            })?;
            for (header, commit) in headers.iter().zip(&page.commits) {
                let collection_key = keys.get(header.epoch)?;
                let meta = collection_key.meta();
                let context = RecordContext {
                    collection,
                    seq: header.seq,
                    epoch: header.epoch,
                };
                for record in commit.records()? {
                    let parent = record.locate(&meta, &context)?;
                    let parent_key = self.parent_key(parent, collection_key)?;
                    let payload = record.open(&meta, &parent_key, &context)?;
                    let entry = RemoteEntry::from_payload(&payload, header.epoch);
                    txn.remote.push((record.node, entry.clone()));
                    self.apply(record.node, entry);
                }
                let head = Head {
                    seq: header.seq,
                    hash: commit.hash(),
                };
                self.head = Some(head);
                txn.head = Some(head);
                txn.chain.push(head);
            }
            if !page.more {
                break;
            }
        }
        Ok(txn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn key(epoch: u32) -> CollectionKey {
        CollectionKey::generate(
            &mut ChaCha20Rng::from_seed([epoch.to_le_bytes()[0]; 32]),
            epoch,
        )
    }

    #[test]
    fn newest_epoch_becomes_current_and_older_ones_stay_reachable() {
        let mut keys = CollectionKeys::new(key(1));
        // An older epoch is kept but never becomes current.
        keys.add(key(0));
        assert_eq!(keys.current().epoch(), 1);
        assert_eq!(keys.get(0).unwrap().epoch(), 0);
        // A newer one takes over; the previous current one stays reachable.
        keys.add(key(3));
        assert_eq!(keys.current().epoch(), 3);
        assert_eq!(keys.get(1).unwrap().epoch(), 1);
        assert_eq!(keys.get(3).unwrap().epoch(), 3);
        assert!(matches!(
            keys.get(2),
            Err(EngineError::MissingKey { epoch: 2 })
        ));
    }

    fn entry(kind: RemoteKind, file: Option<FileMeta>, key: Option<RecordKey>) -> RemoteEntry {
        RemoteEntry {
            node: RemoteNode {
                parent: None,
                name: oxisoft_drive_proto::Name::new("n").unwrap(),
                kind,
                version: oxisoft_drive_proto::Version {
                    device: DeviceId::from_bytes([1; 16]),
                    counter: 1,
                },
            },
            file,
            key,
            key_gen: 0,
        }
    }

    // DR-121: only a folder (or a deleted folder) seals children. A record naming a file, or
    // a folder without a key, as its parent gets no key at all, never the file's key read as
    // a folder key.
    #[test]
    fn only_folders_give_a_parent_key() {
        let collection = key(1);
        let mut rng = ChaCha20Rng::from_seed([9; 32]);
        let folder_key = RecordKey::new_folder(&mut rng);
        let file_key = RecordKey::new_file(&mut rng);
        let id = |n: u8| NodeId::from_bytes([n; 16]);
        let file_meta = FileMeta {
            chunks: Vec::new(),
            mtime_ms: 0,
            executable: false,
            epoch: 1,
            content_key: None,
        };
        let mut state = RemoteState::default();
        state.apply(
            id(1),
            entry(RemoteKind::Folder, None, Some(folder_key.clone())),
        );
        state.apply(
            id(2),
            entry(
                RemoteKind::File {
                    content: oxisoft_drive_proto::ContentHash(oxisoft_drive_crypto::hash::hash(
                        b"f",
                    )),
                    size: 0,
                },
                Some(file_meta.clone()),
                Some(file_key.clone()),
            ),
        );
        state.apply(id(3), entry(RemoteKind::Folder, None, None));
        state.apply(
            id(4),
            entry(RemoteKind::Deleted, Some(file_meta), Some(file_key)),
        );
        state.apply(
            id(5),
            entry(RemoteKind::Folder, None, Some(folder_key.clone())),
        );
        state.apply(id(5), entry(RemoteKind::Deleted, None, None));

        let root = state.parent_key(None, &collection).unwrap();
        assert_eq!(root.to_record_bytes(), collection.root().to_record_bytes());
        let folder = state.parent_key(Some(id(1)), &collection).unwrap();
        assert_eq!(
            folder.to_record_bytes(),
            folder_key.to_folder_key().to_record_bytes()
        );
        // A deleted folder keeps its key, so records still sealed under it open.
        let deleted = state.parent_key(Some(id(5)), &collection).unwrap();
        assert_eq!(deleted.to_record_bytes(), folder.to_record_bytes());
        for n in [2, 3, 4, 6] {
            assert!(
                matches!(
                    state.parent_key(Some(id(n)), &collection),
                    Err(EngineError::MissingNodeKey { node }) if node == id(n)
                ),
                "node {n}"
            );
        }
    }

    // DR-125: the listing copy keeps the tree, sizes and times, and drops every key and
    // chunk list.
    #[test]
    fn the_listing_copy_holds_no_key_and_no_chunk() {
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        let id = |n: u8| NodeId::from_bytes([n; 16]);
        let size = 42;
        let file_meta = FileMeta {
            chunks: vec![ChunkRef {
                id: oxisoft_drive_proto::ChunkId(oxisoft_drive_crypto::hash::hash(b"c")),
                len: 42,
            }],
            mtime_ms: 1_798_761_600_999,
            executable: true,
            epoch: 2,
            content_key: Some(RecordKey::new_file(&mut rng)),
        };
        let mut state = RemoteState::default();
        state.apply(
            id(1),
            entry(
                RemoteKind::Folder,
                None,
                Some(RecordKey::new_folder(&mut rng)),
            ),
        );
        let mut file = entry(
            RemoteKind::File {
                content: oxisoft_drive_proto::ContentHash(oxisoft_drive_crypto::hash::hash(b"f")),
                size,
            },
            Some(file_meta),
            Some(RecordKey::new_file(&mut rng)),
        );
        file.node.parent = Some(id(1));
        file.key_gen = 3;
        state.apply(id(2), file);

        let listed = state.without_keys();
        assert_eq!(listed.head, state.head);
        assert_eq!(listed.tree(), state.tree());
        for (node, entry) in &listed.entries {
            assert!(entry.key.is_none(), "node key of {node:?}");
            assert_eq!(entry.key_gen, state.entries[node].key_gen);
        }
        let meta = listed.entries[&id(2)].file.as_ref().unwrap();
        assert_eq!(meta.chunks, Vec::<ChunkRef>::new());
        assert!(meta.content_key.is_none());
        assert_eq!(meta.mtime_ms, 1_798_761_600_999);
        assert!(meta.executable);
        assert_eq!(meta.epoch, 2);
        assert!(listed.entries[&id(1)].file.is_none());
    }
}
