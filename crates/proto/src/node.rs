//! Node records (crypto design §7, node keys docs/node-keys.md): one change to one file or
//! folder.
//!
//! The server sees the node ID, the referenced chunk IDs (decision D4), a fixed-size sealed
//! locator and the sealed payload. Everything else (parent, name, kind, size, times, versions,
//! the node's own key) is inside the payload, which is CBOR, Padmé-padded, and encrypted with
//! the PARENT folder's [`NodeKey`] (the collection root key for a node in the root). That AEAD
//! is the wrap of the node's own key (DR-121): holding a folder's key reads its subtree and
//! nothing above it, so any branch can be shared later without re-encryption.
//!
//! The locator holds the parent ID under the collection [`MetaKey`], so a full reader knows
//! which key opens the payload while the server still can't see the tree shape.

use std::fmt;

use minicbor::decode::{Decoder, Error as DecodeError};
use minicbor::encode::{Encoder, Error as EncodeError, Write};
use minicbor::{Decode, Encode};
use oxisoft_drive_chunking::padme;
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::aead;
use oxisoft_drive_crypto::keys::{FileKey, MetaKey, NODE_KEY_LEN, NodeKey};
use zeroize::{Zeroize, Zeroizing};

use crate::cbor::{self, fixed};
use crate::ids::ID_LEN;
use crate::{ChunkId, CollectionId, ContentHash, Name, NodeId, ProtoError, Seq, Version};

/// Node payload format version written by this code (2 = per-node keys, DR-121).
pub const NODE_FORMAT: u8 = 2;

const AAD_LABEL: &[u8] = b"oxidrive node v2";
const LOCATOR_AAD_LABEL: &[u8] = b"oxidrive node locator v2";

/// Plaintext length of a locator: a tag byte (0 = collection root, 1 = folder) and a node ID.
const LOCATOR_LEN: usize = 1 + ID_LEN;

/// One change to one node, as stored in a commit.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct NodeRecord {
    /// The node that changed.
    #[n(0)]
    pub node: NodeId,
    /// Chunks the new version references, in order; visible so the server can count
    /// references (D4). Must match the encrypted chunk list.
    #[n(1)]
    pub chunks: Vec<ChunkId>,
    /// The encrypted, padded [`NodePayload`], sealed under the parent folder's key.
    #[cbor(n(2), with = "minicbor::bytes")]
    pub sealed: Vec<u8>,
    /// The parent ID sealed under the collection meta key; the same size for every record.
    #[cbor(n(3), with = "minicbor::bytes")]
    pub locator: Vec<u8>,
}

/// Where a record sits; bound into its encryption so it can't be moved elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordContext {
    /// The collection.
    pub collection: CollectionId,
    /// The sequence number of the commit carrying the record.
    pub seq: Seq,
    /// The key epoch of the meta key used.
    pub epoch: u32,
}

/// The node's own key, carried inside its record payload (DR-121): a folder's [`NodeKey`] or
/// a file's [`FileKey`]. Never printed, zeroed on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordKey([u8; NODE_KEY_LEN]);

impl RecordKey {
    /// The record form of a folder key.
    #[must_use]
    pub fn folder(key: &NodeKey) -> Self {
        Self(*key.to_record_bytes())
    }

    /// The record form of a file key.
    #[must_use]
    pub fn file(key: &FileKey) -> Self {
        Self(*key.to_record_bytes())
    }

    /// A fresh random folder key, in record form.
    pub fn new_folder<R: CryptoRng>(rng: &mut R) -> Self {
        Self::folder(&NodeKey::generate(rng))
    }

    /// A fresh random file key, in record form.
    pub fn new_file<R: CryptoRng>(rng: &mut R) -> Self {
        Self::file(&FileKey::generate(rng))
    }

    /// These bytes read as a folder key. The caller knows from the record's kind that the
    /// node is (or was, for a tombstone's kept key) a folder.
    #[must_use]
    pub const fn to_folder_key(&self) -> NodeKey {
        NodeKey::from_record_bytes(self.0)
    }

    /// These bytes read as a file key.
    #[must_use]
    pub const fn to_file_key(&self) -> FileKey {
        FileKey::from_record_bytes(self.0)
    }
}

impl fmt::Debug for RecordKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecordKey(..)")
    }
}

impl Drop for RecordKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<C> Encode<C> for RecordKey {
    fn encode<W: Write>(&self, e: &mut Encoder<W>, _: &mut C) -> Result<(), EncodeError<W::Error>> {
        e.bytes(&self.0)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for RecordKey {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, DecodeError> {
        fixed(d).map(Self)
    }
}

/// The encrypted part of a node record.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct NodePayload {
    /// Format version; [`NODE_FORMAT`].
    #[n(0)]
    pub format: u8,
    /// The containing folder, or `None` for a node directly in the collection root. Must
    /// match the record's locator.
    #[n(1)]
    pub parent: Option<NodeId>,
    /// The node's name inside its parent.
    #[n(2)]
    pub name: Name,
    /// What the node is now.
    #[n(3)]
    pub kind: NodeKind,
    /// This version.
    #[n(4)]
    pub version: Version,
    /// The version the change was made on; `None` for a new node (sync protocol §1).
    #[n(5)]
    pub base: Option<Version>,
    /// The node's own key: required for a file or folder, absent for a tombstone. A move or
    /// rename keeps it; a copy gets a fresh one (docs/node-keys.md).
    #[n(6)]
    pub key: Option<RecordKey>,
    /// Key generation, raised when a branch's keys are rotated (future unshare or revoke).
    #[n(7)]
    pub key_gen: u32,
}

/// What a node is.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub enum NodeKind {
    /// A file with content.
    #[n(0)]
    File(#[n(0)] FileInfo),
    /// A folder.
    #[n(1)]
    Folder,
    /// A deleted node (a tombstone, sync protocol §7).
    #[n(2)]
    Deleted,
}

/// Metadata and content of one file version.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct FileInfo {
    /// Size in bytes.
    #[n(0)]
    pub size: u64,
    /// Modification time, milliseconds since the Unix epoch (informational).
    #[n(1)]
    pub mtime_ms: i64,
    /// The Unix executable bit.
    #[n(2)]
    pub executable: bool,
    /// Keyed hash of the whole content.
    #[n(3)]
    pub content_hash: ContentHash,
    /// The chunks, in order, with their plaintext lengths.
    #[n(4)]
    pub chunks: Vec<ChunkRef>,
    /// How the chunks are sealed when that differs from this record: set when a key rotation
    /// rewrites the record under a new file key and epoch while the existing chunks stay as
    /// they are (docs/device-revoke.md §4), cleared by the next upload. `None` = the chunks
    /// use the record's own key and epoch.
    #[n(5)]
    pub sealed: Option<ContentSeal>,
}

/// The file key and key epoch an older version's chunks were sealed under.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ContentSeal {
    /// The collection key epoch of the chunks (their keyed IDs and content hash).
    #[n(0)]
    pub epoch: u32,
    /// The file key the chunks were sealed under.
    #[n(1)]
    pub key: RecordKey,
}

/// One chunk of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
pub struct ChunkRef {
    /// The chunk's ID.
    #[n(0)]
    pub id: ChunkId,
    /// Its plaintext length.
    #[n(1)]
    pub len: u32,
}

impl NodePayload {
    /// The chunk IDs this payload references, in order.
    #[must_use]
    pub fn chunk_ids(&self) -> Vec<ChunkId> {
        match &self.kind {
            NodeKind::File(file) => file.chunks.iter().map(|chunk| chunk.id).collect(),
            NodeKind::Folder | NodeKind::Deleted => Vec::new(),
        }
    }

    /// The folder's key, if this is a folder.
    #[must_use]
    pub fn folder_key(&self) -> Option<NodeKey> {
        match (&self.kind, &self.key) {
            (NodeKind::Folder, Some(key)) => Some(NodeKey::from_record_bytes(key.0)),
            _ => None,
        }
    }

    /// The file's key, if this is a file.
    #[must_use]
    pub fn file_key(&self) -> Option<FileKey> {
        match (&self.kind, &self.key) {
            (NodeKind::File(_), Some(key)) => Some(FileKey::from_record_bytes(key.0)),
            _ => None,
        }
    }

    /// Files and folders carry their key, tombstones don't.
    fn key_matches_kind(&self) -> bool {
        matches!(self.kind, NodeKind::Deleted) == self.key.is_none()
    }
}

impl NodeRecord {
    /// Encrypts `payload` as the record for `node` at `context`: the payload under
    /// `parent_key` (the key of `payload.parent`, or the collection root key), the locator
    /// under `meta`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] for a payload over 4 GiB; [`ProtoError::Inconsistent`] if a
    /// file or folder has no key or a tombstone has one.
    pub fn seal<R: CryptoRng>(
        node: NodeId,
        payload: &NodePayload,
        meta: &MetaKey,
        parent_key: &NodeKey,
        rng: &mut R,
        context: &RecordContext,
    ) -> Result<Self, ProtoError> {
        if !payload.key_matches_kind() {
            return Err(ProtoError::Inconsistent("node key"));
        }
        let encoded = Zeroizing::new(cbor::to_vec(payload));
        let len = u32::try_from(encoded.len()).map_err(|_| ProtoError::TooLarge)?;
        let padded = padded_len(len).ok_or(ProtoError::TooLarge)?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(padded));
        plaintext.extend_from_slice(&len.to_le_bytes());
        plaintext.extend_from_slice(&encoded);
        plaintext.resize(padded, 0);
        let sealed = aead::seal(parent_key, rng, &aad(AAD_LABEL, context, node), &plaintext)?;
        let locator = aead::seal(
            meta,
            rng,
            &aad(LOCATOR_AAD_LABEL, context, node),
            &*locator_bytes(payload.parent),
        )?;
        Ok(Self {
            node,
            chunks: payload.chunk_ids(),
            sealed,
            locator,
        })
    }

    /// Reads the parent from the locator: `None` for a node in the collection root. The
    /// caller then opens the record with that parent's key.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Crypto`] if the locator wasn't sealed for this key, node and context;
    /// [`ProtoError::Inconsistent`] for a malformed locator.
    pub fn locate(
        &self,
        meta: &MetaKey,
        context: &RecordContext,
    ) -> Result<Option<NodeId>, ProtoError> {
        let plaintext = aead::open(
            meta,
            &aad(LOCATOR_AAD_LABEL, context, self.node),
            &self.locator,
        )?;
        let malformed = || ProtoError::Inconsistent("locator");
        let bytes: &[u8; LOCATOR_LEN] = plaintext[..].try_into().map_err(|_| malformed())?;
        let (tag, id) = bytes.split_first().ok_or_else(malformed)?;
        let id: [u8; ID_LEN] = id.try_into().map_err(|_| malformed())?;
        match tag {
            0 if id == [0; ID_LEN] => Ok(None),
            1 => Ok(Some(NodeId::from_bytes(id))),
            _ => Err(malformed()),
        }
    }

    /// Decrypts and checks the payload, given the key of the parent named by [`Self::locate`].
    ///
    /// # Errors
    ///
    /// [`ProtoError::Crypto`] if the record wasn't sealed for these keys, node and context;
    /// [`ProtoError::Decode`] or [`ProtoError::UnsupportedFormat`] for a bad payload;
    /// [`ProtoError::Inconsistent`] if the visible chunk list, the locator or the node key
    /// disagrees with the payload.
    pub fn open(
        &self,
        meta: &MetaKey,
        parent_key: &NodeKey,
        context: &RecordContext,
    ) -> Result<NodePayload, ProtoError> {
        let parent = self.locate(meta, context)?;
        let plaintext = aead::open(
            parent_key,
            &aad(AAD_LABEL, context, self.node),
            &self.sealed,
        )?;
        let (len, rest) = plaintext
            .split_first_chunk::<4>()
            .ok_or(ProtoError::Inconsistent("payload length"))?;
        let len = u32::from_le_bytes(*len);
        let (encoded, padding) = rest
            .split_at_checked(len as usize)
            .ok_or(ProtoError::Inconsistent("payload length"))?;
        if padded_len(len) != Some(plaintext.len()) || padding.iter().any(|&byte| byte != 0) {
            return Err(ProtoError::Inconsistent("payload padding"));
        }
        let payload: NodePayload = minicbor::decode(encoded)?;
        if payload.format != NODE_FORMAT {
            return Err(ProtoError::UnsupportedFormat(payload.format));
        }
        if payload.chunk_ids() != self.chunks {
            return Err(ProtoError::Inconsistent("chunk references"));
        }
        if payload.parent != parent {
            return Err(ProtoError::Inconsistent("locator"));
        }
        if !payload.key_matches_kind() {
            return Err(ProtoError::Inconsistent("node key"));
        }
        Ok(payload)
    }
}

fn locator_bytes(parent: Option<NodeId>) -> Zeroizing<[u8; LOCATOR_LEN]> {
    let mut bytes = Zeroizing::new([0; LOCATOR_LEN]);
    if let Some(parent) = parent {
        bytes[0] = 1;
        bytes[1..].copy_from_slice(parent.as_bytes());
    }
    bytes
}

/// Padded plaintext length for an encoded payload of `len` bytes (4-byte length prefix
/// included), or `None` if it wouldn't fit in memory.
fn padded_len(len: u32) -> Option<usize> {
    let prefixed = len.checked_add(4)?;
    usize::try_from(padme(prefixed)).ok()
}

fn aad(label: &[u8], context: &RecordContext, node: NodeId) -> Vec<u8> {
    [
        label,
        context.collection.as_bytes(),
        node.as_bytes(),
        &context.seq.to_le_bytes(),
        &context.epoch.to_le_bytes(),
    ]
    .concat()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::DeviceId;
    use crate::test_util::{damaged, random_bytes, rng};
    use oxisoft_drive_crypto::hash;
    use oxisoft_drive_crypto::keys::CollectionKey;
    use proptest::prelude::*;

    /// The parent folder of the test payloads.
    pub(crate) const PARENT: NodeId = NodeId::from_bytes([1; 16]);

    /// The key of [`PARENT`] in these tests.
    pub(crate) fn parent_key() -> NodeKey {
        NodeKey::from_record_bytes([11; NODE_KEY_LEN])
    }

    pub(crate) fn file_payload(name: &str, chunks: &[&[u8]]) -> NodePayload {
        NodePayload {
            format: NODE_FORMAT,
            parent: Some(PARENT),
            name: Name::new(name).unwrap(),
            kind: NodeKind::File(FileInfo {
                sealed: None,
                size: 42,
                mtime_ms: 1_790_000_000_000,
                executable: false,
                content_hash: ContentHash(hash::hash(b"content")),
                chunks: chunks
                    .iter()
                    .map(|chunk| ChunkRef {
                        id: ChunkId(hash::hash(chunk)),
                        len: 21,
                    })
                    .collect(),
            }),
            version: Version {
                device: DeviceId::from_bytes([2; 16]),
                counter: 3,
            },
            base: None,
            key: Some(RecordKey::file(&FileKey::from_record_bytes(
                [12; NODE_KEY_LEN],
            ))),
            key_gen: 0,
        }
    }

    pub(crate) fn folder_payload(name: &str) -> NodePayload {
        NodePayload {
            kind: NodeKind::Folder,
            key: Some(RecordKey::folder(&NodeKey::from_record_bytes(
                [13; NODE_KEY_LEN],
            ))),
            ..file_payload(name, &[])
        }
    }

    pub(crate) fn context() -> RecordContext {
        RecordContext {
            collection: CollectionId::from_bytes([5; 16]),
            seq: 7,
            epoch: 1,
        }
    }

    fn meta(seed: u8) -> MetaKey {
        CollectionKey::generate(&mut rng(seed), 1).meta()
    }

    #[test]
    fn records_round_trip_and_expose_only_chunk_ids() {
        let meta = meta(1);
        let node = NodeId::from_bytes([9; 16]);
        let mut sizes = Vec::new();
        for payload in [
            file_payload("a.txt", &[b"one", b"two"]),
            folder_payload("dir"),
            NodePayload {
                kind: NodeKind::Deleted,
                key: None,
                base: Some(Version {
                    device: DeviceId::from_bytes([4; 16]),
                    counter: 1,
                }),
                ..file_payload("gone", &[])
            },
            NodePayload {
                parent: None,
                ..folder_payload("top")
            },
        ] {
            let parent_key = match payload.parent {
                Some(_) => parent_key(),
                None => CollectionKey::generate(&mut rng(1), 1).root(),
            };
            let record =
                NodeRecord::seal(node, &payload, &meta, &parent_key, &mut rng(2), &context())
                    .unwrap();
            assert_eq!(record.chunks, payload.chunk_ids());
            assert_eq!(record.locate(&meta, &context()).unwrap(), payload.parent);
            assert_eq!(
                record.open(&meta, &parent_key, &context()).unwrap(),
                payload
            );
            let bytes = minicbor::to_vec(&record).unwrap();
            assert_eq!(minicbor::decode::<NodeRecord>(&bytes).unwrap(), record);
            // Neither the name nor the node's key appears in the clear.
            let name = payload.name.as_str().as_bytes();
            assert!(!bytes.windows(name.len()).any(|window| window == name));
            if let Some(key) = &payload.key {
                assert!(!bytes.windows(NODE_KEY_LEN).any(|window| window == key.0));
            }
            sizes.push(record.locator.len());
        }
        // Every locator has the same size: the server can't tell root children apart.
        assert!(sizes.iter().all(|&size| size == sizes[0]));
    }

    #[test]
    fn payload_keys_follow_the_kind() {
        let file = file_payload("f", &[b"c"]);
        assert!(file.file_key().is_some());
        assert!(file.folder_key().is_none());
        let folder = folder_payload("d");
        assert!(folder.folder_key().is_some());
        assert!(folder.file_key().is_none());
        assert_eq!(
            folder.folder_key().unwrap().to_record_bytes(),
            NodeKey::from_record_bytes([13; NODE_KEY_LEN]).to_record_bytes()
        );
        assert_eq!(format!("{:?}", folder.key), "Some(RecordKey(..))");
        // A file or folder without a key, or a tombstone with one, is never sealed.
        for bad in [
            NodePayload { key: None, ..file },
            NodePayload {
                key: None,
                ..folder.clone()
            },
            NodePayload {
                kind: NodeKind::Deleted,
                ..folder
            },
        ] {
            assert_eq!(
                NodeRecord::seal(
                    NodeId::from_bytes([9; 16]),
                    &bad,
                    &meta(1),
                    &parent_key(),
                    &mut rng(2),
                    &context()
                ),
                Err(ProtoError::Inconsistent("node key"))
            );
        }
    }

    #[test]
    fn records_are_bound_to_node_context_and_parent_key() {
        let meta = meta(3);
        let payload = file_payload("a", &[b"x"]);
        let record = NodeRecord::seal(
            NodeId::from_bytes([1; 16]),
            &payload,
            &meta,
            &parent_key(),
            &mut rng(4),
            &context(),
        )
        .unwrap();
        let moved = NodeRecord {
            node: NodeId::from_bytes([2; 16]),
            ..record.clone()
        };
        assert!(matches!(
            moved.open(&meta, &parent_key(), &context()),
            Err(ProtoError::Crypto(_))
        ));
        for other in [
            RecordContext {
                seq: 8,
                ..context()
            },
            RecordContext {
                epoch: 2,
                ..context()
            },
            RecordContext {
                collection: CollectionId::from_bytes([6; 16]),
                ..context()
            },
        ] {
            assert!(matches!(
                record.open(&meta, &parent_key(), &other),
                Err(ProtoError::Crypto(_))
            ));
        }
        // A sibling's key, the root key or the collection's other keys don't open it.
        let collection = CollectionKey::generate(&mut rng(3), 1);
        for wrong in [
            NodeKey::from_record_bytes([13; NODE_KEY_LEN]),
            collection.root(),
        ] {
            assert!(matches!(
                record.open(&meta, &wrong, &context()),
                Err(ProtoError::Crypto(_))
            ));
        }
        assert!(matches!(
            record.open(
                &CollectionKey::generate(&mut rng(9), 1).meta(),
                &parent_key(),
                &context()
            ),
            Err(ProtoError::Crypto(_))
        ));
        let hidden_chunk = NodeRecord {
            chunks: Vec::new(),
            ..record.clone()
        };
        assert_eq!(
            hidden_chunk.open(&meta, &parent_key(), &context()),
            Err(ProtoError::Inconsistent("chunk references"))
        );
        // A locator taken from another record (another node or commit) fails.
        let other = NodeRecord::seal(
            NodeId::from_bytes([3; 16]),
            &payload,
            &meta,
            &parent_key(),
            &mut rng(5),
            &context(),
        )
        .unwrap();
        let swapped = NodeRecord {
            locator: other.locator,
            ..record
        };
        assert!(matches!(
            swapped.open(&meta, &parent_key(), &context()),
            Err(ProtoError::Crypto(_))
        ));
    }

    /// Seals an arbitrary payload plaintext and locator plaintext, to test what `open`
    /// rejects.
    fn forge_with(meta: &MetaKey, plaintext: &[u8], locator: &[u8]) -> NodeRecord {
        let node = NodeId::from_bytes([1; 16]);
        NodeRecord {
            node,
            chunks: Vec::new(),
            sealed: aead::seal(
                &parent_key(),
                &mut rng(5),
                &aad(AAD_LABEL, &context(), node),
                plaintext,
            )
            .unwrap(),
            locator: aead::seal(
                meta,
                &mut rng(6),
                &aad(LOCATOR_AAD_LABEL, &context(), node),
                locator,
            )
            .unwrap(),
        }
    }

    fn forge(meta: &MetaKey, plaintext: &[u8]) -> NodeRecord {
        forge_with(meta, plaintext, &*locator_bytes(Some(PARENT)))
    }

    fn framed(encoded: &[u8], extra: usize) -> Vec<u8> {
        let len = u32::try_from(encoded.len()).unwrap();
        let mut plaintext = len.to_le_bytes().to_vec();
        plaintext.extend_from_slice(encoded);
        plaintext.resize(padded_len(len).unwrap() + extra, 0);
        plaintext
    }

    #[test]
    fn forged_payloads_are_rejected() {
        let meta = meta(6);
        let open = |record: NodeRecord| record.open(&meta, &parent_key(), &context());
        let folder = folder_payload("f");
        let good = cbor::to_vec(&folder);
        assert_eq!(open(forge(&meta, &framed(&good, 0))).unwrap(), folder);

        let inconsistent = |text| Err(ProtoError::Inconsistent(text));
        assert_eq!(open(forge(&meta, &[1, 0])), inconsistent("payload length"));
        assert_eq!(
            open(forge(&meta, &[200, 0, 0, 0, 1])),
            inconsistent("payload length")
        );
        assert_eq!(
            open(forge(&meta, &framed(&good, 64))),
            inconsistent("payload padding")
        );
        // A payload whose padded plaintext has padding bytes, to corrupt one of them.
        let padded = (1..40)
            .map(|len| cbor::to_vec(&folder_payload(&"p".repeat(len))))
            .find(|encoded| framed(encoded, 0).len() > 4 + encoded.len())
            .unwrap();
        let mut dirty = framed(&padded, 0);
        *dirty.last_mut().unwrap() = 1;
        assert_eq!(open(forge(&meta, &dirty)), inconsistent("payload padding"));
        assert!(matches!(
            open(forge(&meta, &framed(&[0xff], 0))),
            Err(ProtoError::Decode(_))
        ));
        let future = cbor::to_vec(&NodePayload {
            format: 9,
            ..folder.clone()
        });
        assert_eq!(
            open(forge(&meta, &framed(&future, 0))),
            Err(ProtoError::UnsupportedFormat(9))
        );
        let keyless = cbor::to_vec(&NodePayload {
            key: None,
            ..folder.clone()
        });
        assert_eq!(
            open(forge(&meta, &framed(&keyless, 0))),
            inconsistent("node key")
        );
        assert_eq!(padded_len(u32::MAX), None);

        // Locators: another parent than the payload's, bad tags, bad lengths.
        let mut elsewhere = [1; LOCATOR_LEN];
        elsewhere[1] = 7;
        let mut root_with_id = [0; LOCATOR_LEN];
        root_with_id[5] = 1;
        let mut bad_tag = [2; LOCATOR_LEN];
        bad_tag[0] = 2;
        assert_eq!(
            open(forge_with(&meta, &framed(&good, 0), &[0; LOCATOR_LEN])),
            inconsistent("locator")
        );
        for locator in [&elsewhere[..], &root_with_id, &bad_tag, &[1; 3], &[]] {
            let record = forge_with(&meta, &framed(&good, 0), locator);
            if locator == elsewhere {
                assert_eq!(
                    record.locate(&meta, &context()),
                    Ok(Some(NodeId::from_bytes({
                        let mut id = [1; ID_LEN];
                        id[0] = 7;
                        id
                    })))
                );
            } else {
                assert_eq!(
                    record.locate(&meta, &context()),
                    Err(ProtoError::Inconsistent("locator"))
                );
            }
            assert_eq!(open(record), inconsistent("locator"));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]
        /// Hostile bytes produce errors, never panics.
        #[test]
        fn random_bytes_never_panic(bytes in random_bytes()) {
            let _ = minicbor::decode::<NodeRecord>(&bytes);
            let _ = minicbor::decode::<NodePayload>(&bytes);
            let _ = minicbor::decode::<NodeKind>(&bytes);
            let _ = minicbor::decode::<FileInfo>(&bytes);
            let _ = minicbor::decode::<ChunkRef>(&bytes);
            let _ = minicbor::decode::<RecordKey>(&bytes);
        }

        /// A record that decrypts fine but holds hostile plaintext (a malicious device with
        /// the keys): the length, padding, locator and payload parsing never panic.
        #[test]
        fn forged_plaintexts_never_panic(plaintext in random_bytes()) {
            let meta = meta(6);
            let _ = forge(&meta, &plaintext).open(&meta, &parent_key(), &context());
            let _ = forge(&meta, &framed(&plaintext, 0)).open(&meta, &parent_key(), &context());
            let _ = forge_with(&meta, &framed(&plaintext, 0), &plaintext)
                .open(&meta, &parent_key(), &context());
        }

        #[test]
        fn damaged_payloads_never_panic(encoded in damaged(
            cbor::to_vec(&file_payload("photo.jpg", &[b"one", b"two"]))
        )) {
            let meta = meta(6);
            let _ = minicbor::decode::<NodePayload>(&encoded);
            let _ = forge(&meta, &framed(&encoded, 0)).open(&meta, &parent_key(), &context());
        }

        #[test]
        fn damaged_records_never_panic(bytes in damaged({
            cbor::to_vec(&NodeRecord::seal(
                NodeId::from_bytes([1; 16]),
                &file_payload("f", &[b"c"]),
                &meta(6),
                &parent_key(),
                &mut rng(7),
                &context(),
            ).unwrap())
        })) {
            let meta = meta(6);
            if let Ok(record) = minicbor::decode::<NodeRecord>(&bytes) {
                let _ = record.open(&meta, &parent_key(), &context());
            }
        }
    }
}
