//! Claiming photos from the write-only inbox (DR-123, docs/photo-inbox.md, "Claiming").
//!
//! A locked device uploads [`InboxItem`]s it can never read back. An unlocked device checks
//! each complete item against its grant and the current device list ([`check_item`]), then
//! turns it into a node record ([`claim_item`]): the node ID is derived from the item ID, so
//! an item seen before (a server replay, or a crash after the claim commit) is never imported
//! twice, and a photo the user deleted is never resurrected.

use std::collections::{BTreeMap, BTreeSet};

use oxisoft_drive_chunking::{ChunkKeys, object_epoch, open_chunk};
use oxisoft_drive_crypto::hash::KeyedHasher;
use oxisoft_drive_crypto::keys::AccountKemKey;
use oxisoft_drive_proto::{
    AccountId, CollectionId, ContentHash, DeviceCertificate, DeviceList, FileInfo, InboxGrant,
    InboxItem, InboxPayload, NODE_FORMAT, Name, NodeId, NodeKind, NodePayload, ProtoError, Signed,
    Version, inbox_node_id,
};

use crate::error::EngineError;
use crate::model::RemoteKind;
use crate::names::conflict_name;
use crate::remote::{CollectionKeys, RemoteState};
use crate::traits::ServerApi;

mod upload;

pub use upload::{InboxUploader, Photo, Uploaded};

/// Tag for a photo whose name is already taken in the library folder: `IMG_1.jpg` becomes
/// `IMG_1 (photo).jpg`, then `IMG_1 (photo 2).jpg`.
const NAME_TAG: &str = "photo";

/// What to do with one complete inbox item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// The node exists in the collection history (live or deleted): the item was claimed
    /// before. Delete the inbox item, import nothing.
    AlreadyClaimed {
        /// The item's node.
        node: NodeId,
    },
    /// The chunks were sealed under an older collection epoch (a rotation happened since the
    /// upload): the content must be downloaded and re-chunked under the current epoch.
    EpochMoved {
        /// The item's node.
        node: NodeId,
        /// The opened payload.
        payload: Box<InboxPayload>,
    },
    /// Ready to commit: one new file record in the library folder.
    Import {
        /// The item's node.
        node: NodeId,
        /// The record to seal under the library folder's key.
        payload: Box<NodePayload>,
    },
}

/// Verifies a listed item: its grant must be signed by `certificate`'s device, name this
/// account and collection, and the device must be trusted in the current `devices` list (a
/// revoked device's items are refused); the item must be signed by the grant's inbox key and
/// name the grant's account, collection and device. `certificate` and `devices` must already
/// be verified against the account.
///
/// A refused item stays in the inbox and is reported ("photos from an untrusted device"),
/// never imported.
///
/// # Errors
///
/// The [`ProtoError`] of the first check that fails.
pub fn check_item(
    item: &Signed<InboxItem>,
    grant: &Signed<InboxGrant>,
    account: AccountId,
    collection: CollectionId,
    certificate: &DeviceCertificate,
    devices: &DeviceList,
) -> Result<InboxItem, ProtoError> {
    let grant = InboxGrant::verify(grant, account, collection, certificate, devices)?;
    InboxItem::verify(item, &grant)
}

/// The node an item becomes. Derived with the `IdKey` of the item's chunk epoch, which never
/// changes for an item, so a claimer finds an earlier claim even after a key rotation.
///
/// # Errors
///
/// [`EngineError::MissingKey`] if this device lacks that epoch's key.
pub fn item_node(keys: &CollectionKeys, item: &InboxItem) -> Result<NodeId, EngineError> {
    Ok(inbox_node_id(&keys.get(item.chunk_epoch)?.id(), item.item))
}

/// Decides how to claim a verified item (from [`check_item`]) into `library` (the photo
/// library folder; `None` = the collection root).
///
/// For an item whose chunks use the current epoch this downloads and opens every content
/// chunk: it proves the content opens under the item's file key, matches the declared chunk
/// lengths and size, and gives the record its content hash (which a locked device cannot
/// compute: the collection `IdKey` is not on it). Nothing is uploaded again. `taken` holds
/// names already used in `library` by other records of the same claim commit.
///
/// # Errors
///
/// [`ProtoError::Inconsistent`] for an item of another collection,
/// [`EngineError::MissingKey`] for a chunk epoch this device lacks,
/// [`EngineError::MissingAccountKey`] for a KEM epoch this device lacks,
/// [`EngineError::MissingNodeKey`] if `library` is not a live folder,
/// [`EngineError::ContentMismatch`] for chunks that don't match the payload, and server,
/// chunk or proto errors.
#[expect(
    clippy::too_many_arguments,
    reason = "each input is a separate piece of state the caller holds"
)]
pub async fn claim_item<S: ServerApi>(
    server: &S,
    collection: CollectionId,
    keys: &CollectionKeys,
    remote: &RemoteState,
    account_kem: &BTreeMap<u32, AccountKemKey>,
    item: &InboxItem,
    library: Option<NodeId>,
    taken: &BTreeSet<Name>,
    version: Version,
) -> Result<Claim, EngineError> {
    if item.collection != collection {
        return Err(ProtoError::Inconsistent("item collection").into());
    }
    let node = item_node(keys, item)?;
    if remote.entries.contains_key(&node) {
        return Ok(Claim::AlreadyClaimed { node });
    }
    let kem = account_kem
        .get(&item.kem_epoch)
        .ok_or(EngineError::MissingAccountKey {
            epoch: item.kem_epoch,
        })?;
    let payload = item.open(kem.secret_key())?;
    if let Some(folder) = library
        && !matches!(
            remote.entries.get(&folder).map(|entry| &entry.node.kind),
            Some(RemoteKind::Folder)
        )
    {
        return Err(EngineError::MissingNodeKey { node: folder });
    }
    if item.chunk_epoch != keys.current().epoch() {
        return Ok(Claim::EpochMoved {
            node,
            payload: Box::new(payload),
        });
    }

    let key = keys.current();
    let chunk_keys = ChunkKeys::new(&payload.file_key(), item.chunk_epoch);
    let mut hasher = KeyedHasher::new(&key.id());
    let mut size: u64 = 0;
    for chunk in &payload.chunks {
        let object = server.get_chunk(collection, chunk.id).await?;
        if object_epoch(&object)? != item.chunk_epoch {
            return Err(EngineError::ContentMismatch);
        }
        let plaintext = open_chunk(&chunk_keys, collection.as_bytes(), &chunk.id.0, &object)?;
        if plaintext.len() != chunk.len as usize {
            return Err(EngineError::ContentMismatch);
        }
        hasher.update(&plaintext);
        size += plaintext.len() as u64;
    }
    if size != payload.size {
        return Err(EngineError::ContentMismatch);
    }

    let name = unique_name(remote, library, taken, &payload.name);
    Ok(Claim::Import {
        node,
        payload: Box::new(NodePayload {
            format: NODE_FORMAT,
            parent: library,
            name,
            kind: NodeKind::File(FileInfo {
                sealed: None,
                size,
                mtime_ms: payload.mtime_ms,
                executable: false,
                content_hash: ContentHash(hasher.finalize()),
                chunks: payload.chunks.clone(),
            }),
            version,
            base: None,
            key: Some(payload.key.clone()),
            key_gen: 0,
        }),
    })
}

/// `name`, or its first `(photo n)` variant not used by a live entry of `parent` or in
/// `taken`.
pub(crate) fn unique_name(
    remote: &RemoteState,
    parent: Option<NodeId>,
    taken: &BTreeSet<Name>,
    name: &Name,
) -> Name {
    let used: BTreeSet<&Name> = remote
        .entries
        .values()
        .filter(|entry| entry.node.parent == parent && entry.node.kind != RemoteKind::Deleted)
        .map(|entry| &entry.node.name)
        .chain(taken)
        .collect();
    if !used.contains(name) {
        return name.clone();
    }
    (1..=u32::MAX)
        .map(|attempt| conflict_name(name, NAME_TAG, attempt))
        .find(|candidate| !used.contains(candidate))
        .unwrap_or_else(|| name.clone())
}

#[cfg(test)]
mod tests;
