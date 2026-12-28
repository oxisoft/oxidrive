//! Node-key rotation after a revoke (docs/device-revoke.md §4, step 5; docs/node-keys.md,
//! "Rotation"): every live folder gets a new `NodeKey` and every live file a new `FileKey`,
//! and its record is rewritten (metadata only) under its parent's new key.
//!
//! A record's `key_gen` is the collection key epoch current when its key was made. A node
//! needs rotating while its `key_gen` is older than the collection's newest epoch.
//!
//! **Top-down, always.** A child record is sealed under its parent folder's key. Sealing a
//! rewritten child under a parent key the revoked device still holds would hand it the child's
//! new key, so a node is only rewritten once its parent is rotated already or is rewritten in
//! the same batch, before it. Any batch limit cuts the walk at a point where everything taken
//! is safe; the next pass continues from the records as they stand (resumable by any trusted
//! device, every step idempotent).
//!
//! Existing chunks stay as they are (the revoked device could have downloaded them already): a
//! rewritten file record carries a [`ContentSeal`] naming the file key and epoch its chunks
//! use, so other devices still open them; the next upload of the file uses the new key and
//! drops the seal.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_proto::{
    ContentSeal, FileInfo, NODE_FORMAT, NodeId, NodeKind, NodePayload, RecordKey, Version,
};

use crate::model::RemoteKind;
use crate::remote::{RemoteEntry, RemoteState};

/// One rewritten record of a node-key rotation, ready to seal and commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedNode {
    /// The node.
    pub node: NodeId,
    /// Its new record: same parent, name and content, a fresh key, `key_gen` = the epoch.
    pub payload: NodePayload,
}

/// Whether `entry`'s key predates the rotation to `epoch`. A key made at epoch `e` has
/// `key_gen = e`; a collection may start at epoch 0, so `0` is an epoch like any other (reading
/// it as "the first epoch" would leave every record of a collection started at 0 unrotated
/// by the first rotation to 1).
const fn stale(entry: &RemoteEntry, epoch: u32) -> bool {
    entry.key_gen < epoch
}

const fn live(entry: &RemoteEntry) -> bool {
    !matches!(entry.node.kind, RemoteKind::Deleted)
}

/// Live nodes that still need a new key at `epoch`, parents before children, each one only
/// when every ancestor up to the root is a live folder (a node under a deleted or unknown
/// folder is left alone: no device can place it, and it is not readable through the tree).
fn order(state: &RemoteState, epoch: u32) -> Vec<NodeId> {
    let mut children: BTreeMap<Option<NodeId>, Vec<NodeId>> = BTreeMap::new();
    for (id, entry) in &state.entries {
        if live(entry) {
            children.entry(entry.node.parent).or_default().push(*id);
        }
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut queue: VecDeque<Option<NodeId>> = VecDeque::from([None]);
    while let Some(parent) = queue.pop_front() {
        for child in children.get(&parent).into_iter().flatten() {
            if !seen.insert(*child) {
                continue;
            }
            let entry = &state.entries[child];
            if stale(entry, epoch) {
                out.push(*child);
            }
            if matches!(entry.node.kind, RemoteKind::Folder) {
                queue.push_back(Some(*child));
            }
        }
    }
    out
}

/// Whether a node-key rotation to `epoch` is still pending: any live node, reachable from the
/// root, whose key is older than `epoch`.
#[must_use]
pub fn node_rotation_pending(state: &RemoteState, epoch: u32) -> bool {
    !order(state, epoch).is_empty()
}

/// The next at most `limit` records of a node-key rotation to `epoch`, parents first. Each
/// gets a fresh key, `key_gen = epoch`, a new version from `next_version` and the committed
/// version as its base. Empty when nothing is left.
///
/// Seal them in order in one push (a child under its parent's new key when the parent is in
/// the same batch); after they are committed, call again for the next batch.
pub fn rotate_node_keys<R: CryptoRng>(
    state: &RemoteState,
    epoch: u32,
    limit: usize,
    mut next_version: impl FnMut() -> Version,
    rng: &mut R,
) -> Vec<RotatedNode> {
    order(state, epoch)
        .into_iter()
        .take(limit)
        .filter_map(|node| {
            let entry = &state.entries[&node];
            let (kind, key) = match (&entry.node.kind, &entry.file) {
                (RemoteKind::Folder, _) => (NodeKind::Folder, RecordKey::new_folder(rng)),
                (RemoteKind::File { content, size }, Some(meta)) => {
                    // The chunks keep the key and epoch they were sealed under; a second
                    // rotation before any new upload keeps the original seal.
                    let chunk_key = meta.content_key.as_ref().or(entry.key.as_ref())?;
                    let info = FileInfo {
                        size: *size,
                        mtime_ms: meta.mtime_ms,
                        executable: meta.executable,
                        content_hash: *content,
                        chunks: meta.chunks.clone(),
                        sealed: Some(ContentSeal {
                            epoch: meta.epoch,
                            key: chunk_key.clone(),
                        }),
                    };
                    (NodeKind::File(info), RecordKey::new_file(rng))
                }
                _ => return None,
            };
            Some(RotatedNode {
                node,
                payload: NodePayload {
                    format: NODE_FORMAT,
                    parent: entry.node.parent,
                    name: entry.node.name.clone(),
                    kind,
                    version: next_version(),
                    base: Some(entry.node.version),
                    key: Some(key),
                    key_gen: epoch,
                },
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
