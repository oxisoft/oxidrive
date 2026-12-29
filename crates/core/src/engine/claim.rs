//! The engine's photo inbox claim pass (DR-123, docs/photo-inbox.md, "Claiming"): list the
//! complete inbox items, verify each ([`check_item`]), decide its claim ([`claim_item`]),
//! commit every import in as few commits as the limits allow, and only then delete the
//! claimed items from the inbox.
//!
//! An item sealed under an older collection epoch (a rotation on revoke happened since the
//! upload) is downloaded, opened and re-chunked under a fresh file key and the current epoch
//! ([`Engine::rechunk`]), then imported like the rest. Rare by design.
//!
//! Order matters for crash safety: an item is deleted only after its node is in an accepted
//! commit (or already was). A crash in between leaves the item listed; the next pass finds
//! its node and just deletes it.

use std::collections::{BTreeMap, BTreeSet};

use oxisoft_drive_chunking::{ChunkKeys, Chunker, object_epoch, open_chunk};
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::hash::KeyedHasher;
use oxisoft_drive_crypto::keys::AccountKemKey;
use oxisoft_drive_proto::{
    AccountId, ChunkId, ChunkRef, ContentHash, DeviceCertificate, DeviceId, DeviceList, FileInfo,
    InboxItem, InboxItemId, InboxPayload, NODE_FORMAT, Name, NodeId, NodeKind, NodePayload,
    RecordKey, Version, inbox_node_id,
};

use super::{Engine, MAX_ATTEMPTS, Pending, SyncReport, UPLOAD_BATCH_BYTES};
use crate::error::EngineError;
use crate::inbox::{Claim, check_item, claim_item, unique_name};
use crate::traits::{Clock, FileSystem, InboxClaimApi, IndexStore, ServerError};

/// Items listed per inbox request.
const LIST_LIMIT: u32 = 100;

/// What the claimer knows about the account. `certificates` and `devices` must already be
/// verified against the account (as for commit verification).
#[derive(Debug)]
pub struct InboxAuthority {
    /// The account.
    pub account: AccountId,
    /// Certificates of the account's devices, by device.
    pub certificates: BTreeMap<DeviceId, DeviceCertificate>,
    /// The current device list: a revoked device's items are refused.
    pub devices: DeviceList,
    /// The account KEM keys this device holds, by epoch.
    pub account_kem: BTreeMap<u32, AccountKemKey>,
    /// The photo library folder (`None` = the collection root).
    pub library: Option<NodeId>,
}

/// What one claim pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimReport {
    /// Items imported as new files, with their nodes.
    pub imported: Vec<(InboxItemId, NodeId)>,
    /// Items that were claimed before (replay or crash after the commit): deleted only.
    pub already_claimed: Vec<InboxItemId>,
    /// Items refused (untrusted or revoked device, bad signature, foreign target, sealed
    /// payload or chunks that don't open or don't match): kept in the inbox and reported,
    /// never imported.
    pub refused: Vec<InboxItemId>,
    /// Imported items (also in `imported`) whose chunks were sealed under an older
    /// collection epoch: re-chunked under a fresh file key and the current epoch.
    pub rechunked: Vec<InboxItemId>,
    /// Commits appended.
    pub commits: usize,
    /// Races lost to other devices before succeeding.
    pub retries: usize,
}

/// Where the photos this device uploaded while locked ended up (docs/photo-inbox.md, "What the
/// server learns, and what it can do"): the unlock check that notices a server dropping items.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadCheck {
    /// Their node is in the collection (live, or deleted by the user): done, forget them.
    pub claimed: Vec<InboxItemId>,
    /// Still complete in the inbox, not claimed yet: keep them on the list.
    pub waiting: Vec<InboxItemId>,
    /// Neither: the server dropped them (or an open item expired before its last chunk).
    /// The app tells the user and uploads those photos again through the normal sync.
    pub missing: Vec<InboxItemId>,
}

impl<F, S, I, C, R> Engine<F, S, I, C, R>
where
    F: FileSystem,
    S: InboxClaimApi,
    I: IndexStore,
    C: Clock,
    R: CryptoRng + Send,
{
    /// Claims every complete inbox item of this collection into `authority.library`.
    ///
    /// The files appear as remote nodes; the next [`Engine::sync_once`] downloads them.
    ///
    /// # Errors
    ///
    /// Server, index and proto errors, [`EngineError::MissingKey`] /
    /// [`EngineError::MissingAccountKey`] for epochs this device lacks,
    /// [`EngineError::MissingNodeKey`] if the library is not a live folder,
    /// [`EngineError::ContentMismatch`] for an item whose chunks don't match it, and
    /// [`EngineError::TooManyRetries`] after repeated commit races.
    pub async fn claim_inbox(
        &mut self,
        authority: &InboxAuthority,
    ) -> Result<ClaimReport, EngineError> {
        let collection = self.config.collection;
        let mut report = ClaimReport::default();
        let listed = self.list_checked(authority, &mut report).await?;
        // Re-chunked content survives a lost commit race: the next attempt reuses it as long
        // as the epoch stayed (its chunks are on the server already).
        let mut rechunked: BTreeMap<InboxItemId, Rechunked> = BTreeMap::new();

        for attempt in 0..MAX_ATTEMPTS {
            report.retries = attempt;
            let txn = self
                .remote
                .refresh(
                    &self.server,
                    collection,
                    &self.config.keys,
                    &super::devices::chain_keys(&self.config.trusted, &self.revoked),
                )
                .await?;
            self.commit_index(txn).await?;

            let mut taken: BTreeSet<Name> = BTreeSet::new();
            let mut pending = Vec::new();
            let mut imported = Vec::new();
            let mut done = Vec::new();
            let mut moved = Vec::new();
            for item in &listed {
                let version = self.next_version();
                match claim_item(
                    &self.server,
                    collection,
                    &self.config.keys,
                    &self.remote,
                    &authority.account_kem,
                    item,
                    authority.library,
                    &taken,
                    version,
                )
                .await
                {
                    // An item that doesn't open or whose content disagrees with it is the
                    // uploader's (or the server's) fault: keep it, report it, claim the rest.
                    Err(error) if refusable(&error) => refuse(&mut report, item.item),
                    Err(error) => return Err(error),
                    Ok(Claim::AlreadyClaimed { .. }) => done.push(item.item),
                    Ok(Claim::EpochMoved { node, payload }) => {
                        match self
                            .import_moved(
                                &mut rechunked,
                                item,
                                &payload,
                                authority.library,
                                &taken,
                                version,
                            )
                            .await
                        {
                            Err(error) if refusable(&error) => refuse(&mut report, item.item),
                            Err(error) => return Err(error),
                            Ok(record) => {
                                taken.insert(record.name.clone());
                                imported.push((item.item, node));
                                moved.push(item.item);
                                pending.push(Pending {
                                    node,
                                    payload: record,
                                    base: None,
                                });
                            }
                        }
                    }
                    Ok(Claim::Import { node, payload }) => {
                        taken.insert(payload.name.clone());
                        imported.push((item.item, node));
                        pending.push(Pending {
                            node,
                            payload: *payload,
                            base: None,
                        });
                    }
                }
            }
            let mut sync = SyncReport::default();
            if !pending.is_empty() && !self.commit_uploads(pending, &mut sync).await? {
                report.commits += sync.commits;
                continue;
            }
            report.commits += sync.commits;
            report.already_claimed = done.clone();
            report.imported = imported;
            report.rechunked = moved;
            for item in done
                .into_iter()
                .chain(report.imported.iter().map(|(item, _)| *item))
            {
                match self.server.delete_inbox_item(collection, item).await {
                    Ok(()) | Err(ServerError::NotFound) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            return Ok(report);
        }
        Err(EngineError::TooManyRetries)
    }

    /// The record of an epoch-moved item: its content re-chunked under the current epoch
    /// (reused from `cache` if an earlier attempt of this pass did it under the same epoch).
    async fn import_moved(
        &mut self,
        cache: &mut BTreeMap<InboxItemId, Rechunked>,
        item: &InboxItem,
        payload: &InboxPayload,
        library: Option<NodeId>,
        taken: &BTreeSet<Name>,
        version: Version,
    ) -> Result<NodePayload, EngineError> {
        let epoch = self.config.keys.current().epoch();
        let fresh = match cache.remove(&item.item) {
            Some(cached) if cached.epoch == epoch => cached,
            _ => self.rechunk(item, payload).await?,
        };
        let record = NodePayload {
            format: NODE_FORMAT,
            parent: library,
            name: unique_name(&self.remote, library, taken, &payload.name),
            kind: NodeKind::File(fresh.info.clone()),
            version,
            base: None,
            key: Some(fresh.key.clone()),
            key_gen: 0,
        };
        cache.insert(item.item, fresh);
        Ok(record)
    }

    /// Downloads an epoch-moved item's content (sealed under its own file key and
    /// `item.chunk_epoch`), checks it against the payload exactly as a current-epoch claim
    /// does, and re-chunks it under a fresh file key and the current epoch, uploading the
    /// chunks the server lacks. The inbox-held chunks are not referenced by the new record.
    ///
    /// # Errors
    ///
    /// [`EngineError::ContentMismatch`] for chunks that don't match the payload, and server,
    /// chunk or proto errors.
    async fn rechunk(
        &mut self,
        item: &InboxItem,
        payload: &InboxPayload,
    ) -> Result<Rechunked, EngineError> {
        let collection = self.config.collection;
        let old = ChunkKeys::new(&payload.file_key(), item.chunk_epoch);
        let key = RecordKey::new_file(&mut self.rng);
        let file_key = key.to_file_key();
        let current = self.config.keys.current();
        let epoch = current.epoch();
        let mut hasher = KeyedHasher::new(&current.id());
        let chunker = Chunker::new(&file_key.chunking(), self.config.chunk_params);
        let max = chunker.params().max() as usize;
        let fresh = ChunkKeys::new(&file_key, epoch);
        let mut chunks = Vec::new();
        let mut batch: Vec<(ChunkId, Vec<u8>)> = Vec::new();
        let mut batch_bytes = 0;
        let mut buffer = Vec::new();
        let mut size: u64 = 0;
        let mut parts = payload.chunks.iter();
        loop {
            let mut eof = false;
            while buffer.len() < max {
                let Some(chunk) = parts.next() else {
                    eof = true;
                    break;
                };
                let object = self.server.get_chunk(collection, chunk.id).await?;
                if object_epoch(&object)? != item.chunk_epoch {
                    return Err(EngineError::ContentMismatch);
                }
                let plaintext = open_chunk(&old, collection.as_bytes(), &chunk.id.0, &object)?;
                if plaintext.len() != chunk.len as usize {
                    return Err(EngineError::ContentMismatch);
                }
                size += plaintext.len() as u64;
                buffer.extend_from_slice(&plaintext);
            }
            let Some(cut) = chunker.next_cut(&buffer, eof) else {
                break;
            };
            let chunk: Vec<u8> = buffer.drain(..cut).collect();
            let id = ChunkId(fresh.chunk_id(&chunk));
            hasher.update(&chunk);
            chunks.push(ChunkRef {
                id,
                len: u32::try_from(chunk.len()).unwrap_or(u32::MAX),
            });
            batch_bytes += chunk.len();
            batch.push((id, chunk));
            if batch_bytes >= UPLOAD_BATCH_BYTES {
                self.flush_chunks(&fresh, std::mem::take(&mut batch))
                    .await?;
                batch_bytes = 0;
            }
        }
        if size != payload.size {
            return Err(EngineError::ContentMismatch);
        }
        self.flush_chunks(&fresh, batch).await?;
        Ok(Rechunked {
            epoch,
            key,
            info: FileInfo {
                sealed: None,
                size,
                mtime_ms: payload.mtime_ms,
                executable: false,
                content_hash: ContentHash(hasher.finalize()),
                chunks,
            },
        })
    }

    /// Checks the items this device uploaded while locked (the app's local list of
    /// [`crate::Uploaded`]) against the collection and the inbox. Run it on unlock, after
    /// [`Engine::claim_inbox`], so this device's own claims count as claimed.
    ///
    /// # Errors
    ///
    /// Server, index and proto errors, and [`EngineError::MissingKey`] for an item's chunk
    /// epoch this device lacks.
    pub async fn check_uploads(
        &mut self,
        uploads: &[crate::Uploaded],
    ) -> Result<UploadCheck, EngineError> {
        let collection = self.config.collection;
        let txn = self
            .remote
            .refresh(
                &self.server,
                collection,
                &self.config.keys,
                &super::devices::chain_keys(&self.config.trusted, &self.revoked),
            )
            .await?;
        self.commit_index(txn).await?;
        let mut listed = BTreeSet::new();
        let mut after = None;
        loop {
            let page = self
                .server
                .inbox_items(collection, after, LIST_LIMIT)
                .await?;
            let full = page.items.len() >= LIST_LIMIT as usize;
            for listing in page.items {
                // Unverified is enough: the server holds the real signed item anyway, so it can
                // always keep listing an item nobody may claim. That shows as waiting (and ages
                // on the app's list), never as claimed.
                let item = listing.item.decode_unverified()?.item;
                after = Some((listing.created_ms, item));
                listed.insert(item);
            }
            if !full {
                break;
            }
        }
        let mut check = UploadCheck::default();
        for upload in uploads {
            let node = inbox_node_id(&self.config.keys.get(upload.chunk_epoch)?.id(), upload.item);
            if self.remote.entries.contains_key(&node) {
                check.claimed.push(upload.item);
            } else if listed.contains(&upload.item) {
                check.waiting.push(upload.item);
            } else {
                check.missing.push(upload.item);
            }
        }
        Ok(check)
    }

    /// Every complete inbox item, verified; refused ones go to `report.refused`.
    async fn list_checked(
        &self,
        authority: &InboxAuthority,
        report: &mut ClaimReport,
    ) -> Result<Vec<InboxItem>, EngineError> {
        let collection = self.config.collection;
        let mut listed = Vec::new();
        let mut after = None;
        loop {
            let page = self
                .server
                .inbox_items(collection, after, LIST_LIMIT)
                .await?;
            let full = page.items.len() >= LIST_LIMIT as usize;
            for listing in page.items {
                let checked = authority
                    .certificates
                    .get(&listing.grant.decode_unverified()?.device)
                    .ok_or(oxisoft_drive_proto::ProtoError::Inconsistent(
                        "inbox grant device",
                    ))
                    .and_then(|certificate| {
                        check_item(
                            &listing.item,
                            &listing.grant,
                            authority.account,
                            collection,
                            certificate,
                            &authority.devices,
                        )
                    });
                after = Some((listing.created_ms, listing.item.decode_unverified()?.item));
                match checked {
                    Ok(item) => listed.push(item),
                    Err(_) => report.refused.push(listing.item.decode_unverified()?.item),
                }
            }
            if !full {
                break;
            }
        }
        Ok(listed)
    }
}

/// An epoch-moved item's content under its new file key.
struct Rechunked {
    /// The collection epoch the new chunks are sealed under.
    epoch: u32,
    /// The new file key, in record form.
    key: RecordKey,
    /// The re-chunked content.
    info: FileInfo,
}

/// An error that is the item's (or the server's) fault, not this device's: the item is kept,
/// reported and never imported, and the rest of the inbox is claimed.
const fn refusable(error: &EngineError) -> bool {
    matches!(
        error,
        EngineError::Proto(_)
            | EngineError::Chunk(_)
            | EngineError::ContentMismatch
            | EngineError::Server(ServerError::NotFound)
    )
}

fn refuse(report: &mut ClaimReport, item: InboxItemId) {
    if !report.refused.contains(&item) {
        report.refused.push(item);
    }
}
