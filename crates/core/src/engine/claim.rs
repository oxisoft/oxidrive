//! The engine's photo inbox claim pass (DR-123, docs/photo-inbox.md, "Claiming"): list the
//! complete inbox items, verify each ([`check_item`]), decide its claim ([`claim_item`]),
//! commit every import in as few commits as the limits allow, and only then delete the
//! claimed items from the inbox.
//!
//! Order matters for crash safety: an item is deleted only after its node is in an accepted
//! commit (or already was). A crash in between leaves the item listed; the next pass finds
//! its node and just deletes it.

use std::collections::{BTreeMap, BTreeSet};

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::keys::AccountKemKey;
use oxisoft_drive_proto::{
    AccountId, DeviceCertificate, DeviceId, DeviceList, InboxItem, InboxItemId, Name, NodeId,
};

use super::{Engine, MAX_ATTEMPTS, Pending, SyncReport};
use crate::error::EngineError;
use crate::inbox::{Claim, check_item, claim_item};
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
    /// Items sealed under an older chunk epoch: they need re-chunking, kept for now.
    pub epoch_moved: Vec<InboxItemId>,
    /// Commits appended.
    pub commits: usize,
    /// Races lost to other devices before succeeding.
    pub retries: usize,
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

        for attempt in 0..MAX_ATTEMPTS {
            report.retries = attempt;
            let txn = self
                .remote
                .refresh(
                    &self.server,
                    collection,
                    &self.config.keys,
                    &self.config.trusted,
                )
                .await?;
            self.commit_index(txn).await?;

            let mut taken: BTreeSet<Name> = BTreeSet::new();
            let mut pending = Vec::new();
            let mut imported = Vec::new();
            let mut done = Vec::new();
            report.epoch_moved.clear();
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
                    Err(
                        EngineError::Proto(_)
                        | EngineError::Chunk(_)
                        | EngineError::ContentMismatch
                        | EngineError::Server(ServerError::NotFound),
                    ) => {
                        if !report.refused.contains(&item.item) {
                            report.refused.push(item.item);
                        }
                    }
                    Err(error) => return Err(error),
                    Ok(Claim::AlreadyClaimed { .. }) => done.push(item.item),
                    Ok(Claim::EpochMoved { .. }) => report.epoch_moved.push(item.item),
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
