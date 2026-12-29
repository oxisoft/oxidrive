//! The engine's head attestation pass (DR-136, `docs/head-attestations.md` §1, §3, §4):
//! read the other trusted devices' signed heads, compare them with the chain this device
//! verified ([`check_attestations`]), refresh once when one is ahead, backfill the chain of an
//! index older than DR-136, remember new evidence, halt the collection on a fork or
//! withholding alarm, and publish this device's own head (after it moved, else as a heartbeat
//! every [`ATTEST_EVERY_MS`]).
//!
//! A halted device still publishes its last verified head once (no heartbeat): the statement
//! stays true, and it is how the other side of a fork learns about it when this device caught
//! the fork first (design §4).
//!
//! A failed publish never fails the pass: it is reported and tried again next time.

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_proto::api::Head;
use oxisoft_drive_proto::{Commit, DEVICE_FORMAT, DeviceId, HeadAttestation, Signed};

use super::Engine;
use crate::attest::{
    Alarm, AttestInput, AttestReport, BackfillError, backfill_chain, check_attestations,
};
use crate::error::EngineError;
use crate::traits::{Clock, FileSystem, HeadAttestApi, IndexStore, IndexTxn, ServerError};

/// How old this device's last published attestation may get before it publishes the same
/// head again (heartbeat, design §1): without it an idle account would look frozen.
pub const ATTEST_EVERY_MS: u64 = 15 * 60 * 1000;

/// Commits fetched per request while backfilling the chain.
const BACKFILL_PAGE: u32 = 256;

/// What one attestation pass found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeadsReport {
    /// When another trusted device last confirmed this device's head (its signing time,
    /// clamped to now); `None` = nobody did yet.
    pub confirmed_ms: Option<u64>,
    /// Whether a device ahead made the pass refresh once more.
    pub refreshed: bool,
    /// Chain hashes backfilled for an index older than DR-136.
    pub backfilled: usize,
    /// Fetched attestations that were garbage (forged, untrusted, foreign); own and
    /// already-known heads are not counted (for the log).
    pub dropped: usize,
    /// Whether this device published its head in this pass.
    pub published: bool,
    /// Why publishing failed (retried next pass; never fails the pass).
    pub publish_error: Option<ServerError>,
}

impl<F, S, I, C, R> Engine<F, S, I, C, R>
where
    F: FileSystem,
    S: HeadAttestApi,
    I: IndexStore,
    C: Clock,
    R: CryptoRng + Send,
{
    /// One attestation pass; run it after [`Engine::sync_once`] (and on the daemon's poll).
    ///
    /// # Errors
    ///
    /// [`EngineError::Halted`] when a fork or withholding alarm stops the collection (now or
    /// earlier), server and index failures while reading attestations or refreshing, and a
    /// backfill the server serves broken ([`EngineError::Proto`],
    /// [`EngineError::BackfillAnchor`]).
    pub async fn attest_pass(&mut self) -> Result<HeadsReport, EngineError> {
        if let Some(alarm) = self.state.halted {
            self.publish(&mut HeadsReport::default(), true).await;
            return Err(EngineError::Halted(alarm));
        }
        let mut report = HeadsReport::default();
        let fetched = self.server.attestations(self.config.collection).await?;
        let mut verdict = self.check_heads(&fetched, false);
        if !verdict.missing.is_empty() && verdict.alarms.is_empty() {
            report.backfilled = self.backfill().await?;
            verdict = self.check_heads(&fetched, false);
        }
        if !verdict.ahead.is_empty() {
            // An honest race looks the same at first: the other device committed and attested
            // between this device's commit fetch and its attestation fetch.
            let txn = self
                .remote
                .refresh(
                    &self.server,
                    self.config.collection,
                    &self.config.keys,
                    &super::devices::chain_keys(&self.config.trusted, &self.revoked),
                )
                .await?;
            self.commit_index(txn).await?;
            report.refreshed = true;
            verdict = self.check_heads(&fetched, true);
        }
        report.dropped = verdict.dropped;
        report.confirmed_ms = verdict.confirmed_ms;
        // The evidence and the halt land in one transaction: after a crash the collection is
        // either halted with its evidence or not halted at all.
        let halt = verdict.alarms.first().copied();
        self.commit_index(IndexTxn {
            attested: verdict.remember.clone(),
            halt: halt.map(Box::new),
            ..IndexTxn::default()
        })
        .await?;
        if let Some(alarm) = halt {
            self.publish(&mut report, true).await;
            return Err(EngineError::Halted(alarm));
        }
        self.publish(&mut report, false).await;
        Ok(report)
    }

    /// The head this device last published in this process, if any.
    #[must_use]
    pub fn last_published(&self) -> Option<Head> {
        self.published.map(|(head, _)| head)
    }

    /// The alarm that halted this collection, if any (stored in the index, survives restarts).
    #[must_use]
    pub const fn halted(&self) -> Option<Alarm> {
        self.state.halted
    }

    fn check_heads(&self, fetched: &[Signed<HeadAttestation>], retried: bool) -> AttestReport {
        let input = AttestInput {
            collection: self.config.collection,
            own: self.device_id(),
            head: self.state.head,
            chain: &self.state.chain,
            remembered: &self.state.attested,
            trusted: &self.config.trusted,
            now_ms: self.clock.now_ms(),
            retried,
        };
        check_attestations(&input, fetched)
    }

    fn device_id(&self) -> DeviceId {
        DeviceId::from_key(&self.config.signing_key.verifying_key())
    }

    /// Fills the chain hashes below the first recorded one (or below the head of an index
    /// without any): fetches the commits from the start, verifies them as a chain ending at
    /// that commit, and stores their hashes. Returns how many were stored.
    async fn backfill(&mut self) -> Result<usize, EngineError> {
        let anchor = match self.state.chain.first_key_value() {
            Some((seq, hash)) => Head {
                seq: *seq,
                hash: *hash,
            },
            None => match self.state.head {
                Some(head) => head,
                None => return Ok(0),
            },
        };
        let mut commits: Vec<Commit> = Vec::new();
        let mut after = 0;
        while after < anchor.seq {
            let limit = BACKFILL_PAGE.min(u32::try_from(anchor.seq - after).unwrap_or(u32::MAX));
            let page = self
                .server
                .commits_after(self.config.collection, after, limit)
                .await?;
            if page.commits.is_empty() {
                break;
            }
            after += page.commits.len() as u64;
            commits.extend(page.commits);
            if !page.more {
                break;
            }
        }
        commits.truncate(usize::try_from(anchor.seq).unwrap_or(usize::MAX));
        let keys = super::devices::chain_keys(&self.config.trusted, &self.revoked);
        let heads = backfill_chain(self.config.collection, &commits, anchor, |device| {
            keys.get(device).cloned()
        })
        .map_err(|error| match error {
            BackfillError::Chain(proto) => EngineError::Proto(proto),
            BackfillError::Anchor(seq) => EngineError::BackfillAnchor { seq },
        })?;
        let stored = heads.len();
        self.commit_index(IndexTxn {
            chain: heads,
            ..IndexTxn::default()
        })
        .await?;
        Ok(stored)
    }

    /// Signs and posts this device's head when it moved since the last post or the last post
    /// is older than [`ATTEST_EVERY_MS`]; a `halted` device posts each head once, without the
    /// heartbeat. A collection without commits attests nothing.
    async fn publish(&mut self, report: &mut HeadsReport, halted: bool) {
        let Some(head) = self.state.head else {
            return;
        };
        let now = self.clock.now_ms();
        let due = self.published.is_none_or(|(last, at)| {
            last != head || (!halted && now.saturating_sub(at) >= ATTEST_EVERY_MS)
        });
        if !due {
            return;
        }
        let statement = HeadAttestation {
            format: DEVICE_FORMAT,
            collection: self.config.collection,
            seq: head.seq,
            hash: head.hash,
            device: self.device_id(),
            time_ms: now,
        };
        let signed = Signed::sign(&self.config.signing_key, &statement);
        match self.server.attest(self.config.collection, &signed).await {
            Ok(()) => {
                self.published = Some((head, now));
                report.published = true;
            }
            Err(error) => report.publish_error = Some(error),
        }
    }
}
