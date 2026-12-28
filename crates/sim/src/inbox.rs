//! The photo inbox simulator (DR-123, docs/photo-inbox.md): a locked phone uploads photos
//! through core's [`InboxUploader`] over a write-only session while two unlocked devices
//! claim them at random, sync, and delete some of them; the server replays claimed items,
//! drops listed ones, fails inbox calls and commits, and breaks uploads half way. Reproducible from its seed alone, on
//! the in-memory server.
//!
//! Invariants once everything is quiet:
//!
//! 1. **Exactly once:** every photo the server kept (not dropped before a claim) is in the
//!    collection exactly once on every device, unless a user deleted it.
//! 2. **No resurrection:** a deleted photo stays deleted, however often the server replays it.
//! 3. **Nothing foreign:** every photo file holds content the phone uploaded.
//! 4. **Inbox drained:** no item is left in the inbox, and once the server's leases run
//!    out no interrupted upload is left open either; an interrupted photo never shows up.
//! 5. **Unlock check:** the phone's `Engine::check_uploads` calls every upload claimed or
//!    missing, never waiting; claimed ones are held exactly once (or were deleted), and only
//!    an item the server dropped may be missing, held nowhere.
//!
//! No item is ever reported imported twice, and no trusted item is ever refused.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use oxisoft_drive_chunking::ChunkParams;
use oxisoft_drive_core::{
    FsRules, InboxAuthority, InboxClaimApi, InboxUploader, Photo, RelPath, Uploaded,
};
use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::keys::{AccountKemKey, AccountKey, DeviceIdentity};
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::api::InboxListing;
use oxisoft_drive_proto::{
    AccountId, CertificateHash, DEVICE_FORMAT, DeviceCertificate, DeviceEntry, DeviceList,
    INBOX_FORMAT, InboxGrant, InboxItemId, InboxKind, InboxTarget, Name, Signed,
};
use oxisoft_drive_testkit::{
    COLLECTION, Device, MemInbox, ServerFailure, ServerOp, World, block_on,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

use crate::{Config, Failure};

/// What an inbox run did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InboxSummary {
    /// Photos uploaded.
    pub uploads: usize,
    /// Claim passes (failed ones included).
    pub claims: usize,
    /// Items imported (by passes that reported back).
    pub imported: usize,
    /// Replays of claimed items recognised and only deleted.
    pub already_claimed: usize,
    /// Replays put back by the server.
    pub replays: usize,
    /// Listed items the server dropped.
    pub drops: usize,
    /// Photos a user deleted.
    pub deletes: usize,
    /// Claim passes with an injected failure.
    pub faults: usize,
    /// Uploads the unlock check found missing at the last settle (dropped, never claimed).
    pub lost: usize,
    /// Uploads broken off half way (left open until the server's lease ran out).
    pub interrupted: usize,
}

impl std::fmt::Display for InboxSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} uploads, {} claims, {} imported, {} replays ({} recognised), {} drops, \
             {} deletes, {} faults, {} lost, {} interrupted",
            self.uploads,
            self.claims,
            self.imported,
            self.replays,
            self.already_claimed,
            self.drops,
            self.deletes,
            self.faults,
            self.lost,
            self.interrupted
        )
    }
}

const NAMES: [&str; 3] = ["IMG_1.jpg", "IMG_2.jpg", "VID_3.mov"];

struct Run {
    seed: u64,
    config: Config,
    tick: usize,
    rng: ChaCha20Rng,
    world: World,
    devices: Vec<Device>,
    authority: InboxAuthority,
    uploader: InboxUploader,
    inbox: MemInbox,
    /// Every upload, and the content it carried.
    uploads: Vec<(Uploaded, Vec<u8>)>,
    /// Listings the server once completed (what it can replay).
    completed: Vec<InboxListing>,
    /// Items reported imported: a second report of one is a double import.
    imported: BTreeSet<InboxItemId>,
    /// Items the server ever dropped while listed.
    dropped: BTreeSet<InboxItemId>,
    deleted: BTreeSet<Vec<u8>>,
    counter: u64,
    trace: Vec<String>,
    summary: InboxSummary,
}

/// Runs one photo inbox simulation on the in-memory server.
///
/// # Errors
///
/// The first broken invariant or unexpected error, with the trace leading up to it.
pub fn run_inbox(seed: u64, config: Config) -> Result<InboxSummary, Failure> {
    Run::new(seed, config)?.run()
}

impl Run {
    fn new(seed: u64, config: Config) -> Result<Self, Failure> {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let world = World::new(FsRules::default(), 1);
        let fail = |message: String| Failure {
            seed,
            config,
            tick: 0,
            message,
            trace: Vec::new(),
        };
        let devices = (0..2)
            .map(|n| world.device(n))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| fail(format!("device didn't start: {error}")))?;
        let account = AccountId::from_bytes([1; 16]);
        let kem = AccountKemKey::generate(&mut rng);
        let identity = DeviceIdentity::generate(&mut rng);
        let certificate = DeviceCertificate::new(
            account,
            (identity.verifying_key(), identity.kem_public_key()),
            "phone",
            &AccountKey::generate(&mut rng, 0).meta(),
            &mut rng,
            1,
        )
        .map_err(|error| fail(format!("certificate: {error}")))?;
        let inbox_key = SigningKey::generate(&mut rng);
        let grant = Signed::sign(
            identity.signing_key(),
            &InboxGrant {
                format: INBOX_FORMAT,
                account,
                device: certificate.device,
                inbox_key: inbox_key.verifying_key(),
                collection: COLLECTION,
                issued_ms: 1,
            },
        );
        let target = InboxTarget {
            account,
            collection: world.collection,
            device: certificate.device,
            kem_epoch: 0,
            chunk_epoch: 0,
        };
        let params = ChunkParams::new(64, 256, 1024).unwrap_or(ChunkParams::DEFAULT);
        let uploader = InboxUploader::new(target, kem.public_key(), inbox_key, params);
        let authority = InboxAuthority {
            account,
            certificates: BTreeMap::from([(certificate.device, certificate.clone())]),
            devices: DeviceList {
                format: DEVICE_FORMAT,
                account,
                version: 1,
                devices: vec![DeviceEntry {
                    device: certificate.device,
                    certificate: CertificateHash(hash::hash(b"cert")),
                }],
                revoked: vec![],
            },
            account_kem: BTreeMap::from([(0, kem)]),
            library: None,
        };
        let inbox = MemInbox::new(Arc::clone(&world.server), world.collection, grant);
        Ok(Self {
            seed,
            config,
            tick: 0,
            rng,
            world,
            devices,
            authority,
            uploader,
            inbox,
            uploads: Vec::new(),
            completed: Vec::new(),
            imported: BTreeSet::new(),
            dropped: BTreeSet::new(),
            deleted: BTreeSet::new(),
            counter: 0,
            trace: Vec::new(),
            summary: InboxSummary::default(),
        })
    }

    fn fail(&self, message: impl Into<String>) -> Failure {
        Failure {
            seed: self.seed,
            config: self.config,
            tick: self.tick,
            message: message.into(),
            trace: self.trace.clone(),
        }
    }

    fn log(&mut self, line: impl std::fmt::Display) {
        self.trace.push(format!("t{} {line}", self.tick));
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.rng.next_u64() % bound
    }

    fn below_usize(&mut self, bound: usize) -> usize {
        usize::try_from(self.below(bound as u64)).unwrap_or(0)
    }

    fn run(mut self) -> Result<InboxSummary, Failure> {
        for _ in 0..self.config.epochs {
            for _ in 0..self.config.ticks {
                self.tick += 1;
                let elapsed = 1 + self.below(5_000);
                self.world.clock.advance(elapsed);
                self.step()?;
            }
            self.settle()?;
        }
        Ok(self.summary)
    }

    fn step(&mut self) -> Result<(), Failure> {
        match self.below(100) {
            0..25 => self.upload(),
            25..30 => self.interrupted_upload(),
            30..55 => self.claim(false),
            55..65 => self.claim(true),
            65..80 => self.sync(),
            80..88 => {
                self.user_delete();
                Ok(())
            }
            88..95 => {
                self.replay();
                Ok(())
            }
            _ => self.drop_item(),
        }
    }

    fn upload(&mut self) -> Result<(), Failure> {
        self.counter += 1;
        let len = 1 + self.below_usize(900);
        let mut content = format!("photo {} ", self.counter).into_bytes();
        while content.len() < len {
            content.push(u8::try_from(self.below(256)).unwrap_or(0));
        }
        let name = NAMES[self.below_usize(NAMES.len())];
        let name = Name::new(name).map_err(|error| self.fail(format!("name: {error}")))?;
        let now = oxisoft_drive_core::Clock::now_ms(&*self.world.clock);
        let photo = Photo {
            name: &name,
            kind: InboxKind::Photo,
            mtime_ms: 1_790_000_000_000,
            taken_ms: None,
            content: &content,
        };
        let uploaded = block_on(self.uploader.upload(&self.inbox, &mut self.rng, photo, now))
            .map_err(|error| self.fail(format!("upload failed: {error}")))?;
        let listing = self.listed(uploaded.item)?;
        self.log(format_args!(
            "phone uploads {name:?} ({} bytes, {} chunks)",
            content.len(),
            uploaded.chunks_sent
        ));
        self.completed.push(listing);
        self.uploads.push((uploaded, content));
        self.summary.uploads += 1;
        Ok(())
    }

    /// The phone loses the connection after some chunks: the upload fails, the item stays
    /// open and is never listed. The phone keeps nothing to resume with (the file key is
    /// gone), so the photo waits for the normal sync on unlock; here it is simply never
    /// uploaded again, and invariant 3 makes sure no device ever holds it.
    fn interrupted_upload(&mut self) -> Result<(), Failure> {
        self.counter += 1;
        let len = 300 + self.below_usize(900);
        let mut content = format!("photo {} ", self.counter).into_bytes();
        while content.len() < len {
            content.push(u8::try_from(self.below(256)).unwrap_or(0));
        }
        let name = Name::new(NAMES[0]).map_err(|error| self.fail(format!("name: {error}")))?;
        let now = oxisoft_drive_core::Clock::now_ms(&*self.world.clock);
        let photo = Photo {
            name: &name,
            kind: InboxKind::Photo,
            mtime_ms: 1_790_000_000_000,
            taken_ms: None,
            content: &content,
        };
        let puts = self.below_usize(2);
        self.inbox.interrupt_after(puts);
        let listed_before = self.listing()?.len();
        let result = block_on(self.uploader.upload(&self.inbox, &mut self.rng, photo, now));
        // A photo with fewer chunks than the break point uploads whole: disarm the break.
        self.inbox.interrupt_after(usize::MAX);
        match result {
            Err(error) => {
                self.log(format_args!(
                    "phone upload broken after {puts} chunks: {error}"
                ));
                if self.listing()?.len() != listed_before {
                    return Err(self.fail("an interrupted upload was listed"));
                }
                if self.inbox.open_items() == 0 {
                    return Err(self.fail("an interrupted upload left no open item"));
                }
                self.summary.interrupted += 1;
                Ok(())
            }
            Ok(uploaded) => {
                let listing = self.listed(uploaded.item)?;
                self.log(format_args!(
                    "phone uploads {name:?} ({} bytes, {} chunks, before the break)",
                    content.len(),
                    uploaded.chunks_sent
                ));
                self.completed.push(listing);
                self.uploads.push((uploaded, content));
                self.summary.uploads += 1;
                Ok(())
            }
        }
    }

    /// The listing of a complete item, as a claimer sees it.
    fn listed(&self, item: InboxItemId) -> Result<InboxListing, Failure> {
        self.listing()?
            .into_iter()
            .find(|listing| {
                listing
                    .item
                    .decode_unverified()
                    .is_ok_and(|header| header.item == item)
            })
            .ok_or_else(|| self.fail("uploaded item not listed"))
    }

    fn listing(&self) -> Result<Vec<InboxListing>, Failure> {
        block_on(
            self.world
                .server
                .inner()
                .inbox_items(self.world.collection, None, 10_000),
        )
        .map(|items| items.items)
        .map_err(|error| self.fail(format!("listing: {error}")))
    }

    fn claim(&mut self, faulty: bool) -> Result<(), Failure> {
        let d = self.below_usize(self.devices.len());
        if faulty {
            let op = [
                ServerOp::InboxItems,
                ServerOp::DeleteInboxItem,
                ServerOp::Append,
            ][self.below_usize(3)];
            let failure = if self.below(2) == 0 {
                ServerFailure::Unavailable
            } else {
                ServerFailure::LostResponse
            };
            self.world.server.fail_next(op, failure);
            self.log(format_args!("server: next {op:?} fails ({failure:?})"));
            self.summary.faults += 1;
        }
        self.summary.claims += 1;
        let result = block_on(self.devices[d].engine.claim_inbox(&self.authority));
        self.world.server.cancel_failures();
        match result {
            Ok(report) => {
                self.log(format_args!(
                    "d{d} claim: {} imported, {} already claimed, {} refused, {} commits",
                    report.imported.len(),
                    report.already_claimed.len(),
                    report.refused.len(),
                    report.commits
                ));
                if !report.refused.is_empty() {
                    return Err(self.fail(format!("d{d} refused a trusted item")));
                }
                for (item, _) in &report.imported {
                    if !self.imported.insert(*item) {
                        return Err(self.fail(format!("d{d} imported {item:?} twice")));
                    }
                }
                self.summary.imported += report.imported.len();
                self.summary.already_claimed += report.already_claimed.len();
                Ok(())
            }
            Err(error) if faulty => {
                self.log(format_args!("d{d} claim: error {error}"));
                Ok(())
            }
            Err(error) => Err(self.fail(format!("d{d} claim failed: {error}"))),
        }
    }

    fn sync(&mut self) -> Result<(), Failure> {
        let d = self.below_usize(self.devices.len());
        let report = self.devices[d]
            .sync()
            .map_err(|error| self.fail(format!("d{d} sync failed: {error}")))?;
        self.log(format_args!("d{d} sync: {} commits", report.commits));
        Ok(())
    }

    fn user_delete(&mut self) {
        let d = self.below_usize(self.devices.len());
        let files: Vec<(RelPath, Vec<u8>)> = self.devices[d]
            .tree()
            .into_iter()
            .filter_map(|(path, content)| content.map(|content| (path, content)))
            .collect();
        if files.is_empty() {
            return;
        }
        let (path, content) = files[self.below_usize(files.len())].clone();
        self.devices[d].fs.remove(&path);
        self.log(format_args!("d{d} user deletes {path}"));
        self.deleted.insert(content);
        self.summary.deletes += 1;
    }

    /// The server puts a once-completed item back (its chunks are still stored or are
    /// referenced by the collection).
    fn replay(&mut self) {
        if self.completed.is_empty() {
            return;
        }
        let index = self.below_usize(self.completed.len());
        let listing = self.completed[index].clone();
        if self
            .world
            .server
            .inner()
            .put_inbox_item(self.world.collection, listing, vec![])
            .is_ok()
        {
            self.log("server replays an item");
            self.summary.replays += 1;
        }
    }

    /// The server drops a listed item without anyone claiming it.
    fn drop_item(&mut self) -> Result<(), Failure> {
        let listed = self.listing()?;
        if listed.is_empty() {
            return Ok(());
        }
        let listing = &listed[self.below_usize(listed.len())];
        let item = listing
            .item
            .decode_unverified()
            .map_err(|error| self.fail(format!("listed item: {error}")))?
            .item;
        block_on(
            self.world
                .server
                .inner()
                .delete_inbox_item(self.world.collection, item),
        )
        .map_err(|error| self.fail(format!("drop: {error}")))?;
        self.log(format_args!("server drops {item:?}"));
        self.dropped.insert(item);
        self.summary.drops += 1;
        Ok(())
    }

    fn settle(&mut self) -> Result<(), Failure> {
        self.log("settle");
        for d in 0..self.devices.len() {
            let report = block_on(self.devices[d].engine.claim_inbox(&self.authority))
                .map_err(|error| self.fail(format!("d{d} settling claim failed: {error}")))?;
            for (item, _) in &report.imported {
                if !self.imported.insert(*item) {
                    return Err(self.fail(format!("d{d} imported {item:?} twice")));
                }
            }
        }
        for _ in 0..2 {
            for d in 0..self.devices.len() {
                self.devices[d]
                    .sync()
                    .map_err(|error| self.fail(format!("d{d} settling sync failed: {error}")))?;
            }
        }
        let left = self.listing()?.len();
        if left != 0 {
            return Err(self.fail(format!("{left} items left in the inbox")));
        }
        let expired = self.inbox.expire_open();
        self.log(format_args!("server: {expired} open items expire"));
        if self.inbox.open_items() != 0 {
            return Err(self.fail("open items left after expiry"));
        }
        let first = self.devices[0].tree();
        for d in 1..self.devices.len() {
            if self.devices[d].tree() != first {
                return Err(self.fail(format!("d{d} and d0 differ")));
            }
        }
        let mut held: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        for content in first.into_values().flatten() {
            *held.entry(content).or_default() += 1;
        }
        let uploaded: BTreeSet<&Vec<u8>> = self.uploads.iter().map(|(_, c)| c).collect();
        if let Some(foreign) = held.keys().find(|content| !uploaded.contains(content)) {
            return Err(self.fail(format!(
                "foreign content {:?}",
                String::from_utf8_lossy(foreign)
            )));
        }
        // Whether an item reached the collection is the collection's to say (a pass can
        // commit and still fail before its report): the unlock check reads it, and every
        // answer must agree with what the devices hold and what the server did.
        let ups: Vec<Uploaded> = self.uploads.iter().map(|(u, _)| u.clone()).collect();
        let check = block_on(self.devices[0].engine.check_uploads(&ups))
            .map_err(|error| self.fail(format!("unlock check failed: {error}")))?;
        if !check.waiting.is_empty() {
            return Err(self.fail(format!("{} uploads still waiting", check.waiting.len())));
        }
        let claimed: BTreeSet<InboxItemId> = check.claimed.iter().copied().collect();
        let missing: BTreeSet<InboxItemId> = check.missing.iter().copied().collect();
        for (upload, content) in &self.uploads {
            let item = upload.item;
            let count = held.get(content).copied().unwrap_or(0);
            let deleted = self.deleted.contains(content);
            let dropped = self.dropped.contains(&item);
            let fine = match (claimed.contains(&item), missing.contains(&item)) {
                // Exactly once, unless a user deleted it (and then never again).
                (true, false) => count == usize::from(!deleted),
                // Only a dropped item may be missing, and then it is nowhere.
                (false, true) => dropped && count == 0,
                _ => false,
            };
            if !fine {
                return Err(self.fail(format!(
                    "{item:?}: held {count} times, claimed {}, missing {}, dropped {dropped}, \
                     deleted {deleted}",
                    claimed.contains(&item),
                    missing.contains(&item)
                )));
            }
        }
        self.summary.lost = missing.len();
        let line = format!("settled: {}", self.summary);
        self.log(line);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbox_runs_hold_their_invariants() {
        let mut total = InboxSummary::default();
        for seed in 0..40 {
            let summary = run_inbox(
                seed,
                Config {
                    epochs: 3,
                    ticks: 60,
                },
            )
            .unwrap_or_else(|failure| panic!("{failure}"));
            assert!(
                summary.uploads > 0 && summary.claims > 0,
                "seed {seed}: {summary}"
            );
            total.lost += summary.lost;
            total.already_claimed += summary.already_claimed;
            total.interrupted += summary.interrupted;
        }
        // The runs reach the interesting cases: lost items, recognised replays and broken
        // uploads.
        assert!(
            total.lost > 0 && total.already_claimed > 0 && total.interrupted > 0,
            "{total}"
        );
    }

    #[test]
    fn an_inbox_seed_reproduces_its_run() {
        let config = Config {
            epochs: 2,
            ticks: 30,
        };
        assert_eq!(run_inbox(7, config), run_inbox(7, config));
    }
}
