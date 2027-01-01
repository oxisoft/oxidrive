//! One sync pass of the real engine, as the scheduler sees it ([`crate::schedule::Pass`]).
//!
//! [`EnginePass`] wraps an [`Engine`] over any file system, server, index, clock and
//! random source, so the same code runs on `OsFs` + `HttpServer` + `SqliteIndex` in the
//! daemon and on the testkit doubles in tests. [`outcome`] maps what the engine reports to
//! what the scheduler and `oxidrive status` need (docs/client.md, "Sync loop").

use std::sync::Arc;

use oxisoft_drive_core::{
    Clock, Engine, EngineError, FileSystem, HeadAttestApi, HeadsReport, IndexStore, Pause,
    RemoteState, SyncReport,
};
use oxisoft_drive_crypto::CryptoRng;

use crate::schedule::{Pass, PassOutcome};

/// Maps the result of one [`Engine::sync_once`] to a [`PassOutcome`].
///
/// - A mass-delete pause becomes [`PassOutcome::MassDeleteBlocked`]: the scheduler waits
///   for `oxidrive sync --allow-mass-delete`.
/// - A missing folder marker or a malformed remote tree also need the user, but retrying
///   is harmless (a drive that was unmounted comes back), so they are failures with a
///   message that says what to check; the backoff keeps the retries rare.
/// - Storage full (the engine paused content uploads, the rest synced) becomes
///   [`PassOutcome::Full`]: no retries, the scheduler resumes the uploads later.
/// - A halted collection (DR-136 fork or withholding alarm) becomes [`PassOutcome::Halted`]
///   with the evidence: no retries, only the user can resume it.
/// - Any other engine error is a failure with its message.
#[must_use]
pub fn outcome(result: &Result<SyncReport, EngineError>) -> PassOutcome {
    match result {
        Ok(report) => match &report.paused {
            None => report
                .full
                .map_or(PassOutcome::Synced, |source| PassOutcome::Full {
                    storage: source.into(),
                }),
            Some(Pause::MassDelete { deletions }) => PassOutcome::MassDeleteBlocked {
                deletes: u64::try_from(*deletions).unwrap_or(u64::MAX),
            },
            Some(Pause::MarkerMissing) => PassOutcome::Failed(
                "the folder marker .oxidrive/ is missing: is the folder unmounted or moved?"
                    .to_owned(),
            ),
            Some(Pause::CorruptTree(error)) => {
                PassOutcome::Failed(format!("the remote folder tree is malformed: {error:?}"))
            }
        },
        Err(EngineError::Halted(alarm)) => PassOutcome::Halted((*alarm).into()),
        Err(error) => PassOutcome::Failed(error.to_string()),
    }
}

/// Folds the attestation pass that follows a sync into the sync's outcome: a halt wins, any
/// other attestation failure is logged and leaves the outcome alone (the files did sync; the
/// freshness age then simply grows, design section 5).
#[must_use]
pub fn with_heads(outcome: PassOutcome, heads: &Result<HeadsReport, EngineError>) -> PassOutcome {
    match heads {
        Err(EngineError::Halted(alarm)) => PassOutcome::Halted((*alarm).into()),
        Err(error) => {
            tracing::warn!(%error, "head attestation check failed");
            outcome
        }
        Ok(report) => {
            if let Some(error) = &report.publish_error {
                tracing::info!(
                    ?error,
                    "publishing the head attestation failed, retried next pass"
                );
            }
            if report.dropped > 0 {
                tracing::warn!(
                    dropped = report.dropped,
                    "the server sent head attestations that are no evidence"
                );
            }
            outcome
        }
    }
}

/// The engine of one folder, run one pass at a time.
#[derive(Debug)]
pub struct EnginePass<F, S, I, C, R> {
    engine: Engine<F, S, I, C, R>,
    /// The last freshness the attestation pass reported, in seconds since the Unix epoch.
    confirmed: Option<u64>,
    /// The engine's collection without keys, as of the last pass (or the open).
    listing: Arc<RemoteState>,
}

impl<F, S, I, C, R> EnginePass<F, S, I, C, R> {
    /// Wraps an opened engine.
    #[must_use]
    pub fn new(engine: Engine<F, S, I, C, R>) -> Self {
        let listing = Arc::new(engine.listing());
        Self {
            engine,
            confirmed: None,
            listing,
        }
    }

    /// The engine (for inspection and tests).
    #[must_use]
    pub const fn engine(&self) -> &Engine<F, S, I, C, R> {
        &self.engine
    }

    /// Takes a new listing copy when the pass changed the collection (a new head or other
    /// entries); an unchanged one keeps its `Arc`, so the folder view stays as it is.
    fn refresh_listing(&mut self) {
        let listing = self.engine.listing();
        if *self.listing != listing {
            self.listing = Arc::new(listing);
        }
    }
}

impl<F, S, I, C, R> Pass for EnginePass<F, S, I, C, R>
where
    F: FileSystem,
    S: HeadAttestApi,
    I: IndexStore,
    C: Clock,
    R: CryptoRng + Send + Sync,
{
    async fn run(&mut self, allow_mass_delete: bool) -> PassOutcome {
        let result = self.engine.sync_once(allow_mass_delete).await;
        self.refresh_listing();
        let mut outcome = outcome(&result);
        // Check the other devices' signed heads after every pass that reached the server, so a
        // freeze or fork shows up within one pass (DR-136, docs/head-attestations.md).
        if matches!(outcome, PassOutcome::Synced | PassOutcome::Full { .. }) {
            let heads = self.engine.attest_pass().await;
            if let Ok(report) = &heads {
                self.confirmed = report.confirmed_ms.map(|ms| ms / 1000);
            }
            outcome = with_heads(outcome, &heads);
        }
        match &outcome {
            PassOutcome::Synced => {
                if let Ok(report) = &result {
                    tracing::info!(
                        planned = report.planned,
                        commits = report.commits,
                        conflicts = report.conflicts.len(),
                        deferred = report.deferred,
                        "pass done"
                    );
                }
            }
            PassOutcome::MassDeleteBlocked { deletes } => {
                tracing::warn!(
                    deletes,
                    "mass-delete brake: run `oxidrive sync --allow-mass-delete` to confirm"
                );
            }
            PassOutcome::Failed(message) => tracing::warn!(%message, "pass failed"),
            PassOutcome::Full { storage } => {
                tracing::info!(?storage, "pass done, uploads paused: storage full");
            }
            PassOutcome::Halted(alarm) => tracing::warn!(?alarm, "collection halted"),
        }
        outcome
    }

    fn resume_uploads(&mut self) {
        self.engine.resume_uploads();
    }

    fn confirmed(&self) -> Option<u64> {
        self.confirmed
    }

    fn listing(&self) -> Option<Arc<RemoteState>> {
        Some(Arc::clone(&self.listing))
    }
}

#[cfg(test)]
mod tests {
    use oxisoft_drive_core::FsError;
    use oxisoft_drive_proto::api::StorageSource;

    use crate::ipc::FullStorage;

    use super::*;

    fn paused(pause: Pause) -> SyncReport {
        SyncReport {
            paused: Some(pause),
            ..SyncReport::default()
        }
    }

    #[test]
    fn a_clean_report_is_synced() {
        assert_eq!(outcome(&Ok(SyncReport::default())), PassOutcome::Synced);
    }

    #[test]
    fn a_full_storage_is_full_not_failed() {
        for (source, storage) in [
            (StorageSource::Account, FullStorage::Account),
            (StorageSource::Server, FullStorage::Server),
        ] {
            let report = SyncReport {
                full: Some(source),
                ..SyncReport::default()
            };
            assert_eq!(outcome(&Ok(report)), PassOutcome::Full { storage });
        }
        // A brake in the same pass wins: it needs the user.
        let report = SyncReport {
            full: Some(StorageSource::Server),
            ..paused(Pause::MassDelete { deletions: 3 })
        };
        assert_eq!(
            outcome(&Ok(report)),
            PassOutcome::MassDeleteBlocked { deletes: 3 }
        );
    }

    #[test]
    fn a_report_with_conflicts_is_still_synced() {
        let report = SyncReport {
            planned: 3,
            commits: 1,
            deferred: 1,
            ..SyncReport::default()
        };
        assert_eq!(outcome(&Ok(report)), PassOutcome::Synced);
    }

    #[test]
    fn the_mass_delete_pause_blocks_with_the_count() {
        assert_eq!(
            outcome(&Ok(paused(Pause::MassDelete { deletions: 412 }))),
            PassOutcome::MassDeleteBlocked { deletes: 412 }
        );
    }

    #[test]
    fn a_missing_marker_fails_with_a_hint() {
        let PassOutcome::Failed(message) = outcome(&Ok(paused(Pause::MarkerMissing))) else {
            panic!("expected a failure");
        };
        assert!(message.contains("unmounted"), "{message}");
    }

    #[test]
    fn an_engine_error_fails_with_its_message() {
        let error = EngineError::Fs(FsError::Io("disk full".to_owned()));
        let PassOutcome::Failed(message) = outcome(&Err(error)) else {
            panic!("expected a failure");
        };
        assert!(message.contains("disk full"), "{message}");
    }

    #[tokio::test]
    async fn resume_uploads_reaches_the_engine() {
        use oxisoft_drive_core::{FsRules, RelPath, ServerError};
        use oxisoft_drive_testkit::World;

        // DR-134: the scheduler's resume must clear the engine's pause, or a freed server
        // never gets the queued files.
        let world = World::new(FsRules::default(), 0);
        let device = world.device(0).unwrap();
        let fs = device.fs.clone();
        let mut pass = EnginePass::new(device.engine);
        world.server.set_full(Some(ServerError::QuotaExceeded));
        fs.write(&RelPath::parse("a.txt").unwrap(), b"queued");
        assert_eq!(
            pass.run(false).await,
            PassOutcome::Full {
                storage: FullStorage::Account
            }
        );
        world.server.set_full(None);
        // Space is back, but the pause holds until the scheduler resumes uploads.
        assert!(matches!(pass.run(false).await, PassOutcome::Full { .. }));
        pass.resume_uploads();
        assert_eq!(pass.run(false).await, PassOutcome::Synced);
        assert_eq!(pass.engine().full(), None);
    }

    // DR-125: the listing follows the collection: empty at the open, the new file after a
    // pass, the same `Arc` after a pass that changed nothing, and never a key or chunk list.
    #[tokio::test]
    async fn the_listing_follows_the_collection_without_keys() {
        use oxisoft_drive_core::{FsRules, RelPath, RemoteKind};
        use oxisoft_drive_testkit::World;

        let world = World::new(FsRules::default(), 0);
        let device = world.device(0).unwrap();
        let fs = device.fs.clone();
        let mut pass = EnginePass::new(device.engine);
        let opened = pass.listing().unwrap();
        assert_eq!(opened.entries.len(), 0, "nothing synced yet");

        fs.write(&RelPath::parse("a.txt").unwrap(), b"hello");
        assert_eq!(pass.run(false).await, PassOutcome::Synced);
        let synced = pass.listing().unwrap();
        assert!(!Arc::ptr_eq(&opened, &synced));
        let (_, entry) = synced
            .entries
            .iter()
            .find(|(_, entry)| entry.node.name.as_str() == "a.txt")
            .unwrap();
        assert!(matches!(entry.node.kind, RemoteKind::File { size: 5, .. }));
        for entry in synced.entries.values() {
            assert!(entry.key.is_none());
            if let Some(file) = &entry.file {
                assert!(file.chunks.is_empty() && file.content_key.is_none());
            }
        }

        assert_eq!(pass.run(false).await, PassOutcome::Synced);
        assert!(Arc::ptr_eq(&synced, &pass.listing().unwrap()));
    }

    #[test]
    fn a_halt_is_halted_with_the_evidence_not_failed() {
        use oxisoft_drive_core::Alarm;
        use oxisoft_drive_proto::{CommitHash, DeviceId};

        use crate::ipc::HaltAlarm;

        let id = |number| {
            DeviceId::from_key(
                &oxisoft_drive_testkit::World::<oxisoft_drive_testkit::MemServer>::signing_key(
                    number,
                )
                .verifying_key(),
            )
        };
        let alarm = Alarm::Withheld {
            device: id(7),
            seq: 5,
            ours: Some(3),
        };
        let halted = PassOutcome::Halted(HaltAlarm::Withheld {
            device: crate::config::encode_hex(id(7).as_bytes()),
            seq: 5,
            ours: Some(3),
        });
        assert_eq!(outcome(&Err(EngineError::Halted(alarm))), halted);
        // The attestation pass after a sync: a halt wins over the sync's outcome ...
        assert_eq!(
            with_heads(PassOutcome::Synced, &Err(EngineError::Halted(alarm))),
            halted
        );
        let fork = Alarm::Fork {
            device: id(1),
            seq: 2,
            attested: CommitHash(oxisoft_drive_crypto::hash::hash(b"a")),
            ours: CommitHash(oxisoft_drive_crypto::hash::hash(b"b")),
        };
        let PassOutcome::Halted(HaltAlarm::Fork {
            device,
            seq,
            attested,
            ours,
        }) = with_heads(PassOutcome::Synced, &Err(EngineError::Halted(fork)))
        else {
            panic!("expected a fork");
        };
        assert_eq!(device, crate::config::encode_hex(id(1).as_bytes()));
        assert_eq!((device.len(), seq), (32, 2));
        assert_eq!(attested.len(), 64);
        assert_ne!(attested, ours);
        // ... any other attestation failure leaves the files' outcome alone.
        let full = PassOutcome::Full {
            storage: FullStorage::Server,
        };
        let offline = Err(EngineError::Fs(FsError::Io("offline".to_owned())));
        assert_eq!(with_heads(full.clone(), &offline), full);
        assert_eq!(
            with_heads(PassOutcome::Synced, &Ok(HeadsReport::default())),
            PassOutcome::Synced
        );
    }

    #[tokio::test]
    async fn every_pass_checks_the_heads_reports_freshness_and_halts_on_a_fork() {
        use oxisoft_drive_core::{Clock as _, FsRules, HeadAttestApi as _, RelPath};
        use oxisoft_drive_proto::{CommitHash, DEVICE_FORMAT, DeviceId, HeadAttestation, Signed};
        use oxisoft_drive_testkit::{COLLECTION, MemServer, World};

        use crate::ipc::HaltAlarm;

        // DR-136: the daemon's pass runs the attestation pass after the sync.
        let world = World::new(FsRules::default(), 1);
        let a = world.device(0).unwrap();
        let b = world.device(1).unwrap();
        a.fs.write(&RelPath::parse("a.txt").unwrap(), b"one");
        let mut a = EnginePass::new(a.engine);
        let mut b = EnginePass::new(b.engine);
        assert_eq!(a.run(false).await, PassOutcome::Synced);
        assert_eq!(a.confirmed(), None, "nobody confirmed a's head yet");
        assert_eq!(b.run(false).await, PassOutcome::Synced);
        let now = world.clock.now_ms();
        assert_eq!(
            b.confirmed(),
            Some(now / 1000),
            "a published after its pass"
        );
        // Device b's key signs a different hash at seq 1: the server forked a and b.
        let key = World::<MemServer>::signing_key(1);
        let forged = Signed::sign(
            &key,
            &HeadAttestation {
                format: DEVICE_FORMAT,
                collection: COLLECTION,
                seq: 1,
                hash: CommitHash(oxisoft_drive_crypto::hash::hash(b"other chain")),
                device: DeviceId::from_key(&key.verifying_key()),
                time_ms: now + 1,
            },
        );
        world
            .server
            .inner()
            .attest(COLLECTION, &forged)
            .await
            .unwrap();
        let halted = a.run(false).await;
        assert!(
            matches!(&halted, PassOutcome::Halted(HaltAlarm::Fork { seq: 1, .. })),
            "{halted:?}"
        );
        // It stays halted: the next pass refuses before syncing anything.
        assert_eq!(a.run(false).await, halted);
    }
}
