//! One sync pass of the real engine, as the scheduler sees it ([`crate::schedule::Pass`]).
//!
//! [`EnginePass`] wraps an [`Engine`] over any file system, server, index, clock and
//! random source, so the same code runs on `OsFs` + `HttpServer` + `SqliteIndex` in the
//! daemon and on the testkit doubles in tests. [`outcome`] maps what the engine reports to
//! what the scheduler and `oxidrive status` need (docs/client.md, "Sync loop").

use oxisoft_drive_core::{
    Clock, Engine, EngineError, FileSystem, IndexStore, Pause, ServerApi, SyncReport,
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
/// - Any engine error is a failure with its message.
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
        Err(error) => PassOutcome::Failed(error.to_string()),
    }
}

/// The engine of one folder, run one pass at a time.
#[derive(Debug)]
pub struct EnginePass<F, S, I, C, R> {
    engine: Engine<F, S, I, C, R>,
}

impl<F, S, I, C, R> EnginePass<F, S, I, C, R> {
    /// Wraps an opened engine.
    #[must_use]
    pub const fn new(engine: Engine<F, S, I, C, R>) -> Self {
        Self { engine }
    }

    /// The engine (for inspection and tests).
    #[must_use]
    pub const fn engine(&self) -> &Engine<F, S, I, C, R> {
        &self.engine
    }
}

impl<F, S, I, C, R> Pass for EnginePass<F, S, I, C, R>
where
    F: FileSystem,
    S: ServerApi,
    I: IndexStore,
    C: Clock,
    R: CryptoRng + Send + Sync,
{
    async fn run(&mut self, allow_mass_delete: bool) -> PassOutcome {
        let result = self.engine.sync_once(allow_mass_delete).await;
        let outcome = outcome(&result);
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
        }
        outcome
    }

    fn resume_uploads(&mut self) {
        self.engine.resume_uploads();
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
}
