//! One sync pass of the real engine, as the scheduler sees it ([`crate::schedule::Pass`]).
//!
//! [`EnginePass`] wraps an [`Engine`] over any file system, server, index, clock and
//! random source, so the same code runs on `OsFs` + `HttpServer` + `SqliteIndex` in the
//! daemon and on the testkit doubles in tests. [`outcome`] maps what the engine reports to
//! what the scheduler and `oxidrive status` need (docs/client.md, "Sync loop").

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oxisoft_drive_core::{
    Clock, Engine, EngineError, FileSystem, FsError, HeadAttestApi, HeadsReport, IndexStore, Pause,
    RemoteState, SyncReport,
};
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_proto::{Name, NodeId};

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

    async fn export(&mut self, node: NodeId, target: PathBuf) -> Result<u64, String> {
        let mut part = part_file(&target)?;
        let written = {
            let file = part.as_file_mut();
            self.engine
                .export_file(node, |bytes| {
                    file.write_all(bytes)
                        .map_err(|failure| FsError::Io(failure.to_string()))
                })
                .await
        };
        let written = written.map_err(|failure| match failure {
            EngineError::Fs(FsError::NotFound) => {
                "not found: no file at that path in the collection".to_owned()
            }
            failure => failure.to_string(),
        })?;
        keep_part(part, &target)?;
        Ok(written)
    }

    async fn import(
        &mut self,
        parent: Option<NodeId>,
        name: Name,
        source: PathBuf,
    ) -> Result<u64, String> {
        let mut local = LocalSource::open(&source)?;
        let (mtime_ms, executable) = (local.mtime_ms, local.executable);
        let result = self
            .engine
            .import_file(parent, name, mtime_ms, executable, |limit| {
                local.next(limit)
            })
            .await;
        self.refresh_listing();
        result.map(|_| local.read).map_err(|failure| match failure {
            EngineError::Fs(FsError::NotFound) => {
                "not found: no folder at that path in the collection".to_owned()
            }
            EngineError::Fs(FsError::AlreadyExists) => {
                "the collection already has an entry of that name: choose a new name".to_owned()
            }
            EngineError::Fs(FsError::Changed) => {
                "the local file changed while it was read: nothing was added, try again".to_owned()
            }
            EngineError::Fs(FsError::Io(message)) if message.starts_with(LOCAL_READ) => message,
            failure => failure.to_string(),
        })
    }
}

/// Prefix of the errors reading the local file of an import (they never repeat its path).
const LOCAL_READ: &str = "can't read the local file";

/// The error for a local path that is a folder or another non-file.
const NOT_REGULAR: &str = "the local path is not a regular file";

/// The local file an import reads: a regular file, read in blocks; growing or shrinking
/// while read fails the import ([`FsError::Changed`]), so nothing half-read is committed.
struct LocalSource {
    file: std::fs::File,
    size: u64,
    read: u64,
    mtime_ms: i64,
    executable: bool,
}

impl LocalSource {
    /// Opens `path`. Errors never repeat the path.
    fn open(path: &Path) -> Result<Self, String> {
        if !path.is_absolute() {
            return Err("the local file must be an absolute path".to_owned());
        }
        let file = std::fs::File::open(path).map_err(|failure| match failure.kind() {
            std::io::ErrorKind::NotFound => "no local file at that path".to_owned(),
            // Windows refuses to open a folder as a file (access denied): name it the same
            // as on Unix, where the open works and the metadata check below refuses it.
            _ if path.is_dir() => NOT_REGULAR.to_owned(),
            kind => format!("{LOCAL_READ}: {kind}"),
        })?;
        let meta = file
            .metadata()
            .map_err(|failure| format!("{LOCAL_READ}: {}", failure.kind()))?;
        if !meta.is_file() {
            return Err(NOT_REGULAR.to_owned());
        }
        let mtime_ms = meta
            .modified()
            .ok()
            .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|since| i64::try_from(since.as_millis()).ok())
            .unwrap_or(0);
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let executable = false;
        Ok(Self {
            file,
            size: meta.len(),
            read: 0,
            mtime_ms,
            executable,
        })
    }

    /// Up to `limit` bytes; shorter only at the end of the file.
    fn next(&mut self, limit: usize) -> Result<Vec<u8>, FsError> {
        let mut block = Vec::with_capacity(limit.min(1 << 20));
        (&mut self.file)
            .take(limit as u64)
            .read_to_end(&mut block)
            .map_err(|failure| FsError::Io(format!("{LOCAL_READ}: {}", failure.kind())))?;
        self.read += block.len() as u64;
        let at_end = block.len() < limit;
        if self.read > self.size || (at_end && self.read != self.size) {
            return Err(FsError::Changed);
        }
        Ok(block)
    }
}

/// A private (owner-only) temporary file next to `target`, removed when dropped: an export
/// writes into it and keeps it only once the content hash checked out ([`keep_part`]).
/// Errors never repeat the path.
fn part_file(target: &Path) -> Result<tempfile::NamedTempFile, String> {
    let folder = match target.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => return Err("the target must be a file path inside a folder".to_owned()),
    };
    if target.symlink_metadata().is_ok() {
        return Err(EXISTS.to_owned());
    }
    tempfile::Builder::new()
        .prefix(".oxidrive-get-")
        .suffix(".part")
        .tempfile_in(folder)
        .map_err(|failure| format!("can't write next to the target: {}", failure.kind()))
}

/// Moves a finished `part` to `target` without replacing anything that appeared there
/// meanwhile; on failure the part is removed.
fn keep_part(part: tempfile::NamedTempFile, target: &Path) -> Result<(), String> {
    part.as_file()
        .sync_all()
        .map_err(|failure| format!("can't save the file: {}", failure.kind()))?;
    part.persist_noclobber(target).map(drop).map_err(|failure| {
        if failure.error.kind() == std::io::ErrorKind::AlreadyExists {
            EXISTS.to_owned()
        } else {
            format!("can't save the file: {}", failure.error.kind())
        }
    })
}

/// Why an export refuses its target.
const EXISTS: &str = "the target already exists: choose a new file name";

#[cfg(test)]
mod part_tests {
    use super::*;

    #[test]
    fn a_part_is_kept_only_when_asked_and_never_replaces_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a.txt");
        let mut part = part_file(&target).unwrap();
        part.write_all(b"abc").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = part.as_file().metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "owner only");
        }
        keep_part(part, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"abc");
        // An existing target is refused up front...
        assert_eq!(part_file(&target).unwrap_err(), EXISTS);
        // ...and one that appears while the export runs is not replaced.
        let late = dir.path().join("late.txt");
        let mut part = part_file(&late).unwrap();
        part.write_all(b"new").unwrap();
        std::fs::write(&late, b"theirs").unwrap();
        assert_eq!(keep_part(part, &late).unwrap_err(), EXISTS);
        assert_eq!(std::fs::read(&late).unwrap(), b"theirs");
        // A dropped part leaves nothing behind.
        let dropped = part_file(&dir.path().join("b.txt")).unwrap();
        drop(dropped);
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["a.txt", "late.txt"]);
        // No folder to write into; errors don't repeat the path.
        assert!(part_file(Path::new("a.txt")).is_err());
        let error = part_file(&dir.path().join("gone/secret.txt")).unwrap_err();
        assert!(!error.contains("secret"), "{error}");
    }

    #[test]
    fn a_local_source_reads_blocks_and_fails_when_the_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.txt");
        std::fs::write(&path, b"abcdefg").unwrap();
        let mut source = LocalSource::open(&path).unwrap();
        assert_eq!(source.next(3).unwrap(), b"abc");
        assert_eq!(source.next(3).unwrap(), b"def");
        assert_eq!(source.next(3).unwrap(), b"g");
        assert_eq!(source.read, 7);
        // Grown while read: refused, not half-committed.
        let mut grown = LocalSource::open(&path).unwrap();
        std::fs::write(&path, b"abcdefgh").unwrap();
        assert_eq!(grown.next(3).unwrap(), b"abc");
        assert_eq!(grown.next(3).unwrap(), b"def");
        assert!(matches!(grown.next(3), Err(FsError::Changed)));
        // Shrunk while read.
        let mut shrunk = LocalSource::open(&path).unwrap();
        std::fs::write(&path, b"ab").unwrap();
        assert!(matches!(shrunk.next(3), Err(FsError::Changed)));
        // Relative, missing, folder; errors don't repeat the path.
        for (bad, want) in [
            (
                PathBuf::from("a.txt"),
                "the local file must be an absolute path",
            ),
            (dir.path().join("secret-gone"), "no local file at that path"),
            (
                dir.path().to_path_buf(),
                "the local path is not a regular file",
            ),
        ] {
            let Err(error) = LocalSource::open(&bad) else {
                panic!("opened");
            };
            assert_eq!(error, want);
        }
    }

    /// A folder or file that can't be opened: a folder still says so (as on Windows,
    /// where folders never open as files), a file says it can't be read.
    #[cfg(unix)]
    #[test]
    fn an_unopenable_folder_is_not_a_regular_file_and_an_unopenable_file_is_unreadable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("locked");
        std::fs::create_dir(&folder).unwrap();
        let file = dir.path().join("locked.txt");
        std::fs::write(&file, b"x").unwrap();
        for path in [&folder, &file] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let results = [
            LocalSource::open(&folder).err(),
            LocalSource::open(&file).err(),
        ];
        for path in [&folder, &file] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        if results[1].is_none() {
            // Running as root: permissions don't stop the open, nothing to check.
            return;
        }
        assert_eq!(results[0].as_deref(), Some(NOT_REGULAR));
        assert_eq!(
            results[1].as_deref(),
            Some("can't read the local file: permission denied")
        );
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
