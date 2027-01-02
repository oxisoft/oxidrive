//! The engine: one synced folder of one collection on one device (core executor §1).
//!
//! `sync_once` fetches and verifies new commits, scans the folder, reconciles, and executes
//! the plan. Execution follows the rules in core engine §8: local steps run when their
//! preconditions hold, in passes, with cycles broken through temporary names; the index is
//! updated only for completed steps; uploads are grouped into bounded commits appended with
//! compare-and-swap, and a lost race means fetching and planning again.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use oxisoft_drive_chunking::{
    ChunkKeys, ChunkParams, Chunker, object_epoch, open_chunk, seal_chunk,
};
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::hash::KeyedHasher;
use oxisoft_drive_crypto::keys::FileKey;
use oxisoft_drive_crypto::sign::{SigningKey, VerifyingKey};
use oxisoft_drive_proto::api::{AppendResult, Head, StorageSource};
use oxisoft_drive_proto::{
    ChunkId, ChunkRef, CollectionId, Commit, CommitDraft, ContentHash, DeviceId, FileInfo,
    NODE_FORMAT, Name, NodeId, NodeKind, NodePayload, NodeRecord, RecordContext, RecordKey,
    Version,
};

use crate::error::EngineError;
use crate::model::{BaseEntry, BaseKind, LocalEntry, LocalTree, RemoteKind, Stat};
use crate::node_rotation::{node_rotation_pending, rotate_node_keys};
use crate::path::RelPath;
use crate::plan::{Conflict, Pause, Plan, Skipped, Step};
use crate::reconcile::{MassDeleteBrake, Options, reconcile};
use crate::remote::{CollectionKeys, RemoteEntry, RemoteState};
use crate::scan::{content_hash, marker_path, scan};
use crate::traits::{
    Clock, FileSystem, FsEntry, FsError, IndexState, IndexStore, IndexTxn, ServerApi,
};

mod claim;
mod devices;
mod heads;

pub use claim::{ClaimReport, InboxAuthority, UploadCheck};
pub use devices::{AccountTrust, DevicesReport};
pub use heads::{ATTEST_EVERY_MS, HeadsReport};

/// How often a sync attempt fetches and plans again after losing a commit race.
const MAX_ATTEMPTS: usize = 8;
/// Largest number of records per commit (decision X2).
const MAX_RECORDS: usize = 1000;
/// Largest total size of sealed records per commit (decision X2).
const MAX_COMMIT_BYTES: usize = 1024 * 1024;
/// Bytes read per file request while chunking.
const READ_BLOCK: usize = 1024 * 1024;
/// Plaintext held before asking the server which chunks it lacks.
const UPLOAD_BATCH_BYTES: usize = 32 * 1024 * 1024;

/// Ignore rules: path and whether it is a folder.
pub type IgnoreRule = Box<dyn Fn(&RelPath, bool) -> bool + Send + Sync>;
/// The conflict tag for a moment (milliseconds since the Unix epoch).
pub type ConflictTag = Box<dyn Fn(u64) -> String + Send + Sync>;

/// Everything the engine needs to know besides its traits.
pub struct EngineConfig {
    /// The collection this folder syncs.
    pub collection: CollectionId,
    /// This device's signing key (commits), shared with its server session.
    pub signing_key: Arc<SigningKey>,
    /// The collection's keys.
    pub keys: CollectionKeys,
    /// Devices whose commits are trusted, by ID.
    pub trusted: BTreeMap<DeviceId, VerifyingKey>,
    /// Chunking parameters of the collection.
    pub chunk_params: ChunkParams,
    /// The conflict tag for a moment in time, e.g. `conflict 2026-09-29 14.30 laptop`.
    pub conflict_tag: ConflictTag,
    /// Ignore rules.
    pub is_ignored: IgnoreRule,
    /// The mass-delete brake.
    pub brake: MassDeleteBrake,
    /// The account whose signed device list decides which devices are trusted (DR-137). With
    /// it, [`Engine::devices_pass`] replaces `trusted` with the verified list; `trusted` is then
    /// only the starting map of a device that remembers no list yet.
    pub account: Option<AccountTrust>,
}

impl fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineConfig")
            .field("collection", &self.collection)
            .field("keys", &self.keys)
            .field("trusted", &self.trusted.len())
            .field("chunk_params", &self.chunk_params)
            .field("brake", &self.brake)
            .field("account", &self.account.as_ref().map(|trust| trust.account))
            .finish_non_exhaustive()
    }
}

/// What one sync did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Steps planned in the last attempt.
    pub planned: usize,
    /// Conflicts resolved by keeping both.
    pub conflicts: Vec<Conflict>,
    /// Remote nodes skipped on this device.
    pub skipped: Vec<Skipped>,
    /// Local names that can't be synced.
    pub unrepresentable: Vec<String>,
    /// Set when nothing was done because the user must act.
    pub paused: Option<Pause>,
    /// Local steps that couldn't run and wait for the next sync.
    pub deferred: usize,
    /// Commits appended.
    pub commits: usize,
    /// Races lost to other devices before succeeding.
    pub retries: usize,
    /// Set while uploads of file content are paused because the account or the server is
    /// full (`docs/storage-usage.md` §5): those files stay queued (counted in `deferred`),
    /// everything else keeps syncing. Cleared by [`Engine::resume_uploads`] or a committed
    /// local delete.
    pub full: Option<StorageSource>,
}

/// A record prepared for a commit, sealed per batch.
struct Pending {
    node: NodeId,
    payload: NodePayload,
    /// The index entry once committed (`None` for a deletion).
    base: Option<BaseEntry>,
}

/// One file's content on its way up: cut into chunks, hashed, and batched for the server.
struct ChunkUpload {
    chunker: Chunker,
    keys: ChunkKeys,
    hasher: KeyedHasher,
    chunks: Vec<ChunkRef>,
    batch: Vec<(ChunkId, Vec<u8>)>,
    batch_bytes: usize,
    buffer: Vec<u8>,
}

impl ChunkUpload {
    fn new(file_key: &FileKey, keys: &CollectionKeys, params: ChunkParams) -> Self {
        let key = keys.current();
        Self {
            chunker: Chunker::new(&file_key.chunking(), params),
            keys: ChunkKeys::new(file_key, key.epoch()),
            hasher: KeyedHasher::new(&key.id()),
            chunks: Vec::new(),
            batch: Vec::new(),
            batch_bytes: 0,
            buffer: Vec::new(),
        }
    }

    /// Adds `block` and cuts every chunk that is complete (all that is left at `eof`).
    fn push(&mut self, block: &[u8], eof: bool) {
        self.buffer.extend_from_slice(block);
        while eof || self.buffer.len() >= self.chunker.params().max() as usize {
            let Some(cut) = self.chunker.next_cut(&self.buffer, eof) else {
                break;
            };
            let chunk: Vec<u8> = self.buffer.drain(..cut).collect();
            let id = ChunkId(self.keys.chunk_id(&chunk));
            self.hasher.update(&chunk);
            self.chunks.push(ChunkRef {
                id,
                len: u32::try_from(chunk.len()).unwrap_or(u32::MAX),
            });
            self.batch_bytes += chunk.len();
            self.batch.push((id, chunk));
        }
    }

    fn take_batch(&mut self) -> Vec<(ChunkId, Vec<u8>)> {
        self.batch_bytes = 0;
        std::mem::take(&mut self.batch)
    }
}

/// Mutable bookkeeping while one plan executes.
struct Run {
    /// Where each node is now.
    locations: BTreeMap<NodeId, RelPath>,
    /// Moves performed, in order, for translating paths of new entries.
    moves: Vec<(RelPath, RelPath)>,
    /// Every file as the scan saw it, by file ID.
    scanned: BTreeMap<u64, Stat>,
}

enum StepOutcome {
    Done(IndexTxn),
    Blocked,
    Skipped,
}

/// The sync engine for one folder.
pub struct Engine<F, S, I, C, R> {
    fs: F,
    server: S,
    index: I,
    clock: C,
    rng: R,
    config: EngineConfig,
    state: IndexState,
    remote: RemoteState,
    /// Uploads of file content are paused: the account or the server is full.
    full: Option<StorageSource>,
    /// The head this device last attested and when (DR-136 heartbeat).
    published: Option<(Head, u64)>,
    /// Revoked devices' keys from the accepted device list (DR-137): they verify the chain's
    /// earlier commits, nothing else.
    revoked: BTreeMap<DeviceId, VerifyingKey>,
    /// Why the last device list pass refused the served list; `sync_once` refuses while set.
    refused: Option<crate::devices::DeviceListError>,
}

impl<F, S, I, C, R> fmt::Debug for Engine<F, S, I, C, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Engine")
            .field("config", &self.config)
            .field("head", &self.state.head)
            .field("nodes", &self.state.base.len())
            .finish_non_exhaustive()
    }
}

impl<F, S, I, C, R> Engine<F, S, I, C, R> {
    /// The replayed collection as of the last sync, without any key or chunk list
    /// ([`RemoteState::without_keys`]): what `list` and `pin offline` answer from.
    #[must_use]
    pub fn listing(&self) -> RemoteState {
        self.remote.without_keys()
    }
}

impl<F, S, I, C, R> Engine<F, S, I, C, R>
where
    F: FileSystem,
    S: ServerApi,
    I: IndexStore,
    C: Clock,
    R: CryptoRng + Send,
{
    /// Opens the engine on an existing (possibly empty) index.
    ///
    /// # Errors
    ///
    /// If the index can't be loaded.
    pub async fn open(
        fs: F,
        server: S,
        index: I,
        clock: C,
        rng: R,
        config: EngineConfig,
    ) -> Result<Self, EngineError> {
        let state = index.load().await?;
        let remote = RemoteState {
            head: state.head,
            entries: state.remote.clone(),
        };
        let mut engine = Self {
            fs,
            server,
            index,
            clock,
            rng,
            config,
            state,
            remote,
            full: None,
            published: None,
            revoked: BTreeMap::new(),
            refused: None,
        };
        engine.adopt_remembered();
        Ok(engine)
    }

    /// Which storage is full while uploads of file content are paused (`None`: not paused).
    #[must_use]
    pub const fn full(&self) -> Option<StorageSource> {
        self.full
    }

    /// Lets the next sync try uploading file content again: the caller learnt that space came
    /// back (a `Storage` event under 100, a slow re-check of `GET /v1/storage`). A server
    /// that is still full only costs one refused request; the pause then starts again.
    pub fn resume_uploads(&mut self) {
        self.full = None;
    }

    /// The last synced state (for inspection and tests).
    #[must_use]
    pub const fn state(&self) -> &IndexState {
        &self.state
    }

    /// Makes the folder a synced folder: creates `.oxidrive/` and its marker.
    ///
    /// # Errors
    ///
    /// File system failures.
    pub async fn init_folder(&self) -> Result<(), EngineError> {
        let marker = marker_path();
        if self.fs.stat(&marker).await?.is_some() {
            return Ok(());
        }
        let engine_dir = marker.parent().unwrap_or_default();
        if self.fs.stat(&engine_dir).await?.is_none() {
            self.fs.create_dir(&engine_dir).await?;
        }
        let temp = self.fs.create_temp().await?;
        self.fs.append_temp(temp, b"oxidrive\n").await?;
        let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        self.fs.commit_temp(temp, &marker, None, now, false).await?;
        Ok(())
    }

    /// One sync: fetch, scan, reconcile, execute, retrying lost commit races.
    ///
    /// # Errors
    ///
    /// Any failure of the traits or of verification. The index stays consistent: completed
    /// steps are recorded, the rest is planned again next time.
    pub async fn sync_once(&mut self, allow_mass_delete: bool) -> Result<SyncReport, EngineError> {
        if let Some(alarm) = self.state.halted {
            // A halted collection commits nothing, applies nothing and deletes nothing.
            return Err(EngineError::Halted(alarm));
        }
        if let Some(error) = &self.refused {
            // A refused device list (DR-137): which devices to trust is unknown.
            return Err(EngineError::DeviceList(error.clone()));
        }
        let mut result = self.sync_attempts(allow_mass_delete).await;
        if let Ok(report) = &mut result {
            report.full = self.full;
        }
        if result.is_err() {
            // The state in memory may be ahead of the index (a transaction failed after the
            // state it records was taken in): continue from the index, as after a restart.
            if let Ok(state) = self.index.load().await {
                self.remote = RemoteState {
                    head: state.head,
                    entries: state.remote.clone(),
                };
                self.state = state;
            }
        }
        result
    }

    async fn sync_attempts(&mut self, allow_mass_delete: bool) -> Result<SyncReport, EngineError> {
        let mut report = SyncReport::default();
        for attempt in 0..MAX_ATTEMPTS {
            report.retries = attempt;
            let chain_keys = devices::chain_keys(&self.config.trusted, &self.revoked);
            let txn = self
                .remote
                .refresh(
                    &self.server,
                    self.config.collection,
                    &self.config.keys,
                    &chain_keys,
                )
                .await?;
            drop(chain_keys);
            self.commit_index(txn).await?;
            if !self.rotate_nodes(&mut report).await? {
                continue;
            }

            let marker_present = self.fs.stat(&marker_path()).await?.is_some();
            let id_key = self.config.keys.current().id();
            let scanned = scan(&self.fs, &self.state.base, &id_key).await?;
            report.unrepresentable = scanned.unrepresentable;
            let tag = (self.config.conflict_tag)(self.clock.now_ms());
            let is_ignored = |path: &RelPath, folder: bool| (self.config.is_ignored)(path, folder);
            let options = Options {
                marker_present,
                allow_mass_delete,
                brake: self.config.brake,
                fs: self.fs.rules(),
                conflict_tag: &tag,
                is_ignored: &is_ignored,
            };
            let plan = reconcile(
                &self.state.base,
                &scanned.local,
                &self.remote.tree(),
                &options,
            );
            report.planned = plan.steps.len();
            report.conflicts = plan.conflicts.clone();
            report.skipped = plan.skipped.clone();
            report.paused = plan.paused;
            if plan.paused.is_some() {
                return Ok(report);
            }
            if self.execute(&plan, &scanned.local, &mut report).await? {
                return Ok(report);
            }
        }
        Err(EngineError::TooManyRetries)
    }

    /// Replaces the collection keys and trusted devices after a key rotation (or after a
    /// commit came back with [`crate::traits::ServerError::KeyEpochMoved`]: the caller
    /// fetches and verifies the newer keys, hands them in, and syncs again).
    pub fn update_keys(&mut self, keys: CollectionKeys, trusted: BTreeMap<DeviceId, VerifyingKey>) {
        self.config.keys = keys;
        self.config.trusted = trusted;
    }

    /// Finishes a pending node-key rotation to the current epoch (docs/device-revoke.md §4,
    /// step 5) before anything else is planned: rewrites every stale record top-down in
    /// bounded commits, each record under its parent's new key. The index entries of synced
    /// nodes move to the rewritten versions (same path and content), so reconcile does not
    /// mistake the rewrite for a remote edit. Returns `false` if a commit lost a race.
    async fn rotate_nodes(&mut self, report: &mut SyncReport) -> Result<bool, EngineError> {
        let epoch = self.config.keys.current().epoch();
        while node_rotation_pending(&self.remote, epoch) {
            let device = DeviceId::from_key(&self.config.signing_key.verifying_key());
            let mut counter = self.state.counter;
            let batch = rotate_node_keys(
                &self.remote,
                epoch,
                MAX_RECORDS,
                || {
                    counter += 1;
                    Version { device, counter }
                },
                &mut self.rng,
            );
            self.state.counter = counter;
            if batch.is_empty() {
                break;
            }
            let pending = batch
                .into_iter()
                .map(|rotated| {
                    // Only an entry in step with the committed record follows the rewrite;
                    // one behind it keeps its old version, so the remote edit it has not
                    // applied yet still shows.
                    let base = self.state.base.get(&rotated.node).map(|entry| {
                        if Some(entry.version) == rotated.payload.base {
                            BaseEntry {
                                version: rotated.payload.version,
                                ..entry.clone()
                            }
                        } else {
                            entry.clone()
                        }
                    });
                    Pending {
                        node: rotated.node,
                        payload: rotated.payload,
                        base,
                    }
                })
                .collect();
            if !self.commit_uploads(pending, report).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Stores a transaction in the index, then mirrors it in memory.
    async fn commit_index(&mut self, txn: IndexTxn) -> Result<(), EngineError> {
        if txn.is_empty() {
            return Ok(());
        }
        self.index.apply(txn.clone()).await?;
        txn.apply_to(&mut self.state);
        Ok(())
    }

    /// Executes a plan. Returns `false` if a commit lost a race (plan again).
    async fn execute(
        &mut self,
        plan: &Plan,
        local: &LocalTree,
        report: &mut SyncReport,
    ) -> Result<bool, EngineError> {
        let mut run = Run {
            locations: plan.located.clone(),
            moves: Vec::new(),
            scanned: local
                .values()
                .filter_map(|entry| match entry {
                    LocalEntry::File { stat, .. } => Some((stat.file_id, *stat)),
                    LocalEntry::Folder { .. } => None,
                })
                .collect(),
        };
        let (local, uploads): (Vec<&Step>, Vec<&Step>) = plan.steps.iter().partition(|step| {
            !matches!(
                step,
                Step::UploadNew { .. } | Step::UploadChange { .. } | Step::UploadDelete { .. }
            )
        });
        report.deferred = self.run_local(&local, &mut run).await?;
        let prepared = self.prepare_uploads(&uploads, &mut run, report).await?;
        let prepared_count = prepared.len();
        let pending = self.keep_consistent(prepared);
        report.deferred += prepared_count - pending.len();
        let deletes = pending
            .iter()
            .any(|item| matches!(item.payload.kind, NodeKind::Deleted));
        let done = self.commit_uploads(pending, report).await?;
        if done && deletes {
            // A local delete may have freed space: try the queued uploads again next time.
            self.full = None;
        }
        Ok(done)
    }

    // ── local steps ────────────────────────────────────────────────────────────────

    /// Runs local steps in passes until none can progress. Returns how many are deferred.
    async fn run_local(&mut self, steps: &[&Step], run: &mut Run) -> Result<usize, EngineError> {
        let mut pending: Vec<&Step> = steps.to_vec();
        while !pending.is_empty() {
            let mut blocked = Vec::new();
            let mut progressed = false;
            for step in pending {
                match self.local_step(step, run).await? {
                    StepOutcome::Done(txn) => {
                        self.commit_index(txn).await?;
                        progressed = true;
                    }
                    StepOutcome::Skipped => progressed = true,
                    StepOutcome::Blocked => blocked.push(step),
                }
            }
            if blocked.is_empty() {
                return Ok(0);
            }
            if !progressed && !self.break_cycle(&blocked, run).await? {
                return Ok(blocked.len());
            }
            pending = blocked;
        }
        Ok(0)
    }

    fn remote_entry(&self, node: NodeId) -> Option<&RemoteEntry> {
        self.remote.entries.get(&node)
    }

    /// Where a node goes locally: under its remote parent's current location. `None` while
    /// the parent isn't there yet.
    async fn placed_path(&self, node: NodeId, run: &Run) -> Result<Option<RelPath>, EngineError> {
        let Some(entry) = self.remote_entry(node) else {
            return Ok(None);
        };
        let parent = match entry.node.parent {
            None => RelPath::root(),
            Some(parent) => {
                let Some(path) = run.locations.get(&parent) else {
                    return Ok(None);
                };
                if !matches!(self.fs.stat(path).await?, Some(FsEntry::Folder { .. })) {
                    return Ok(None);
                }
                path.clone()
            }
        };
        Ok(Some(parent.join(entry.node.name.clone())))
    }

    fn owner_of(run: &Run, path: &RelPath) -> Option<NodeId> {
        run.locations
            .iter()
            .find(|(_, location)| *location == path)
            .map(|(node, _)| *node)
    }

    /// The node that holds `path` on this file system: on a case-insensitive one, a node at
    /// `a` holds `A` too (they are one entry on disk).
    fn occupant_of(&self, run: &Run, path: &RelPath) -> Option<NodeId> {
        if !self.fs.rules().case_insensitive {
            return Self::owner_of(run, path);
        }
        let folded = path.fold_case();
        Self::owner_of(run, path).or_else(|| {
            run.locations
                .iter()
                .find(|(_, location)| location.fold_case() == folded)
                .map(|(node, _)| *node)
        })
    }

    /// Moves `from` (and everything below) to `to`, keeping locations and the index in step.
    async fn relocate(
        &mut self,
        from: &RelPath,
        to: &RelPath,
        run: &mut Run,
    ) -> Result<IndexTxn, EngineError> {
        self.fs.rename(from, to).await?;
        let moved = [(from.clone(), to.clone())];
        for path in run.locations.values_mut() {
            *path = carry(path, &moved);
        }
        run.moves.push((from.clone(), to.clone()));
        let mut txn = IndexTxn::default();
        for (node, entry) in &self.state.base {
            if entry.path.starts_with(from) {
                txn.put.push((
                    *node,
                    BaseEntry {
                        path: carry(&entry.path, &moved),
                        ..entry.clone()
                    },
                ));
            }
        }
        Ok(txn)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one match arm per step kind; splitting it would scatter the step rules"
    )]
    async fn local_step(&mut self, step: &Step, run: &mut Run) -> Result<StepOutcome, EngineError> {
        match step {
            Step::SetAside { from, to } => {
                let target = from.with_name(to.clone());
                match self.relocate(from, &target, run).await {
                    Ok(txn) => Ok(StepOutcome::Done(txn)),
                    Err(EngineError::Fs(FsError::NotFound | FsError::AlreadyExists)) => {
                        Ok(StepOutcome::Skipped)
                    }
                    Err(error) => Err(error),
                }
            }
            Step::Bind { path, node } => {
                run.locations.insert(*node, path.clone());
                Ok(self
                    .record_local(*node, path, run)
                    .await?
                    .map_or(StepOutcome::Skipped, StepOutcome::Done))
            }
            Step::CreateLocalFolder { node } => {
                let Some(path) = self.placed_path(*node, run).await? else {
                    return Ok(StepOutcome::Blocked);
                };
                if self
                    .occupant_of(run, &path)
                    .is_some_and(|owner| owner != *node)
                {
                    return Ok(StepOutcome::Blocked);
                }
                match self.fs.stat(&path).await? {
                    Some(FsEntry::Folder { .. }) => {}
                    Some(FsEntry::File(_)) => return Ok(StepOutcome::Blocked),
                    None => match self.fs.create_dir(&path).await {
                        Ok(_) => {}
                        // The parent moved away or the name was taken meanwhile: the next sync
                        // resolves it.
                        Err(FsError::NotFound | FsError::AlreadyExists) => {
                            return Ok(StepOutcome::Skipped);
                        }
                        Err(error) => return Err(error.into()),
                    },
                }
                run.locations.insert(*node, path.clone());
                Ok(self
                    .record_local(*node, &path, run)
                    .await?
                    .map_or(StepOutcome::Skipped, StepOutcome::Done))
            }
            Step::MoveLocal { node } => {
                let Some(from) = run.locations.get(node).cloned() else {
                    return Ok(StepOutcome::Skipped);
                };
                let Some(to) = self.placed_path(*node, run).await? else {
                    return Ok(StepOutcome::Blocked);
                };
                if from != to {
                    // On a case-insensitive file system, `to` may be `from` in another case.
                    let same_entry =
                        self.fs.rules().case_insensitive && to.fold_case() == from.fold_case();
                    if to.starts_with(&from) || (!same_entry && self.fs.stat(&to).await?.is_some())
                    {
                        return Ok(StepOutcome::Blocked);
                    }
                    let txn = match self.relocate(&from, &to, run).await {
                        Ok(txn) => txn,
                        Err(EngineError::Fs(FsError::NotFound)) => return Ok(StepOutcome::Skipped),
                        Err(EngineError::Fs(FsError::AlreadyExists)) => {
                            return Ok(StepOutcome::Blocked);
                        }
                        Err(error) => return Err(error),
                    };
                    self.commit_index(txn).await?;
                }
                // The node is now where the remote side has it.
                match self.record_move(*node, &to) {
                    Some(txn) => Ok(StepOutcome::Done(txn)),
                    None => Ok(self
                        .record_local(*node, &to, run)
                        .await?
                        .map_or(StepOutcome::Skipped, StepOutcome::Done)),
                }
            }
            Step::Download { node } => self.download(*node, run).await,
            Step::DeleteLocal { node } => {
                let Some(path) = run.locations.get(node).cloned() else {
                    return Ok(StepOutcome::Skipped);
                };
                let mut result = match self.state.base.get(node).map(|entry| entry.kind.clone()) {
                    Some(BaseKind::File { stat, .. }) => self.fs.remove_file(&path, stat).await,
                    _ => self.fs.remove_dir(&path).await,
                };
                if matches!(result, Err(FsError::Changed))
                    && let Some(now) = self.unedited_since_base(*node, &path).await?
                {
                    // Only its metadata moved on (a rename, a touch): not an edit (DR-153).
                    result = self.fs.remove_file(&path, now).await;
                }
                match result {
                    Ok(()) | Err(FsError::NotFound) => {
                        run.locations.remove(node);
                        Ok(StepOutcome::Done(IndexTxn {
                            remove: vec![*node],
                            ..IndexTxn::default()
                        }))
                    }
                    Err(FsError::NotEmpty) => Ok(StepOutcome::Blocked),
                    // Edited meanwhile: keep it; the next sync uploads it (an edit wins).
                    Err(FsError::Changed) => Ok(StepOutcome::Skipped),
                    Err(error) => Err(error.into()),
                }
            }
            Step::Adopt { node } => {
                let Some(path) = run.locations.get(node).cloned() else {
                    return Ok(StepOutcome::Skipped);
                };
                Ok(self
                    .record_local(*node, &path, run)
                    .await?
                    .map_or(StepOutcome::Skipped, StepOutcome::Done))
            }
            Step::Forget { node } => {
                run.locations.remove(node);
                Ok(StepOutcome::Done(IndexTxn {
                    remove: vec![*node],
                    ..IndexTxn::default()
                }))
            }
            Step::UploadNew { .. } | Step::UploadChange { .. } | Step::UploadDelete { .. } => {
                Ok(StepOutcome::Skipped)
            }
        }
    }

    /// The index entry saying `node` is synced at `path` with its current remote version.
    /// A file is recorded only as the scan saw it: if the user changed it since, what is on
    /// disk isn't known to be the remote content (`None`; the next sync looks again).
    async fn record_local(
        &self,
        node: NodeId,
        path: &RelPath,
        run: &Run,
    ) -> Result<Option<IndexTxn>, EngineError> {
        let Some(remote) = self.remote_entry(node) else {
            return Ok(None);
        };
        let kind = match (self.fs.stat(path).await?, &remote.node.kind) {
            (Some(FsEntry::File(stat)), RemoteKind::File { content, .. }) => {
                let seen = run.scanned.get(&stat.file_id);
                if !seen.is_some_and(|seen| seen.same_version(&stat)) {
                    return Ok(None);
                }
                BaseKind::File {
                    stat,
                    content: *content,
                }
            }
            (Some(FsEntry::Folder { file_id }), RemoteKind::Folder | RemoteKind::Deleted) => {
                BaseKind::Folder { file_id }
            }
            _ => return Ok(None),
        };
        Ok(Some(IndexTxn {
            put: vec![(
                node,
                BaseEntry {
                    path: path.clone(),
                    kind,
                    version: remote.node.version,
                },
            )],
            ..IndexTxn::default()
        }))
    }

    /// The index entry for a node moved to where the remote side has it. Only the place is
    /// adopted: the entry keeps the content and stat known for the local file, and takes the
    /// remote version only if the remote content is that content. Whatever else differs (a
    /// remote edit to download, a local edit to upload) stays visible to the next sync if the
    /// step that handles it fails. `None` for a node without an index entry.
    fn record_move(&self, node: NodeId, path: &RelPath) -> Option<IndexTxn> {
        let base = self.state.base.get(&node)?;
        let remote = self.remote_entry(node)?;
        let version = match (&base.kind, &remote.node.kind) {
            (BaseKind::File { content, .. }, RemoteKind::File { content: newer, .. })
                if content != newer =>
            {
                base.version
            }
            _ => remote.node.version,
        };
        Some(IndexTxn {
            put: vec![(
                node,
                BaseEntry {
                    path: path.clone(),
                    kind: base.kind.clone(),
                    version,
                },
            )],
            ..IndexTxn::default()
        })
    }

    /// Unblocks steps waiting on each other: moves an entry that is itself waiting to move out
    /// of a blocked target to a temporary name, or stages a blocked moving node at the root.
    /// Temporary names are ordinary entries (not ignored) and recorded in the index, so a
    /// crash leaves nothing unaccounted for.
    async fn break_cycle(&mut self, blocked: &[&Step], run: &mut Run) -> Result<bool, EngineError> {
        let moving: BTreeSet<NodeId> = blocked
            .iter()
            .filter_map(|step| match step {
                Step::MoveLocal { node } => Some(*node),
                _ => None,
            })
            .collect();
        for step in blocked {
            let node = match step {
                Step::MoveLocal { node }
                | Step::CreateLocalFolder { node }
                | Step::Download { node } => *node,
                _ => continue,
            };
            let Some(target) = self.placed_path(node, run).await? else {
                continue;
            };
            let occupant = self
                .occupant_of(run, &target)
                .filter(|other| *other != node && moving.contains(other));
            if let Some(occupant) = occupant {
                // Move the occupant from where it is: on a case-insensitive file system that
                // may be the target in another case, and the locations follow only the real path.
                let from = run.locations.get(&occupant).cloned().unwrap_or(target);
                let temporary = from.with_name(temporary_name("tmp", occupant));
                if self.relocate_for_cycle(&from, &temporary, run).await? {
                    return Ok(true);
                }
            }
        }
        for node in moving {
            let Some(from) = run.locations.get(&node).cloned() else {
                continue;
            };
            let staged = RelPath::root().join(temporary_name("stage", node));
            if from != staged
                && self.fs.stat(&staged).await?.is_none()
                && self.relocate_for_cycle(&from, &staged, run).await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A cycle-breaking move; `false` if the user moved things meanwhile (the entry is gone
    /// or the name taken), which the next sync sees.
    async fn relocate_for_cycle(
        &mut self,
        from: &RelPath,
        to: &RelPath,
        run: &mut Run,
    ) -> Result<bool, EngineError> {
        match self.relocate(from, to, run).await {
            Ok(txn) => {
                self.commit_index(txn).await?;
                Ok(true)
            }
            Err(EngineError::Fs(FsError::NotFound | FsError::AlreadyExists)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    // ── downloads ──────────────────────────────────────────────────────────────────

    async fn download(&mut self, node: NodeId, run: &mut Run) -> Result<StepOutcome, EngineError> {
        let Some(remote) = self.remote_entry(node).cloned() else {
            return Ok(StepOutcome::Skipped);
        };
        let (Some(meta), RemoteKind::File { content, .. }) = (&remote.file, &remote.node.kind)
        else {
            return Ok(StepOutcome::Skipped);
        };
        let own = match run.locations.get(&node) {
            Some(path) if self.fs.stat(path).await?.is_some() => Some(path.clone()),
            _ => None,
        };
        let (target, expected) = if let Some(path) = own {
            let expected = match self.state.base.get(&node).map(|entry| &entry.kind) {
                Some(BaseKind::File { stat, .. }) => Some(*stat),
                _ => return Ok(StepOutcome::Blocked),
            };
            (path, expected)
        } else {
            let Some(path) = self.placed_path(node, run).await? else {
                return Ok(StepOutcome::Blocked);
            };
            if self.fs.stat(&path).await?.is_some() {
                return Ok(StepOutcome::Blocked);
            }
            (path, None)
        };

        let (chunk_keys, mut hasher) = self.content_keys(node, &remote, meta)?;
        let temp = self.fs.create_temp().await?;
        for chunk in &meta.chunks {
            let plaintext = match self.fetch_chunk(&chunk_keys, meta.epoch, chunk).await {
                Ok(plaintext) => plaintext,
                Err(error) => {
                    self.fs.discard_temp(temp).await?;
                    return Err(error);
                }
            };
            hasher.update(&plaintext);
            self.fs.append_temp(temp, &plaintext).await?;
        }
        if ContentHash(hasher.finalize()) != *content {
            self.fs.discard_temp(temp).await?;
            return Err(EngineError::ContentMismatch);
        }
        let mut result = self
            .fs
            .commit_temp(temp, &target, expected, meta.mtime_ms, meta.executable)
            .await;
        if matches!(result, Err(FsError::Changed))
            && let Some(now) = self.unedited_since_base(node, &target).await?
        {
            // Only the file's metadata moved on (our own rename bumps its ctime): it still
            // holds the synced content, so the download may replace it (DR-153).
            result = self
                .fs
                .commit_temp(temp, &target, Some(now), meta.mtime_ms, meta.executable)
                .await;
        }
        let stat = match result {
            Ok(stat) => stat,
            Err(FsError::Changed | FsError::AlreadyExists | FsError::NotFound) => {
                // Edited or created meanwhile, or its folder moved away: keep what is there;
                // the next sync resolves it.
                self.fs.discard_temp(temp).await?;
                return Ok(StepOutcome::Skipped);
            }
            Err(error) => return Err(error.into()),
        };
        run.locations.insert(node, target.clone());
        // The index takes the remote version, so it records the node where that version has
        // it. A local move still to upload stays visible (the upload records it), even if
        // that upload fails or loses a race.
        let recorded = self.placed_path(node, run).await?.unwrap_or(target);
        Ok(StepOutcome::Done(IndexTxn {
            put: vec![(
                node,
                BaseEntry {
                    path: recorded,
                    kind: BaseKind::File {
                        stat,
                        content: *content,
                    },
                    version: remote.node.version,
                },
            )],
            ..IndexTxn::default()
        }))
    }

    /// The stat of the file at `path` if it still holds the content the index knows for
    /// `node`, though its stat differs: a rename (ours or the user's) moves the ctime on,
    /// a touch the time. Stat first, hash second: an edit after the stat changes it again,
    /// so a write or delete expecting the returned stat still refuses an edited file.
    async fn unedited_since_base(
        &self,
        node: NodeId,
        path: &RelPath,
    ) -> Result<Option<Stat>, EngineError> {
        let Some(BaseKind::File { content, .. }) = self.state.base.get(&node).map(|e| &e.kind)
        else {
            return Ok(None);
        };
        let Some(FsEntry::File(now)) = self.fs.stat(path).await? else {
            return Ok(None);
        };
        let id_key = self.config.keys.current().id();
        match content_hash(&self.fs, path, now.size, &id_key).await {
            Ok(hash) if hash == *content => Ok(Some(now)),
            Ok(_) | Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// The chunk keys and the content hasher of a file's current version.
    fn content_keys(
        &self,
        node: NodeId,
        remote: &RemoteEntry,
        meta: &crate::remote::FileMeta,
    ) -> Result<(ChunkKeys, KeyedHasher), EngineError> {
        let key = self.config.keys.get(meta.epoch)?;
        let file_key = meta
            .content_key
            .as_ref()
            .or(remote.key.as_ref())
            .map(RecordKey::to_file_key)
            .ok_or(EngineError::MissingNodeKey { node })?;
        Ok((
            ChunkKeys::new(&file_key, meta.epoch),
            KeyedHasher::new(&key.id()),
        ))
    }

    /// Fetches, checks and opens one chunk of a file.
    async fn fetch_chunk(
        &self,
        chunk_keys: &ChunkKeys,
        epoch: u32,
        chunk: &ChunkRef,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, EngineError> {
        let object = self
            .server
            .get_chunk(self.config.collection, chunk.id)
            .await?;
        if object_epoch(&object)? != epoch {
            return Err(EngineError::ContentMismatch);
        }
        let plaintext = open_chunk(
            chunk_keys,
            self.config.collection.as_bytes(),
            &chunk.id.0,
            &object,
        )?;
        Ok(plaintext)
    }

    /// Streams the content of the file `node` (as of the last sync) into `sink`, chunk by
    /// chunk, without touching the synced folder or the index: the bridge's `download` for a
    /// device that keeps no full copy (docs/ffi.md). Returns the bytes written.
    ///
    /// The content hash can only be checked at the end, so a caller writes into a temporary
    /// file and keeps it only on `Ok`; on [`EngineError::ContentMismatch`] what was written
    /// must be thrown away.
    ///
    /// # Errors
    ///
    /// [`FsError::NotFound`] when `node` is not a live file of the collection, a server or
    /// chunk error, [`EngineError::ContentMismatch`], or the sink's own error.
    pub async fn export_file<W>(&self, node: NodeId, mut sink: W) -> Result<u64, EngineError>
    where
        W: FnMut(&[u8]) -> Result<(), FsError> + Send,
    {
        let remote = self
            .remote_entry(node)
            .ok_or(EngineError::Fs(FsError::NotFound))?;
        let (Some(meta), RemoteKind::File { content, .. }) = (&remote.file, &remote.node.kind)
        else {
            return Err(EngineError::Fs(FsError::NotFound));
        };
        let (chunk_keys, mut hasher) = self.content_keys(node, remote, meta)?;
        let mut written = 0u64;
        for chunk in &meta.chunks {
            let plaintext = self.fetch_chunk(&chunk_keys, meta.epoch, chunk).await?;
            hasher.update(&plaintext);
            sink(&plaintext)?;
            written += plaintext.len() as u64;
        }
        if ContentHash(hasher.finalize()) != *content {
            return Err(EngineError::ContentMismatch);
        }
        Ok(written)
    }

    // ── uploads ────────────────────────────────────────────────────────────────────

    fn next_version(&mut self) -> Version {
        self.state.counter += 1;
        Version {
            device: DeviceId::from_key(&self.config.signing_key.verifying_key()),
            counter: self.state.counter,
        }
    }

    /// The parent of a local path as a node (`None` for the root); `Err` if the parent
    /// folder isn't a node (its own upload didn't happen).
    fn parent_node(run: &Run, path: &RelPath) -> Result<Option<NodeId>, ()> {
        match path.parent() {
            Some(parent) if !parent.is_root() => Self::owner_of(run, &parent).map(Some).ok_or(()),
            _ => Ok(None),
        }
    }

    /// Builds the records of the plan's upload steps, uploading file contents on the way.
    async fn prepare_uploads(
        &mut self,
        steps: &[&Step],
        run: &mut Run,
        report: &mut SyncReport,
    ) -> Result<Vec<Pending>, EngineError> {
        let mut pending = Vec::new();
        // Set once the server refused content in this pass: nothing more is sent, not even
        // what looks unchanged (same size and time can hide new content), so a paused pass
        // costs at most one refused request.
        let mut refused = false;
        for step in steps {
            let (node, path, base) = match step {
                Step::UploadNew { path, .. } => {
                    let node = NodeId::random(&mut self.rng);
                    (node, carry(path, &run.moves), None)
                }
                Step::UploadChange { node, .. } => {
                    let Some(path) = run.locations.get(node).cloned() else {
                        continue;
                    };
                    let base = self
                        .state
                        .base
                        .get(node)
                        .map(|entry| entry.version)
                        .or_else(|| self.remote_entry(*node).map(|entry| entry.node.version));
                    (*node, path, base)
                }
                Step::UploadDelete { node } => {
                    if let Some(record) = self.deletion(*node) {
                        pending.push(record);
                    }
                    continue;
                }
                _ => continue,
            };
            let Ok(parent) = Self::parent_node(run, &path) else {
                continue;
            };
            let Some(name) = path.name().cloned() else {
                continue;
            };
            let (kind, base_kind, (key, key_gen)) = match self.fs.stat(&path).await? {
                Some(FsEntry::Folder { file_id }) => (
                    NodeKind::Folder,
                    BaseKind::Folder { file_id },
                    self.node_key(node, true),
                ),
                Some(FsEntry::File(stat)) => {
                    if self.full.is_some() && (refused || !self.same_content(node, &stat)) {
                        // Uploads of new content are paused: the file stays queued (index
                        // unchanged). A move or rename of unchanged content sends no chunk.
                        report.deferred += 1;
                        continue;
                    }
                    // The file's key comes first: its chunks are sealed under it (DR-121).
                    let (key, key_gen) = self.node_key(node, false);
                    let uploaded = match self.upload_content(&path, stat, &key.to_file_key()).await
                    {
                        Err(EngineError::Server(error)) if error.full().is_some() => {
                            // Full: stop sending content for this pass and the next ones,
                            // no retries; the rest of the plan still runs.
                            self.full = error.full();
                            refused = true;
                            report.deferred += 1;
                            continue;
                        }
                        other => other?,
                    };
                    let Some((info, stat)) = uploaded else {
                        continue;
                    };
                    let content = info.content_hash;
                    if self.would_overwrite_remote_edit(node, content) {
                        // The remote content moved on since the last sync and this device
                        // never took it (its download was skipped: the file was edited while
                        // the pass ran, DR-157). Sending this content now would silently
                        // replace that edit; the next sync sees both edits and keeps both.
                        report.deferred += 1;
                        continue;
                    }
                    (
                        NodeKind::File(info),
                        BaseKind::File { stat, content },
                        (key, key_gen),
                    )
                }
                None => continue,
            };
            let version = self.next_version();
            run.locations.insert(node, path.clone());
            pending.push(Pending {
                node,
                payload: NodePayload {
                    format: NODE_FORMAT,
                    parent,
                    name,
                    kind,
                    version,
                    base,
                    key: Some(key),
                    key_gen,
                },
                base: Some(BaseEntry {
                    path,
                    kind: base_kind,
                    version,
                }),
            });
        }
        Ok(pending)
    }

    /// Drops records that would leave the remote tree broken because the folder changed
    /// while the plan ran (a move whose source vanished while a new entry takes its old
    /// place, a folder moved away before its new children were read): two live entries at
    /// one place, a live entry in a missing or deleted folder, or a folder inside itself.
    /// Other devices would have to repair or pause on such a tree. What is dropped is still
    /// on disk and planned again next time.
    fn keep_consistent(&self, pending: Vec<Pending>) -> Vec<Pending> {
        consistent(
            &self.remote.entries,
            self.fs.rules().case_insensitive,
            pending,
        )
    }

    /// The key a record of `node` carries (DR-121): the committed node's own key while it
    /// stays the same kind (edits, moves and renames keep it), else a fresh one.
    fn node_key(&mut self, node: NodeId, folder: bool) -> (RecordKey, u32) {
        if let Some(entry) = self.remote_entry(node)
            && let Some(key) = &entry.key
        {
            let same_kind = match entry.node.kind {
                RemoteKind::Folder => folder,
                RemoteKind::File { .. } => !folder,
                RemoteKind::Deleted => false,
            };
            if same_kind {
                return (key.clone(), entry.key_gen);
            }
        }
        let key = if folder {
            RecordKey::new_folder(&mut self.rng)
        } else {
            RecordKey::new_file(&mut self.rng)
        };
        // A key made now is as new as the current epoch: a node created after a rotation is
        // not stale (DR-124, `node_rotation_pending`).
        (key, self.config.keys.current().epoch())
    }

    /// Whether uploading `content` as a new version of `node` would replace remote content
    /// this device never synced: the remote file was edited since the version the index
    /// holds, and `content` is not that remote content. A plan only uploads over a remote
    /// edit after taking it (a download first), so this means the download didn't happen.
    fn would_overwrite_remote_edit(&self, node: NodeId, content: ContentHash) -> bool {
        let Some(BaseEntry {
            kind: BaseKind::File { content: base, .. },
            version,
            ..
        }) = self.state.base.get(&node)
        else {
            return false;
        };
        let Some(remote) = self.remote_entry(node) else {
            return false;
        };
        let RemoteKind::File {
            content: theirs, ..
        } = &remote.node.kind
        else {
            return false;
        };
        remote.node.version != *version && theirs != base && *theirs != content
    }

    /// Whether `stat` is the file `node` had at the last sync (size and time): its chunks are
    /// on the server already.
    fn same_content(&self, node: NodeId, stat: &Stat) -> bool {
        self.state.base.get(&node).is_some_and(|entry| {
            matches!(&entry.kind, BaseKind::File { stat: base, .. }
                if base.size == stat.size && base.mtime_ms == stat.mtime_ms)
        })
    }

    /// The tombstone record for a node deleted locally.
    fn deletion(&mut self, node: NodeId) -> Option<Pending> {
        let entry = self.remote_entry(node)?;
        let key_gen = entry.key_gen;
        let remote = entry.node.clone();
        let version = self.next_version();
        Some(Pending {
            node,
            payload: NodePayload {
                format: NODE_FORMAT,
                parent: remote.parent,
                name: remote.name,
                kind: NodeKind::Deleted,
                version,
                base: Some(remote.version),
                key: None,
                key_gen,
            },
            base: None,
        })
    }

    /// Chunks a file, uploads the chunks the server lacks, and describes the file. `None` if
    /// the file changed while it was read (it is uploaded next time).
    async fn upload_content(
        &mut self,
        path: &RelPath,
        stat: Stat,
        file_key: &FileKey,
    ) -> Result<Option<(FileInfo, Stat)>, EngineError> {
        let mut upload = ChunkUpload::new(file_key, &self.config.keys, self.config.chunk_params);
        let mut offset = 0;
        loop {
            let block = match self.fs.read(path, offset, READ_BLOCK).await {
                Ok(block) => block,
                Err(FsError::NotFound) => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            offset += block.len() as u64;
            let eof = block.len() < READ_BLOCK;
            self.feed_chunks(&mut upload, &block, eof).await?;
            if eof {
                break;
            }
        }
        let Some(FsEntry::File(after)) = self.fs.stat(path).await? else {
            return Ok(None);
        };
        if after.size != stat.size || after.mtime_ms != stat.mtime_ms || offset != stat.size {
            return Ok(None);
        }
        let (content_hash, chunks) = self.finish_chunks(upload).await?;
        Ok(Some((
            FileInfo {
                sealed: None,
                size: stat.size,
                mtime_ms: stat.mtime_ms,
                executable: stat.executable,
                content_hash,
                chunks,
            },
            after,
        )))
    }

    /// Adds a new file to the collection from `source`, without the synced folder or its
    /// index: the bridge's `upload` for a device that keeps no full copy (docs/ffi.md).
    /// `parent` is a live folder (`None`: the root) and `name` must be free in it. `source`
    /// is asked for up to the given number of bytes at a time; a shorter answer ends the
    /// file. Returns the new node. A device with a full copy gets the file on its next sync,
    /// like any other device's upload.
    ///
    /// # Errors
    ///
    /// [`FsError::NotFound`] when `parent` is not a live folder, [`FsError::AlreadyExists`]
    /// when a live entry of that name is there (checked again after every lost race), the
    /// source's own error, a server or verification error (a full server pauses later
    /// content uploads as in a sync), [`EngineError::Halted`],
    /// [`EngineError::DeviceList`], or [`EngineError::TooManyRetries`].
    pub async fn import_file<Src>(
        &mut self,
        parent: Option<NodeId>,
        name: Name,
        mtime_ms: i64,
        executable: bool,
        mut source: Src,
    ) -> Result<NodeId, EngineError>
    where
        Src: FnMut(usize) -> Result<Vec<u8>, FsError> + Send,
    {
        if let Some(alarm) = self.state.halted {
            return Err(EngineError::Halted(alarm));
        }
        if let Some(error) = &self.refused {
            return Err(EngineError::DeviceList(error.clone()));
        }
        let result = self
            .import_attempts(parent, name, mtime_ms, executable, &mut source)
            .await;
        if result.is_err()
            && let Ok(state) = self.index.load().await
        {
            // As after a failed sync: continue from the index.
            self.remote = RemoteState {
                head: state.head,
                entries: state.remote.clone(),
            };
            self.state = state;
        }
        result
    }

    async fn import_attempts<Src>(
        &mut self,
        parent: Option<NodeId>,
        name: Name,
        mtime_ms: i64,
        executable: bool,
        source: &mut Src,
    ) -> Result<NodeId, EngineError>
    where
        Src: FnMut(usize) -> Result<Vec<u8>, FsError> + Send,
    {
        self.refresh_remote().await?;
        self.import_place(parent, &name)?;
        let node = NodeId::random(&mut self.rng);
        // The file's key comes first: its chunks are sealed under it (DR-121).
        let (key, key_gen) = self.node_key(node, false);
        let mut upload = ChunkUpload::new(
            &key.to_file_key(),
            &self.config.keys,
            self.config.chunk_params,
        );
        let mut size = 0u64;
        let sent = async {
            loop {
                let block = source(READ_BLOCK)?;
                size += block.len() as u64;
                let eof = block.len() < READ_BLOCK;
                self.feed_chunks(&mut upload, &block, eof).await?;
                if eof {
                    break;
                }
            }
            self.finish_chunks(upload).await
        }
        .await;
        let (content_hash, chunks) = match sent {
            Err(EngineError::Server(error)) if error.full().is_some() => {
                self.full = error.full();
                return Err(EngineError::Server(error));
            }
            other => other?,
        };
        let info = FileInfo {
            sealed: None,
            size,
            mtime_ms,
            executable,
            content_hash,
            chunks,
        };
        let mut report = SyncReport::default();
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                self.refresh_remote().await?;
                self.import_place(parent, &name)?;
            }
            let version = self.next_version();
            let pending = Pending {
                node,
                payload: NodePayload {
                    format: NODE_FORMAT,
                    parent,
                    name: name.clone(),
                    kind: NodeKind::File(info.clone()),
                    version,
                    base: None,
                    key: Some(key.clone()),
                    key_gen,
                },
                // Not in the synced folder: the index keeps no entry for it.
                base: None,
            };
            if self.commit_uploads(vec![pending], &mut report).await? {
                return Ok(node);
            }
        }
        Err(EngineError::TooManyRetries)
    }

    /// Fetches and verifies new commits into the replayed state and the index.
    async fn refresh_remote(&mut self) -> Result<(), EngineError> {
        let chain_keys = devices::chain_keys(&self.config.trusted, &self.revoked);
        let txn = self
            .remote
            .refresh(
                &self.server,
                self.config.collection,
                &self.config.keys,
                &chain_keys,
            )
            .await?;
        drop(chain_keys);
        self.commit_index(txn).await
    }

    /// Checks that `parent` is the root or a live folder and that no live entry there is
    /// called `name` (by the folder's name rules, so no device sees two entries at one place).
    fn import_place(&self, parent: Option<NodeId>, name: &Name) -> Result<(), EngineError> {
        if let Some(parent) = parent
            && !self
                .remote_entry(parent)
                .is_some_and(|entry| matches!(entry.node.kind, RemoteKind::Folder))
        {
            return Err(EngineError::Fs(FsError::NotFound));
        }
        let case_insensitive = self.fs.rules().case_insensitive;
        let taken = self.remote.entries.values().any(|entry| {
            entry.node.parent == parent
                && !matches!(entry.node.kind, RemoteKind::Deleted)
                && if case_insensitive {
                    entry.node.name.fold_case() == name.fold_case()
                } else {
                    entry.node.name == *name
                }
        });
        if taken {
            return Err(EngineError::Fs(FsError::AlreadyExists));
        }
        Ok(())
    }

    /// Cuts what `block` completes into chunks and sends a batch once it is big enough.
    async fn feed_chunks(
        &mut self,
        upload: &mut ChunkUpload,
        block: &[u8],
        eof: bool,
    ) -> Result<(), EngineError> {
        upload.push(block, eof);
        if upload.batch_bytes >= UPLOAD_BATCH_BYTES {
            let batch = upload.take_batch();
            self.flush_chunks(&upload.keys, batch).await?;
        }
        Ok(())
    }

    /// Sends the last batch; the content hash and the chunk list of the whole file.
    async fn finish_chunks(
        &mut self,
        mut upload: ChunkUpload,
    ) -> Result<(ContentHash, Vec<ChunkRef>), EngineError> {
        let batch = upload.take_batch();
        self.flush_chunks(&upload.keys, batch).await?;
        Ok((ContentHash(upload.hasher.finalize()), upload.chunks))
    }

    /// Uploads the chunks of `batch` the server doesn't have.
    async fn flush_chunks(
        &mut self,
        keys: &ChunkKeys,
        batch: Vec<(ChunkId, Vec<u8>)>,
    ) -> Result<(), EngineError> {
        if batch.is_empty() {
            return Ok(());
        }
        let ids: Vec<ChunkId> = batch.iter().map(|(id, _)| *id).collect();
        let missing = self.server.missing(self.config.collection, ids).await?;
        let wanted: BTreeSet<[u8; 32]> = missing.ids.iter().map(|id| *id.0.as_bytes()).collect();
        let mut sent = BTreeSet::new();
        for (id, data) in batch {
            if wanted.contains(id.0.as_bytes()) && sent.insert(*id.0.as_bytes()) {
                let sealed = seal_chunk(
                    keys,
                    &mut self.rng,
                    self.config.collection.as_bytes(),
                    &data,
                )?;
                self.server
                    .put_chunk(self.config.collection, missing.lease, id, sealed.object)
                    .await?;
            }
        }
        Ok(())
    }

    /// Appends the prepared records in bounded commits. Returns `false` if a commit lost the
    /// race: nothing of it is recorded, and the caller plans again.
    async fn commit_uploads(
        &mut self,
        pending: Vec<Pending>,
        report: &mut SyncReport,
    ) -> Result<bool, EngineError> {
        // Keys of folders this upload creates or changes: their new children are sealed
        // under them before the folder's own record is committed and replayed.
        let pending_folders: BTreeMap<NodeId, &RecordKey> = pending
            .iter()
            .filter(|item| matches!(item.payload.kind, NodeKind::Folder))
            .filter_map(|item| Some((item.node, item.payload.key.as_ref()?)))
            .collect();
        let mut rest = pending.as_slice();
        while !rest.is_empty() {
            let epoch = self.config.keys.current().epoch();
            let meta = self.config.keys.current().meta();
            let head = self.remote.head;
            let seq = head.map_or(1, |head| head.seq + 1);
            let context = RecordContext {
                collection: self.config.collection,
                seq,
                epoch,
            };
            let mut records = Vec::new();
            let mut bytes = 0;
            let mut taken = 0;
            for item in rest {
                let parent_key = match item
                    .payload
                    .parent
                    .and_then(|parent| pending_folders.get(&parent))
                {
                    Some(key) => key.to_folder_key(),
                    None => self
                        .remote
                        .parent_key(item.payload.parent, self.config.keys.current())?,
                };
                let record = NodeRecord::seal(
                    item.node,
                    &item.payload,
                    &meta,
                    &parent_key,
                    &mut self.rng,
                    &context,
                )?;
                if !records.is_empty()
                    && (records.len() >= MAX_RECORDS
                        || bytes + record.sealed.len() > MAX_COMMIT_BYTES)
                {
                    break;
                }
                bytes += record.sealed.len();
                records.push(record);
                taken += 1;
            }
            let (batch, remaining) = rest.split_at(taken);
            let commit = Commit::create(
                &self.config.signing_key,
                &CommitDraft {
                    collection: self.config.collection,
                    seq,
                    prev: head.map(|head| head.hash),
                    epoch,
                    time_ms: self.clock.now_ms(),
                },
                &records,
            );
            let new_head = Head {
                seq,
                hash: commit.hash(),
            };
            // Once the commit may land, its versions are taken for good: record the counter
            // first, so a lost answer followed by a restart can't hand them out again.
            self.commit_index(IndexTxn {
                counter: Some(self.state.counter),
                ..IndexTxn::default()
            })
            .await?;
            match self
                .server
                .append(self.config.collection, head, commit)
                .await?
            {
                AppendResult::Appended(appended) if appended == new_head => {}
                AppendResult::Appended(_) | AppendResult::Conflict(_) => return Ok(false),
            }
            // The counter is already stored (above): only the head moves on.
            let mut txn = IndexTxn {
                head: Some(new_head),
                chain: vec![new_head],
                ..IndexTxn::default()
            };
            txn.put = self.carried_descendants(batch);
            for item in batch {
                let entry = RemoteEntry::from_payload(&item.payload, epoch);
                self.remote.apply(item.node, entry.clone());
                txn.remote.push((item.node, entry));
                match &item.base {
                    Some(base) => txn.put.push((item.node, base.clone())),
                    None => txn.remove.push(item.node),
                }
            }
            self.remote.head = Some(new_head);
            self.commit_index(txn).await?;
            report.commits += 1;
            rest = remaining;
        }
        Ok(true)
    }

    /// Index entries of everything inside folders whose move a batch commits, at their new
    /// paths, as a local move keeps them (see `relocate`). A stale path would hide an entry
    /// found only by its path (one whose file ID changed) and make its parent look new. The
    /// batch's own entries come after these and win.
    fn carried_descendants(&self, batch: &[Pending]) -> Vec<(NodeId, BaseEntry)> {
        let moves: Vec<(RelPath, RelPath)> = batch
            .iter()
            .filter_map(|item| folder_move(self.state.base.get(&item.node)?, item.base.as_ref()?))
            .collect();
        if moves.is_empty() {
            return Vec::new();
        }
        self.state
            .base
            .iter()
            .filter_map(|(node, entry)| {
                // The deepest moved folder holding it: its new path already includes the moves
                // of folders further up.
                let deepest = moves
                    .iter()
                    .filter(|(from, _)| entry.path != *from && entry.path.starts_with(from))
                    .max_by_key(|(from, _)| from.components().len())?;
                Some((
                    *node,
                    BaseEntry {
                        path: carry(&entry.path, std::slice::from_ref(deepest)),
                        ..entry.clone()
                    },
                ))
            })
            .collect()
    }
}

/// The move of a synced folder, from its index entry before and after: (old path, new path).
/// Only a folder whose path changed carries descendants: a moved file holds nothing, and a
/// folder that stayed put would rewrite its whole subtree for nothing.
fn folder_move(before: &BaseEntry, now: &BaseEntry) -> Option<(RelPath, RelPath)> {
    (matches!(before.kind, BaseKind::Folder { .. }) && before.path != now.path)
        .then(|| (before.path.clone(), now.path.clone()))
}

/// A temporary name for moving an entry out of the way (cycle breaking). Always a valid
/// name: a fixed prefix and the node ID in hex.
fn temporary_name(kind: &str, node: NodeId) -> Name {
    let hex: String = node.as_bytes().iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    });
    Name::new(&format!(".oxidrive-{kind}-{hex}"))
        .unwrap_or_else(|_| unreachable!("prefix and hex digits form a valid name"))
}

/// `path` after the moves (in order), for paths below a moved entry.
fn carry(path: &RelPath, moves: &[(RelPath, RelPath)]) -> RelPath {
    let mut current = path.clone();
    for (from, to) in moves {
        if current.starts_with(from) {
            let mut target = to.clone();
            for name in &current.components()[from.components().len()..] {
                target = target.join(name.clone());
            }
            current = target;
        }
    }
    current
}

/// [`Engine::keep_consistent`] over the known remote entries: the records left once every
/// one that would break the remote tree is dropped.
fn consistent(
    remote: &BTreeMap<NodeId, RemoteEntry>,
    case_insensitive: bool,
    mut pending: Vec<Pending>,
) -> Vec<Pending> {
    let key = |name: &Name| {
        if case_insensitive {
            name.fold_case()
        } else {
            name.as_str().to_owned()
        }
    };
    loop {
        // The tree after the commit: node → (parent, name, live).
        let mut tree: BTreeMap<NodeId, (Option<NodeId>, &Name, bool)> = remote
            .iter()
            .map(|(node, entry)| {
                let live = !matches!(entry.node.kind, RemoteKind::Deleted);
                (*node, (entry.node.parent, &entry.node.name, live))
            })
            .collect();
        // Records that put a node somewhere it isn't yet (new, moved or restored).
        let mut placing = BTreeSet::new();
        for item in &pending {
            let live = !matches!(item.payload.kind, NodeKind::Deleted);
            let placement = (item.payload.parent, &item.payload.name, live);
            if live && tree.get(&item.node) != Some(&placement) {
                placing.insert(item.node);
            }
            tree.insert(item.node, placement);
        }
        let changed: BTreeSet<NodeId> = pending.iter().map(|item| item.node).collect();
        let mut dropped = BTreeSet::new();

        let mut places: BTreeMap<(Option<NodeId>, String), Vec<NodeId>> = BTreeMap::new();
        for (node, (parent, name, live)) in &tree {
            if *live {
                places.entry((*parent, key(name))).or_default().push(*node);
            }
        }
        for members in places.values().filter(|members| members.len() > 1) {
            dropped.extend(members.iter().filter(|node| placing.contains(*node)));
        }
        for (node, (parent, _, live)) in &tree {
            let Some(parent) = parent.filter(|_| *live) else {
                continue;
            };
            match tree.get(&parent) {
                Some((_, _, true)) => {}
                Some((_, _, false)) if changed.contains(&parent) => {
                    dropped.insert(parent);
                }
                // Only records are dropped: a node no record touches (a remote tree that
                // is already broken) stays as it is.
                _ => {
                    dropped.insert(*node);
                }
            }
        }
        for &node in &placing {
            let mut seen = BTreeSet::new();
            let mut current = tree.get(&node).and_then(|(parent, _, _)| *parent);
            while let Some(ancestor) = current {
                if ancestor == node {
                    dropped.insert(node);
                    break;
                }
                if !seen.insert(ancestor) {
                    break;
                }
                current = tree.get(&ancestor).and_then(|(parent, _, _)| *parent);
            }
        }
        // Everything dropped is a record, so a pass that removes none is the last one.
        let before = pending.len();
        pending.retain(|item| !dropped.contains(&item.node));
        if pending.len() == before {
            return pending;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxisoft_drive_crypto::keys::NodeKey;

    /// Only a folder whose path changed counts as a move whose descendants are carried
    /// (DR-82: `&&` -> `||` survived the mutation run).
    #[test]
    fn only_a_moved_folder_carries_descendants() {
        let at = |text: &str, kind: BaseKind| BaseEntry {
            path: RelPath::parse(text).unwrap(),
            kind,
            version: version(1),
        };
        let folder = BaseKind::Folder { file_id: 7 };
        let file = BaseKind::File {
            stat: Stat {
                size: 1,
                mtime_ms: 1,
                file_id: 8,
                executable: false,
                change: 1,
            },
            content: ContentHash(oxisoft_drive_crypto::hash::hash(b"x")),
        };
        assert_eq!(
            folder_move(&at("p", folder.clone()), &at("q/p", folder.clone())),
            Some((RelPath::parse("p").unwrap(), RelPath::parse("q/p").unwrap()))
        );
        assert_eq!(
            folder_move(&at("p", folder.clone()), &at("p", folder)),
            None
        );
        assert_eq!(folder_move(&at("f", file.clone()), &at("g", file)), None);
    }

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 16])
    }

    fn version(counter: u64) -> Version {
        Version {
            device: DeviceId::from_bytes([9; 16]),
            counter,
        }
    }

    fn payload(parent: Option<u8>, name: &str, kind: NodeKind) -> NodePayload {
        let key = (!matches!(kind, NodeKind::Deleted))
            .then(|| RecordKey::folder(&NodeKey::from_record_bytes([parent.unwrap_or(0); 32])));
        NodePayload {
            format: NODE_FORMAT,
            parent: parent.map(id),
            name: Name::new(name).unwrap(),
            kind,
            version: version(1),
            base: None,
            key,
            key_gen: 0,
        }
    }

    /// A remote tree from (node, parent, name, kind).
    fn remote(entries: &[(u8, Option<u8>, &str, NodeKind)]) -> BTreeMap<NodeId, RemoteEntry> {
        entries
            .iter()
            .map(|(node, parent, name, kind)| {
                (
                    id(*node),
                    RemoteEntry::from_payload(&payload(*parent, name, kind.clone()), 0),
                )
            })
            .collect()
    }

    fn record(node: u8, parent: Option<u8>, name: &str, kind: NodeKind) -> Pending {
        Pending {
            node: id(node),
            payload: payload(parent, name, kind),
            base: None,
        }
    }

    fn kept(remote: &BTreeMap<NodeId, RemoteEntry>, pending: Vec<Pending>) -> Vec<NodeId> {
        consistent(remote, false, pending)
            .iter()
            .map(|item| item.node)
            .collect()
    }

    #[test]
    fn a_new_entry_at_a_taken_place_is_dropped_but_the_occupants_own_record_stays() {
        // 1 stays at "x" (a record that keeps its place, e.g. a rename back or an edit);
        // 2 is new at "x" and must yield.
        let remote = remote(&[(1, None, "x", NodeKind::Folder)]);
        let pending = vec![
            record(1, None, "x", NodeKind::Folder),
            record(2, None, "x", NodeKind::Folder),
        ];
        assert_eq!(kept(&remote, pending), vec![id(1)]);
    }

    #[test]
    fn deleting_a_folder_that_keeps_a_live_child_is_dropped() {
        let remote = remote(&[
            (1, None, "d", NodeKind::Folder),
            (2, Some(1), "child", NodeKind::Folder),
        ]);
        let pending = vec![
            record(1, None, "d", NodeKind::Deleted),
            record(3, None, "new", NodeKind::Folder),
        ];
        assert_eq!(kept(&remote, pending), vec![id(3)]);
    }

    #[test]
    fn a_new_entry_in_a_folder_deleted_remotely_is_dropped() {
        let remote = remote(&[(1, None, "d", NodeKind::Deleted)]);
        let pending = vec![
            record(2, Some(1), "child", NodeKind::Folder),
            record(3, None, "new", NodeKind::Folder),
        ];
        assert_eq!(kept(&remote, pending), vec![id(3)]);
    }

    #[test]
    fn a_new_entry_in_an_unknown_folder_is_dropped() {
        let pending = vec![
            record(2, Some(1), "child", NodeKind::Folder),
            record(3, None, "new", NodeKind::Folder),
        ];
        assert_eq!(kept(&BTreeMap::new(), pending), vec![id(3)]);
    }

    #[test]
    fn an_already_broken_remote_tree_does_not_drop_unrelated_records() {
        // 2 lives in a deleted folder and 4 in an unknown one: other devices' problem, not a
        // reason to hold back a record that does not touch them.
        let remote = remote(&[
            (1, None, "d", NodeKind::Deleted),
            (2, Some(1), "orphan", NodeKind::Folder),
            (4, Some(5), "lost", NodeKind::Folder),
        ]);
        let pending = vec![record(3, None, "new", NodeKind::Folder)];
        assert_eq!(kept(&remote, pending), vec![id(3)]);
    }

    #[test]
    fn two_folders_moved_into_each_other_are_both_dropped() {
        let remote = remote(&[
            (1, None, "a", NodeKind::Folder),
            (2, None, "b", NodeKind::Folder),
        ]);
        let pending = vec![
            record(1, Some(2), "a", NodeKind::Folder),
            record(2, Some(1), "b", NodeKind::Folder),
            record(3, None, "new", NodeKind::Folder),
        ];
        assert_eq!(kept(&remote, pending), vec![id(3)]);
    }

    #[test]
    fn a_folder_moved_into_its_own_grandchild_is_dropped() {
        let remote = remote(&[
            (1, None, "a", NodeKind::Folder),
            (2, Some(1), "b", NodeKind::Folder),
            (3, Some(2), "c", NodeKind::Folder),
        ]);
        let pending = vec![record(1, Some(3), "a", NodeKind::Folder)];
        assert_eq!(kept(&remote, pending), Vec::<NodeId>::new());
    }

    #[test]
    fn a_folder_moved_under_a_preexisting_loop_is_kept_and_the_check_ends() {
        // 1 and 2 already point at each other (a broken remote tree). Placing 3 inside 1
        // must neither hang nor count as 3 inside itself.
        let remote = remote(&[
            (1, Some(2), "a", NodeKind::Folder),
            (2, Some(1), "b", NodeKind::Folder),
            (3, None, "c", NodeKind::Folder),
        ]);
        let pending = vec![record(3, Some(1), "c", NodeKind::Folder)];
        assert_eq!(kept(&remote, pending), vec![id(3)]);
    }
}
