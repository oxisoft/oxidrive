//! Everything outside the engine, as traits (engineering standards §1, decision E2).
//!
//! The engine never touches a disk, a network or a clock directly. The daemon provides real
//! implementations; `oxisoft-drive-testkit` provides in-memory ones with failure injection.
//! Methods return `impl Future + Send`, so implementations may be async (HTTP) or immediate
//! (memory), and the engine runs on any executor.

use std::future::Future;

use oxisoft_drive_proto::api::{
    AppendResult, Commits, Devices, Head, InboxItems, Missing, StorageSource,
};
use oxisoft_drive_proto::{
    ChunkId, CollectionId, Commit, CommitHash, DeviceId, HeadAttestation, InboxItem, InboxItemId,
    LeaseId, Name, NodeId, Seq, Signed,
};

use crate::model::{BaseEntry, Stat};
use crate::path::RelPath;
use crate::reconcile::FsRules;
use crate::remote::RemoteEntry;

/// What an entry on disk is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsEntry {
    /// A file, with its stat.
    File(Stat),
    /// A folder, with its file ID.
    Folder {
        /// Inode (Unix) or file index (Windows).
        file_id: u64,
    },
}

/// One entry of a folder listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Its name.
    pub name: Name,
    /// What it is.
    pub entry: FsEntry,
}

/// A folder listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirList {
    /// Entries with valid names (symlinks and special files are left out).
    pub entries: Vec<DirEntry>,
    /// Names that aren't valid UTF-8 or aren't valid names; reported, never synced.
    pub unrepresentable: Vec<String>,
}

/// A temporary file being written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TempId(pub u64);

/// File system failures the engine distinguishes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FsError {
    /// The path doesn't exist.
    #[error("not found")]
    NotFound,
    /// The target already exists.
    #[error("already exists")]
    AlreadyExists,
    /// A folder to remove isn't empty.
    #[error("folder not empty")]
    NotEmpty,
    /// The entry no longer has the stat the engine expected: the user changed it.
    #[error("changed on disk")]
    Changed,
    /// Anything else.
    #[error("file system error: {0}")]
    Io(String),
}

/// The local folder of one collection. Paths are relative to its root.
pub trait FileSystem: Send + Sync {
    /// The name rules of this file system.
    fn rules(&self) -> FsRules;

    /// The entries of a folder.
    fn list(&self, dir: &RelPath) -> impl Future<Output = Result<DirList, FsError>> + Send;

    /// What is at `path`, or `None`.
    fn stat(&self, path: &RelPath)
    -> impl Future<Output = Result<Option<FsEntry>, FsError>> + Send;

    /// Up to `len` bytes of a file from `offset`; fewer only at the end.
    fn read(
        &self,
        path: &RelPath,
        offset: u64,
        len: usize,
    ) -> impl Future<Output = Result<Vec<u8>, FsError>> + Send;

    /// Creates a folder; returns its file ID. Fails if anything exists at `path`.
    fn create_dir(&self, path: &RelPath) -> impl Future<Output = Result<u64, FsError>> + Send;

    /// Renames a file or folder. Fails if `to` exists.
    fn rename(
        &self,
        from: &RelPath,
        to: &RelPath,
    ) -> impl Future<Output = Result<(), FsError>> + Send;

    /// Removes a file, only if it still has `expected` size and time. [`FsError::Changed`]
    /// if it doesn't, or if a folder is there now.
    fn remove_file(
        &self,
        path: &RelPath,
        expected: Stat,
    ) -> impl Future<Output = Result<(), FsError>> + Send;

    /// Removes an empty folder. [`FsError::Changed`] if a file is there now.
    fn remove_dir(&self, path: &RelPath) -> impl Future<Output = Result<(), FsError>> + Send;

    /// Starts a temporary file (inside `.oxidrive/tmp/`, decision X1).
    fn create_temp(&self) -> impl Future<Output = Result<TempId, FsError>> + Send;

    /// Appends to a temporary file.
    fn append_temp(
        &self,
        temp: TempId,
        data: &[u8],
    ) -> impl Future<Output = Result<(), FsError>> + Send;

    /// Atomically moves a temporary file to `target`, with the given time and executable bit.
    /// Only if `target` is absent (`expected` = `None`) or still has `expected` size and time.
    /// Returns the new stat.
    fn commit_temp(
        &self,
        temp: TempId,
        target: &RelPath,
        expected: Option<Stat>,
        mtime_ms: i64,
        executable: bool,
    ) -> impl Future<Output = Result<Stat, FsError>> + Send;

    /// Throws a temporary file away.
    fn discard_temp(&self, temp: TempId) -> impl Future<Output = Result<(), FsError>> + Send;
}

/// Server failures the engine distinguishes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ServerError {
    /// The server couldn't be reached or didn't answer; try again later.
    #[error("server unavailable: {0}")]
    Unavailable(String),
    /// The object doesn't exist.
    #[error("not found")]
    NotFound,
    /// The server refused the request.
    #[error("rejected: {0}")]
    Rejected(String),
    /// A commit declared an older collection key epoch than the server holds: the keys
    /// were rotated (`docs/device-revoke.md` §4). Not a stale head: fetch the new key
    /// envelopes and rewrite the commit under the newest epoch before trying again.
    #[error("collection key epoch moved on")]
    KeyEpochMoved,
    /// The account's quota is used up: no new content is taken until space is freed
    /// (`docs/storage-usage.md` §5). Not a failure to retry soon.
    #[error("account quota exceeded")]
    QuotaExceeded,
    /// The server's volume reached its reserve: no new content is taken until space comes
    /// back (`docs/storage-usage.md` §5). Not a failure to retry soon.
    #[error("server storage full")]
    StorageFull,
}

impl ServerError {
    /// Which storage is full, if this error says so: uploads pause instead of retrying.
    #[must_use]
    pub const fn full(&self) -> Option<StorageSource> {
        match self {
            Self::QuotaExceeded => Some(StorageSource::Account),
            Self::StorageFull => Some(StorageSource::Server),
            _ => None,
        }
    }
}

/// The server's view of one collection (server API §5, §6).
pub trait ServerApi: Send + Sync {
    /// The collection's head.
    fn head(
        &self,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Option<Head>, ServerError>> + Send;

    /// Commits after `after`, oldest first, at most `limit`.
    fn commits_after(
        &self,
        collection: CollectionId,
        after: Seq,
        limit: u32,
    ) -> impl Future<Output = Result<Commits, ServerError>> + Send;

    /// Appends a commit if the head is still `expected` (compare-and-swap).
    fn append(
        &self,
        collection: CollectionId,
        expected: Option<Head>,
        commit: Commit,
    ) -> impl Future<Output = Result<AppendResult, ServerError>> + Send;

    /// Which of `ids` the server lacks, with a lease protecting all of them.
    fn missing(
        &self,
        collection: CollectionId,
        ids: Vec<ChunkId>,
    ) -> impl Future<Output = Result<Missing, ServerError>> + Send;

    /// Stores a chunk object.
    fn put_chunk(
        &self,
        collection: CollectionId,
        lease: LeaseId,
        id: ChunkId,
        object: Vec<u8>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send;

    /// Fetches a chunk object.
    fn get_chunk(
        &self,
        collection: CollectionId,
        id: ChunkId,
    ) -> impl Future<Output = Result<Vec<u8>, ServerError>> + Send;
}

/// Head attestations (DR-136, `docs/head-attestations.md`): what a full device needs besides
/// [`ServerApi`] to publish the head it verified and to read the other devices' ones. The
/// server stores and serves them but can drop, withhold or roll them back, so the answer of
/// [`HeadAttestApi::attestations`] is untrusted input for [`crate::check_attestations`].
pub trait HeadAttestApi: ServerApi {
    /// Publishes this device's signed attestation of its verified head of `collection`.
    fn attest(
        &self,
        collection: CollectionId,
        attestation: &Signed<HeadAttestation>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send;

    /// Every device's latest attestation of `collection`, as the server has them.
    fn attestations(
        &self,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Vec<Signed<HeadAttestation>>, ServerError>> + Send;
}

/// The account's device list (DR-137, `docs/device-list.md`): what a full device needs besides
/// [`ServerApi`] to learn which devices the account trusts. The server only stores the signed
/// list and the certificates; the answer is untrusted input for [`crate::verify_devices`].
pub trait DevicesApi: ServerApi {
    /// The current signed device list with the certificates of every listed device (trusted
    /// and revoked), as the server has them (`GET /v1/devices`).
    fn devices(&self) -> impl Future<Output = Result<Devices, ServerError>> + Send;
}

/// The claiming side of the photo inbox (DR-123, docs/photo-inbox.md): what an unlocked
/// device needs besides [`ServerApi`] to list complete inbox items and drop them after the
/// claim commit. Full sessions only; the locked uploader never gets this.
pub trait InboxClaimApi: ServerApi {
    /// Complete items after `after` (the `created_ms` and ID of the last one seen), oldest
    /// first, at most `limit`, each with its grant.
    fn inbox_items(
        &self,
        collection: CollectionId,
        after: Option<(u64, InboxItemId)>,
        limit: u32,
    ) -> impl Future<Output = Result<InboxItems, ServerError>> + Send;

    /// Deletes a claimed item ([`ServerError::NotFound`] if it is gone already).
    fn delete_inbox_item(
        &self,
        collection: CollectionId,
        item: InboxItemId,
    ) -> impl Future<Output = Result<(), ServerError>> + Send;
}

/// The uploading side of the photo inbox (DR-123, docs/photo-inbox.md): the only calls a
/// locked device's inbox session has. It can add items and their declared chunks, and read
/// how many bytes are left; it can't list, read or delete anything.
pub trait InboxUploadApi: Send + Sync {
    /// Creates an item, declaring its chunks.
    fn create_inbox_item(
        &self,
        item: &Signed<InboxItem>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send;

    /// Stores one declared chunk of an open item; whether the item is complete now.
    fn put_inbox_chunk(
        &self,
        item: InboxItemId,
        chunk: ChunkId,
        object: Vec<u8>,
    ) -> impl Future<Output = Result<bool, ServerError>> + Send;

    /// Bytes the account may still store.
    fn inbox_quota(&self) -> impl Future<Output = Result<u64, ServerError>> + Send;
}

/// Everything the index holds for one collection on one device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexState {
    /// The last synced state, per node.
    pub base: crate::model::Base,
    /// The replayed remote state (sync protocol §7: kept, not replayed on every start).
    pub remote: std::collections::BTreeMap<NodeId, RemoteEntry>,
    /// The newest verified head.
    pub head: Option<Head>,
    /// The device's version counter (sync protocol §1).
    pub counter: u64,
    /// The hash of every commit this device verified, by sequence number (DR-136): compares
    /// another device's attestation of an older head with the chain this device saw.
    pub chain: std::collections::BTreeMap<Seq, CommitHash>,
    /// Per trusted device, the newest verified head attestation (DR-136). The server may
    /// serve an older one later or none at all; the remembered one stays the evidence.
    pub attested: std::collections::BTreeMap<DeviceId, Attested>,
    /// The fork or withholding alarm that halted this collection (DR-136): stored so the halt
    /// survives a restart; only the user lifts it.
    pub halted: Option<crate::attest::Alarm>,
    /// The newest account-signed device list this device accepted, with the certificate of
    /// every device it names (DR-137, `docs/device-list.md`): a served list may only replace
    /// it ([`crate::verify_devices`]), so a rollback to an older list is refused across
    /// restarts. `None` until the first verified list.
    pub devices: Option<Devices>,
}

/// What another device signed about its view of a collection (a verified head attestation,
/// DR-136).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attested {
    /// Sequence number of the head it saw.
    pub seq: Seq,
    /// Hash of that head.
    pub hash: CommitHash,
    /// When it signed, by its clock (milliseconds since the Unix epoch).
    pub time_ms: u64,
}

impl Attested {
    /// Whether it is newer evidence than `other`: a higher head, or the same head confirmed
    /// later.
    #[must_use]
    pub fn newer_than(&self, other: &Self) -> bool {
        (self.seq, self.time_ms) > (other.seq, other.time_ms)
    }
}

/// A change to the index, applied atomically.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexTxn {
    /// Base entries to store.
    pub put: Vec<(NodeId, BaseEntry)>,
    /// Base entries to drop.
    pub remove: Vec<NodeId>,
    /// Remote entries to store.
    pub remote: Vec<(NodeId, RemoteEntry)>,
    /// New verified head.
    pub head: Option<Head>,
    /// New version counter.
    pub counter: Option<u64>,
    /// Verified commits to remember in the chain (DR-136), usually each one up to `head`.
    pub chain: Vec<Head>,
    /// Attestations to remember, replacing the device's previous one.
    pub attested: Vec<(DeviceId, Attested)>,
    /// Halts the collection with this alarm (DR-136). Boxed: rare, and it would double the
    /// size of every transaction.
    pub halt: Option<Box<crate::attest::Alarm>>,
    /// Replaces the remembered device list (DR-137). Boxed: rare, and large.
    pub devices: Option<Box<Devices>>,
}

impl IndexTxn {
    /// Whether it changes nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.put.is_empty()
            && self.remove.is_empty()
            && self.remote.is_empty()
            && self.head.is_none()
            && self.counter.is_none()
            && self.chain.is_empty()
            && self.attested.is_empty()
            && self.halt.is_none()
            && self.devices.is_none()
    }

    /// Applies it to an in-memory state (what an index store does on disk).
    pub fn apply_to(&self, state: &mut IndexState) {
        for (node, entry) in &self.put {
            state.base.insert(*node, entry.clone());
        }
        for node in &self.remove {
            state.base.remove(node);
        }
        for (node, entry) in &self.remote {
            state.remote.insert(*node, entry.clone());
        }
        if let Some(head) = self.head {
            state.head = Some(head);
        }
        if let Some(counter) = self.counter {
            state.counter = counter;
        }
        for head in &self.chain {
            state.chain.insert(head.seq, head.hash);
        }
        for (device, attested) in &self.attested {
            state.attested.insert(*device, *attested);
        }
        if let Some(alarm) = &self.halt {
            state.halted = Some(**alarm);
        }
        if let Some(devices) = &self.devices {
            state.devices = Some((**devices).clone());
        }
    }
}

/// Index failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("index error: {0}")]
pub struct IndexError(pub String);

/// The device's persistent index for one collection (core engine §4).
pub trait IndexStore: Send + Sync {
    /// Everything stored.
    fn load(&self) -> impl Future<Output = Result<IndexState, IndexError>> + Send;

    /// Applies a transaction atomically: all of it or nothing.
    fn apply(&self, txn: IndexTxn) -> impl Future<Output = Result<(), IndexError>> + Send;
}

/// Wall-clock time; only used for timestamps people see (sync protocol §10).
pub trait Clock: Send + Sync {
    /// Now, milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;
}

// Shared implementations work through `Arc`, e.g. several devices using one test server.

impl<T: FileSystem> FileSystem for std::sync::Arc<T> {
    fn rules(&self) -> FsRules {
        (**self).rules()
    }

    fn list(&self, dir: &RelPath) -> impl Future<Output = Result<DirList, FsError>> + Send {
        (**self).list(dir)
    }

    fn stat(
        &self,
        path: &RelPath,
    ) -> impl Future<Output = Result<Option<FsEntry>, FsError>> + Send {
        (**self).stat(path)
    }

    fn read(
        &self,
        path: &RelPath,
        offset: u64,
        len: usize,
    ) -> impl Future<Output = Result<Vec<u8>, FsError>> + Send {
        (**self).read(path, offset, len)
    }

    fn create_dir(&self, path: &RelPath) -> impl Future<Output = Result<u64, FsError>> + Send {
        (**self).create_dir(path)
    }

    fn rename(
        &self,
        from: &RelPath,
        to: &RelPath,
    ) -> impl Future<Output = Result<(), FsError>> + Send {
        (**self).rename(from, to)
    }

    fn remove_file(
        &self,
        path: &RelPath,
        expected: Stat,
    ) -> impl Future<Output = Result<(), FsError>> + Send {
        (**self).remove_file(path, expected)
    }

    fn remove_dir(&self, path: &RelPath) -> impl Future<Output = Result<(), FsError>> + Send {
        (**self).remove_dir(path)
    }

    fn create_temp(&self) -> impl Future<Output = Result<TempId, FsError>> + Send {
        (**self).create_temp()
    }

    fn append_temp(
        &self,
        temp: TempId,
        data: &[u8],
    ) -> impl Future<Output = Result<(), FsError>> + Send {
        (**self).append_temp(temp, data)
    }

    fn commit_temp(
        &self,
        temp: TempId,
        target: &RelPath,
        expected: Option<Stat>,
        mtime_ms: i64,
        executable: bool,
    ) -> impl Future<Output = Result<Stat, FsError>> + Send {
        (**self).commit_temp(temp, target, expected, mtime_ms, executable)
    }

    fn discard_temp(&self, temp: TempId) -> impl Future<Output = Result<(), FsError>> + Send {
        (**self).discard_temp(temp)
    }
}

impl<T: ServerApi> ServerApi for std::sync::Arc<T> {
    fn head(
        &self,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Option<Head>, ServerError>> + Send {
        (**self).head(collection)
    }

    fn commits_after(
        &self,
        collection: CollectionId,
        after: Seq,
        limit: u32,
    ) -> impl Future<Output = Result<Commits, ServerError>> + Send {
        (**self).commits_after(collection, after, limit)
    }

    fn append(
        &self,
        collection: CollectionId,
        expected: Option<Head>,
        commit: Commit,
    ) -> impl Future<Output = Result<AppendResult, ServerError>> + Send {
        (**self).append(collection, expected, commit)
    }

    fn missing(
        &self,
        collection: CollectionId,
        ids: Vec<ChunkId>,
    ) -> impl Future<Output = Result<Missing, ServerError>> + Send {
        (**self).missing(collection, ids)
    }

    fn put_chunk(
        &self,
        collection: CollectionId,
        lease: LeaseId,
        id: ChunkId,
        object: Vec<u8>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        (**self).put_chunk(collection, lease, id, object)
    }

    fn get_chunk(
        &self,
        collection: CollectionId,
        id: ChunkId,
    ) -> impl Future<Output = Result<Vec<u8>, ServerError>> + Send {
        (**self).get_chunk(collection, id)
    }
}

impl<T: HeadAttestApi> HeadAttestApi for std::sync::Arc<T> {
    fn attest(
        &self,
        collection: CollectionId,
        attestation: &Signed<HeadAttestation>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        (**self).attest(collection, attestation)
    }

    fn attestations(
        &self,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Vec<Signed<HeadAttestation>>, ServerError>> + Send {
        (**self).attestations(collection)
    }
}

impl<T: DevicesApi> DevicesApi for std::sync::Arc<T> {
    fn devices(&self) -> impl Future<Output = Result<Devices, ServerError>> + Send {
        (**self).devices()
    }
}

impl<T: InboxClaimApi> InboxClaimApi for std::sync::Arc<T> {
    fn inbox_items(
        &self,
        collection: CollectionId,
        after: Option<(u64, InboxItemId)>,
        limit: u32,
    ) -> impl Future<Output = Result<InboxItems, ServerError>> + Send {
        (**self).inbox_items(collection, after, limit)
    }

    fn delete_inbox_item(
        &self,
        collection: CollectionId,
        item: InboxItemId,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        (**self).delete_inbox_item(collection, item)
    }
}

impl<T: InboxUploadApi> InboxUploadApi for std::sync::Arc<T> {
    fn create_inbox_item(
        &self,
        item: &Signed<InboxItem>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        (**self).create_inbox_item(item)
    }

    fn put_inbox_chunk(
        &self,
        item: InboxItemId,
        chunk: ChunkId,
        object: Vec<u8>,
    ) -> impl Future<Output = Result<bool, ServerError>> + Send {
        (**self).put_inbox_chunk(item, chunk, object)
    }

    fn inbox_quota(&self) -> impl Future<Output = Result<u64, ServerError>> + Send {
        (**self).inbox_quota()
    }
}

impl<T: IndexStore> IndexStore for std::sync::Arc<T> {
    fn load(&self) -> impl Future<Output = Result<IndexState, IndexError>> + Send {
        (**self).load()
    }

    fn apply(&self, txn: IndexTxn) -> impl Future<Output = Result<(), IndexError>> + Send {
        (**self).apply(txn)
    }
}

impl<T: Clock> Clock for std::sync::Arc<T> {
    fn now_ms(&self) -> u64 {
        (**self).now_ms()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(u64);

    impl Clock for Fixed {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn a_shared_clock_tells_the_inner_time() {
        let clock = std::sync::Arc::new(Fixed(1_765_000_000_000));
        assert_eq!(clock.now_ms(), 1_765_000_000_000);
    }

    #[test]
    fn only_a_transaction_without_changes_is_empty() {
        assert!(IndexTxn::default().is_empty());
        let counter = IndexTxn {
            counter: Some(1),
            ..IndexTxn::default()
        };
        assert!(!counter.is_empty());
        let head = Head {
            seq: 3,
            hash: CommitHash(oxisoft_drive_crypto::hash::Digest::from_bytes([3; 32])),
        };
        let chain = IndexTxn {
            chain: vec![head],
            ..IndexTxn::default()
        };
        assert!(!chain.is_empty());
        let attested = IndexTxn {
            attested: vec![(
                DeviceId::from_bytes([1; 16]),
                Attested {
                    seq: head.seq,
                    hash: head.hash,
                    time_ms: 0,
                },
            )],
            ..IndexTxn::default()
        };
        assert!(!attested.is_empty());
        let alarm = IndexTxn {
            halt: Some(Box::new(crate::attest::Alarm::Withheld {
                device: DeviceId::from_bytes([1; 16]),
                seq: 4,
                ours: None,
            })),
            ..IndexTxn::default()
        };
        assert!(!alarm.is_empty());
        let mut state = IndexState::default();
        alarm.apply_to(&mut state);
        assert_eq!(state.halted, alarm.halt.as_deref().copied());
        IndexTxn::default().apply_to(&mut state);
        assert_eq!(
            state.halted,
            alarm.halt.as_deref().copied(),
            "a later txn without one keeps it"
        );
    }

    #[test]
    fn a_device_list_change_is_not_empty_and_replaces_the_remembered_list() {
        use oxisoft_drive_crypto::sign::SigningKey;
        use oxisoft_drive_proto::{AccountId, DEVICE_FORMAT, DeviceList};
        use rand_core::SeedableRng;

        let mut rng = rand_chacha::ChaCha20Rng::from_seed([5; 32]);
        let account = AccountId::random(&mut rng);
        let key = SigningKey::generate(&mut rng);
        let devices = |version: u8| Devices {
            list: Signed::sign(
                &key,
                &DeviceList {
                    format: DEVICE_FORMAT,
                    account,
                    version: u64::from(version),
                    devices: Vec::new(),
                    revoked: vec![DeviceId::from_bytes([version; 16])],
                },
            ),
            certificates: Vec::new(),
        };
        let mut state = IndexState::default();
        let mut last = None;
        for version in [1, 2] {
            let served = devices(version);
            let txn = IndexTxn {
                devices: Some(Box::new(served.clone())),
                ..IndexTxn::default()
            };
            assert!(!txn.is_empty());
            txn.apply_to(&mut state);
            assert_eq!(state.devices.as_ref(), Some(&served));
            last = Some(served);
        }
        IndexTxn::default().apply_to(&mut state);
        assert_eq!(state.devices, last, "a later txn without one keeps it");
    }

    #[test]
    fn newer_evidence_is_a_higher_head_or_a_later_confirmation() {
        let at = |seq, time_ms| Attested {
            seq,
            hash: CommitHash(oxisoft_drive_crypto::hash::Digest::from_bytes([0; 32])),
            time_ms,
        };
        assert!(at(5, 1).newer_than(&at(4, 9)));
        assert!(at(5, 2).newer_than(&at(5, 1)));
        assert!(!at(5, 1).newer_than(&at(5, 1)));
        assert!(!at(4, 9).newer_than(&at(5, 1)));
    }
}
