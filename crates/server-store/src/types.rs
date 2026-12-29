//! Rows written to and read from a [`MetaStore`](crate::MetaStore).

use oxisoft_drive_proto::api::Head;
use oxisoft_drive_proto::{
    AccountId, ChunkId, CollectionId, CommitHash, DeviceId, InboxItemId, LeaseId, NodeId,
    PairingId, RecordHash, Seq,
};

/// Whether an account may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountStatus {
    /// In use.
    Active,
    /// Disabled by the admin: nothing but reading its status works.
    Disabled,
    /// Deleted by the admin: like disabled, for good; its data is freed.
    Deleted,
}

/// A new account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAccount {
    /// Its ID.
    pub id: AccountId,
    /// The account signing key (ASK) public key, which signs its device lists and
    /// certificates.
    pub signing_key: Vec<u8>,
    /// The encoded `Signed<KemKeyPublication>` (empty for accounts made without one).
    pub kem_key: Vec<u8>,
    /// Stored bytes allowed.
    pub quota_bytes: u64,
    /// Milliseconds since the Unix epoch.
    pub created_ms: u64,
}

/// A stored account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRow {
    /// Its ID.
    pub id: AccountId,
    /// The account signing key (ASK) public key.
    pub signing_key: Vec<u8>,
    /// The encoded `Signed<KemKeyPublication>` (empty if none).
    pub kem_key: Vec<u8>,
    /// Whether it may be used.
    pub status: AccountStatus,
    /// The admin's note from the invite (empty if none).
    pub label: String,
    /// Stored bytes allowed.
    pub quota_bytes: u64,
    /// Stored bytes used: the sizes of its collections' chunks.
    pub used_bytes: u64,
    /// Marked as admin with `oxidrive-server user admin`: its devices see the server's storage
    /// in bytes, not only as a percentage (DR-134). Grants nothing else.
    pub admin: bool,
    /// Milliseconds since the Unix epoch.
    pub created_ms: u64,
}

/// An account's device list, as signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDeviceList {
    /// The list's version (inside the signed bytes too).
    pub version: u64,
    /// The encoded `Signed<DeviceList>`.
    pub signed: Vec<u8>,
}

/// A device certificate, as signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCertificate {
    /// The device.
    pub device: DeviceId,
    /// The encoded `Signed<DeviceCertificate>`.
    pub signed: Vec<u8>,
}

/// A device's remote wipe command, as signed by another device of the account (DR-124).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredWipe {
    /// The device to wipe.
    pub target: DeviceId,
    /// The version of the device list that revokes the target (inside the signed bytes too).
    pub list_version: u64,
    /// The encoded wipe order (the server keeps `api::WipeOrder`: the signed wipe, the
    /// issuer's certificate and the list it is bound to); opaque to the store.
    pub signed: Vec<u8>,
}

/// A new collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCollection {
    /// Its ID, chosen by the client.
    pub id: CollectionId,
    /// The owning account.
    pub account: AccountId,
    /// The encrypted configuration, opaque to the server.
    pub config: Vec<u8>,
    /// Days superseded records are kept.
    pub retention_days: u32,
    /// Milliseconds since the Unix epoch.
    pub created_ms: u64,
    /// Its key, wrapped with the account key.
    pub key: Option<StoredEnvelope>,
}

/// A stored collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionRow {
    /// Its ID.
    pub id: CollectionId,
    /// The owning account.
    pub account: AccountId,
    /// The encrypted configuration.
    pub config: Vec<u8>,
    /// Days superseded records are kept.
    pub retention_days: u32,
    /// Milliseconds since the Unix epoch.
    pub created_ms: u64,
    /// When it was moved to the trash, if it was.
    pub deleted_ms: Option<u64>,
}

/// One record of a commit, prepared by the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRecord {
    /// The node it changes.
    pub node: NodeId,
    /// Its hash, as listed in the signed header.
    pub hash: RecordHash,
    /// The encoded record.
    pub body: Vec<u8>,
    /// The chunks it references (visible, D4).
    pub chunks: Vec<ChunkId>,
}

/// A verified commit, ready to append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAppend {
    /// The collection.
    pub collection: CollectionId,
    /// The head the writer saw.
    pub expected: Option<Head>,
    /// The new head: the commit's sequence number and hash.
    pub head: Head,
    /// The encoded `Signed<CommitHeader>`.
    pub header: Vec<u8>,
    /// The writing device.
    pub device: DeviceId,
    /// Milliseconds since the Unix epoch, when the server took it.
    pub received_ms: u64,
    /// Its records, in order.
    pub records: Vec<PreparedRecord>,
}

/// What an append did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendOutcome {
    /// Appended; the new head.
    Appended(Head),
    /// The head moved on (or never existed); the current head.
    Conflict(Option<Head>),
    /// Referenced chunks the collection doesn't store (checked inside the transaction, so
    /// garbage collection can't remove one meanwhile), each once.
    MissingChunks(Vec<ChunkId>),
}

/// A record slot as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredSlot {
    /// The encoded record.
    Present(Vec<u8>),
    /// Pruned; only its hash remains.
    Pruned(RecordHash),
}

/// A commit as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCommit {
    /// Its sequence number.
    pub seq: Seq,
    /// Its hash.
    pub hash: CommitHash,
    /// The encoded `Signed<CommitHeader>`.
    pub header: Vec<u8>,
    /// Its records, in order.
    pub records: Vec<StoredSlot>,
}

/// One record, by position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecordRef {
    /// The collection.
    pub collection: CollectionId,
    /// The commit's sequence number.
    pub seq: Seq,
    /// The record's position in the commit.
    pub index: u32,
}

/// A new upload lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLease {
    /// Its ID.
    pub id: LeaseId,
    /// The collection.
    pub collection: CollectionId,
    /// When it expires, milliseconds since the Unix epoch.
    pub expires_ms: u64,
    /// The chunks it protects, each once.
    pub chunks: Vec<ChunkId>,
}

/// A stored lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRow {
    /// Its ID.
    pub id: LeaseId,
    /// The collection.
    pub collection: CollectionId,
    /// When it expires, milliseconds since the Unix epoch.
    pub expires_ms: u64,
    /// The chunks it protects, in ID order.
    pub chunks: Vec<ChunkId>,
}

/// A newly stored chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewChunk {
    /// The collection.
    pub collection: CollectionId,
    /// The chunk.
    pub chunk: ChunkId,
    /// The stored object's size.
    pub size: u64,
    /// Milliseconds since the Unix epoch.
    pub stored_ms: u64,
}

/// A stored chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkRow {
    /// The collection's account (where the blob lives).
    pub account: AccountId,
    /// The collection.
    pub collection: CollectionId,
    /// The chunk.
    pub chunk: ChunkId,
    /// The stored object's size.
    pub size: u64,
    /// Milliseconds since the Unix epoch.
    pub stored_ms: u64,
    /// When garbage collection found it unused, if it is marked (server binary §5).
    pub garbage_ms: Option<u64>,
}

/// A wrapped key as stored: its addressing columns and the encoded proto `Envelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEnvelope {
    /// The envelope kind's code.
    pub kind: u8,
    /// The epoch of the wrapped key.
    pub epoch: u32,
    /// The recipient device, for keys wrapped to a device.
    pub device: Option<DeviceId>,
    /// The collection, for collection keys.
    pub collection: Option<CollectionId>,
    /// The encoded `Envelope`.
    pub encoded: Vec<u8>,
}

/// What a session may do (photo inbox, `docs/photo-inbox.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionScope {
    /// Everything the device may do: every route.
    Full,
    /// Only writes to the photo inbox, signed in with the device's inbox key.
    Inbox,
}

/// A signed-in device's session. The token itself is never stored, only its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionRow {
    /// The account.
    pub account: AccountId,
    /// The device.
    pub device: DeviceId,
    /// When it expires, milliseconds since the Unix epoch.
    pub expires_ms: u64,
    /// What it may do.
    pub scope: SessionScope,
}

/// A new inbox grant: a device's statement that its inbox key may write to an inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewInboxGrant {
    /// The account.
    pub account: AccountId,
    /// The granting device.
    pub device: DeviceId,
    /// The collection the inbox feeds.
    pub collection: CollectionId,
    /// The encoded inbox verifying key (inside the signed bytes too).
    pub inbox_key: Vec<u8>,
    /// The encoded `Signed<InboxGrant>`.
    pub signed: Vec<u8>,
    /// Milliseconds since the Unix epoch, when the server took it.
    pub created_ms: u64,
}

/// A stored inbox grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxGrantRow {
    /// Its number, unique on the server; items name the grant they were made under.
    pub serial: u64,
    /// The grant as taken.
    pub grant: NewInboxGrant,
    /// Whether its key may still sign in: `false` once replaced by a newer grant of the
    /// same device or once the device was revoked. Items made under it stay claimable.
    pub active: bool,
}

/// A new inbox item, open until all its chunks are uploaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewInboxItem {
    /// The collection.
    pub collection: CollectionId,
    /// The item's ID, chosen by the uploading device.
    pub item: InboxItemId,
    /// The grant it was made under ([`InboxGrantRow::serial`]).
    pub grant: u64,
    /// The uploading device.
    pub device: DeviceId,
    /// The encoded `Signed<InboxItem>`.
    pub signed: Vec<u8>,
    /// The chunks it declares (content, then thumbnails).
    pub chunks: Vec<ChunkId>,
    /// Milliseconds since the Unix epoch, when the server took it.
    pub created_ms: u64,
    /// When it is dropped with its chunks unless complete, milliseconds since the Unix epoch.
    pub expires_ms: u64,
}

/// A stored inbox item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxItemRow {
    /// The collection.
    pub collection: CollectionId,
    /// Its ID.
    pub item: InboxItemId,
    /// The grant it was made under.
    pub grant: u64,
    /// The uploading device.
    pub device: DeviceId,
    /// The encoded `Signed<InboxItem>`.
    pub signed: Vec<u8>,
    /// The chunks it declares, in ID order, each once.
    pub chunks: Vec<ChunkId>,
    /// Milliseconds since the Unix epoch.
    pub created_ms: u64,
    /// While open, when it expires; `None` once complete.
    pub expires_ms: Option<u64>,
}

/// A complete inbox item with the grant it was made under, for a claiming device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedInboxItem {
    /// The item.
    pub item: InboxItemRow,
    /// The grant's encoded `Signed<InboxGrant>`.
    pub grant: Vec<u8>,
}

/// A pending or approved device pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingRow {
    /// Its ID.
    pub id: PairingId,
    /// The encoded `PairingRequest`: the new device's public keys.
    pub request: Vec<u8>,
    /// When it expires, milliseconds since the Unix epoch.
    pub expires_ms: u64,
    /// The encoded `PairingApproval`, once approved.
    pub approval: Option<Vec<u8>>,
}

/// A device's latest signed head attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAttestation {
    /// The attesting device.
    pub device: DeviceId,
    /// The encoded `Signed<HeadAttestation>`.
    pub signed: Vec<u8>,
}
