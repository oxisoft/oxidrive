//! The service's rules on the real SQLite store and an in-memory blob store (server storage
//! §6): every rejection, leases and quotas, pruning, garbage collection and fsck.

#![cfg(test)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use oxisoft_drive_chunking::{ChunkKeys, seal_chunk};
use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::keys::{AccountKey, AccountSigningKey, CollectionKey, DeviceIdentity};
use oxisoft_drive_proto::api::Head;
use oxisoft_drive_proto::{
    AccountId, CertificateHash, ChunkId, ChunkRef, CollectionId, Commit, CommitDraft, ContentHash,
    DEVICE_FORMAT, DeviceCertificate, DeviceEntry, DeviceList, FileInfo, LeaseId, NODE_FORMAT,
    Name, NodeId, NodeKind, NodePayload, NodeRecord, RecordContext, RecordSlot, Signed, Version,
};
use oxisoft_drive_server::{
    BlobKey, BlobOp, ChunkBytes, Clock, MemBlobStore, RestoreReport, Service, ServiceError,
    Settings,
};
use oxisoft_drive_server_sqlite::SqliteStore;
use oxisoft_drive_server_store::MetaStore;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const DAY_MS: u64 = 86_400_000;

#[derive(Debug, Clone)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

type TestService = Service<SqliteStore, Arc<MemBlobStore>, TestClock, ChaCha20Rng>;

struct Fixture {
    service: TestService,
    blobs: Arc<MemBlobStore>,
    clock: TestClock,
    account: AccountId,
    account_key: AccountKey,
    signing: AccountSigningKey,
    devices: Vec<DeviceIdentity>,
    certificates: Vec<Signed<DeviceCertificate>>,
    collection: CollectionId,
    key: CollectionKey,
    rng: ChaCha20Rng,
    dir: tempfile::TempDir,
}

impl Fixture {
    /// An account with devices 0 and 1 trusted, and one collection.
    async fn new() -> Self {
        Self::with_quota(1 << 30).await
    }

    async fn with_quota(quota: u64) -> Self {
        Self::with_settings(quota, Settings::default()).await
    }

    async fn with_settings(quota: u64, settings: Settings) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let meta = SqliteStore::open(&dir.path().join("meta.db"))
            .await
            .unwrap();
        let blobs = Arc::new(MemBlobStore::new());
        let clock = TestClock(Arc::new(AtomicU64::new(10 * DAY_MS)));
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let service = Service::new(
            meta,
            Arc::clone(&blobs),
            clock.clone(),
            ChaCha20Rng::seed_from_u64(8),
            settings,
        );
        let signing = AccountSigningKey::generate(&mut rng);
        let mut fixture = Self {
            service,
            blobs,
            clock,
            account: AccountId::random(&mut rng),
            account_key: AccountKey::generate(&mut rng, 0),
            signing,
            devices: (0..3).map(|_| DeviceIdentity::generate(&mut rng)).collect(),
            certificates: Vec::new(),
            collection: CollectionId::random(&mut rng),
            key: CollectionKey::generate(&mut rng, 0),
            rng,
            dir,
        };
        fixture
            .service
            .create_account(fixture.account, &fixture.signing.verifying_key(), quota)
            .await
            .unwrap();
        fixture.certificates = (0..3)
            .map(|device| fixture.make_certificate(device))
            .collect();
        let certificates = vec![fixture.certificate(0), fixture.certificate(1)];
        let list = fixture.list(1, &certificates, &[]);
        fixture
            .service
            .put_device_list(fixture.account, None, &list, &certificates)
            .await
            .unwrap();
        fixture
            .service
            .create_collection(fixture.account, fixture.collection, vec![1], 30)
            .await
            .unwrap();
        fixture
    }

    /// Device `device`'s certificate, made once.
    fn certificate(&self, device: usize) -> Signed<DeviceCertificate> {
        self.certificates[device].clone()
    }

    fn make_certificate(&mut self, device: usize) -> Signed<DeviceCertificate> {
        let identity = &self.devices[device];
        let certificate = DeviceCertificate::new(
            self.account,
            (identity.verifying_key(), identity.kem_public_key()),
            "device",
            &self.account_key.meta(),
            &mut self.rng,
            1,
        )
        .unwrap();
        Signed::sign(self.signing.signing_key(), &certificate)
    }

    fn list(
        &self,
        version: u64,
        trusted: &[Signed<DeviceCertificate>],
        revoked: &[usize],
    ) -> Signed<DeviceList> {
        let list = DeviceList {
            format: DEVICE_FORMAT,
            account: self.account,
            version,
            devices: trusted
                .iter()
                .map(|signed| DeviceEntry {
                    device: signed.decode_unverified().unwrap().device,
                    certificate: CertificateHash(signed.hash()),
                })
                .collect(),
            revoked: revoked
                .iter()
                .map(|device| {
                    oxisoft_drive_proto::DeviceId::from_key(&self.devices[*device].verifying_key())
                })
                .collect(),
        };
        Signed::sign(self.signing.signing_key(), &list)
    }

    fn chunk(&mut self, plaintext: &[u8]) -> (ChunkId, Vec<u8>) {
        let file = oxisoft_drive_crypto::keys::FileKey::generate(&mut self.rng);
        let sealed = seal_chunk(
            &ChunkKeys::new(&file, self.key.epoch()),
            &mut self.rng,
            self.collection.as_bytes(),
            plaintext,
        )
        .unwrap();
        (ChunkId(sealed.id), sealed.object)
    }

    /// A commit by `device` following `previous`, one record per (node, chunks).
    fn commit(
        &mut self,
        device: usize,
        previous: Option<Head>,
        records: &[(u8, Vec<ChunkId>)],
    ) -> Commit {
        self.commit_at(device, previous, records, 0)
    }

    /// [`Fixture::commit`] declaring key epoch `epoch`.
    fn commit_at(
        &mut self,
        device: usize,
        previous: Option<Head>,
        records: &[(u8, Vec<ChunkId>)],
        epoch: u32,
    ) -> Commit {
        let seq = previous.map_or(1, |head| head.seq + 1);
        let context = RecordContext {
            collection: self.collection,
            seq,
            epoch,
        };
        let identity = &self.devices[device];
        let sealed: Vec<NodeRecord> = records
            .iter()
            .map(|(node, chunks)| {
                let payload = NodePayload {
                    format: NODE_FORMAT,
                    parent: None,
                    name: Name::new(&format!("file {node}")).unwrap(),
                    kind: NodeKind::File(FileInfo {
                        sealed: None,
                        size: 1,
                        mtime_ms: 1,
                        executable: false,
                        content_hash: ContentHash(hash::hash(&[*node])),
                        chunks: chunks
                            .iter()
                            .map(|id| ChunkRef { id: *id, len: 1 })
                            .collect(),
                    }),
                    version: Version {
                        device: oxisoft_drive_proto::DeviceId::from_key(&identity.verifying_key()),
                        counter: seq,
                    },
                    base: None,
                    key: Some(oxisoft_drive_proto::RecordKey::new_file(&mut self.rng)),
                    key_gen: 0,
                };
                NodeRecord::seal(
                    NodeId::from_bytes([*node; 16]),
                    &payload,
                    &self.key.meta(),
                    &self.key.root(),
                    &mut self.rng,
                    &context,
                )
                .unwrap()
            })
            .collect();
        Commit::create(
            identity.signing_key(),
            &CommitDraft {
                collection: self.collection,
                seq,
                prev: previous.map(|head| head.hash),
                epoch,
                time_ms: 1,
            },
            &sealed,
        )
    }

    /// Uploads chunks the server lacks, under a fresh lease.
    async fn upload(&mut self, chunks: &[(ChunkId, Vec<u8>)]) -> LeaseId {
        let ids: Vec<ChunkId> = chunks.iter().map(|(id, _)| *id).collect();
        let missing = self
            .service
            .missing(self.account, self.collection, &ids)
            .await
            .unwrap();
        for (id, object) in chunks {
            if missing.ids.contains(id) {
                self.service
                    .put_chunk(self.account, self.collection, missing.lease, *id, object)
                    .await
                    .unwrap();
            }
        }
        missing.lease
    }

    async fn append(&self, expected: Option<Head>, commit: &Commit) -> Result<Head, ServiceError> {
        self.service
            .append(self.account, self.collection, expected, commit)
            .await
    }

    fn advance(&self, ms: u64) {
        self.clock.0.fetch_add(ms, Ordering::SeqCst);
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "reads like an assertion around a call"
)]
fn invalid(result: Result<impl std::fmt::Debug, ServiceError>) -> bool {
    matches!(result, Err(ServiceError::Invalid(_)))
}

#[tokio::test]
async fn upload_commit_and_read_back() {
    let mut f = Fixture::new().await;
    let chunks = [f.chunk(b"first chunk"), f.chunk(b"second chunk")];
    f.upload(&chunks).await;
    let ids: Vec<ChunkId> = chunks.iter().map(|(id, _)| *id).collect();
    let commit = f.commit(0, None, &[(1, ids.clone()), (2, Vec::new())]);
    let head = f.append(None, &commit).await.unwrap();
    assert_eq!(
        head,
        Head {
            seq: 1,
            hash: commit.hash()
        }
    );
    assert_eq!(
        f.service.head(f.account, f.collection).await.unwrap(),
        Some(head)
    );
    let read = f
        .service
        .commits_after(f.account, f.collection, 0, 10)
        .await
        .unwrap();
    assert_eq!((read.commits, read.more), (vec![commit.clone()], false));
    for (id, object) in &chunks {
        assert_eq!(
            &f.service
                .get_chunk(f.account, f.collection, *id)
                .await
                .unwrap(),
            object
        );
    }
    // Paging reports that more follow.
    let second = f.commit(1, Some(head), &[(2, ids)]);
    f.append(Some(head), &second).await.unwrap();
    let page = f
        .service
        .commits_after(f.account, f.collection, 0, 1)
        .await
        .unwrap();
    assert_eq!((page.commits.len(), page.more), (1, true));
    // A page exactly as long as what is left has no more after it.
    let page = f
        .service
        .commits_after(f.account, f.collection, 0, 2)
        .await
        .unwrap();
    assert_eq!((page.commits.len(), page.more), (2, false));
    assert_eq!(
        f.service
            .get_chunk(f.account, f.collection, ChunkId(hash::hash(b"x")))
            .await,
        Err(ServiceError::NotFound)
    );
}

#[tokio::test]
async fn device_list_rules() {
    let mut f = Fixture::new().await;
    let (zero, one, two) = (f.certificate(0), f.certificate(1), f.certificate(2));
    let add_two = f.list(2, &[zero.clone(), one.clone(), two.clone()], &[]);
    // Stale expectations conflict.
    assert_eq!(
        f.service
            .put_device_list(f.account, None, &add_two, std::slice::from_ref(&two))
            .await,
        Err(ServiceError::Conflict(None))
    );
    // A trusted device needs a certificate.
    assert!(invalid(
        f.service
            .put_device_list(f.account, Some(1), &add_two, &[])
            .await
    ));
    f.service
        .put_device_list(f.account, Some(1), &add_two, std::slice::from_ref(&two))
        .await
        .unwrap();
    // Same version again: stale, like a list another device got in first.
    let again = f.list(2, std::slice::from_ref(&zero), &[]);
    assert_eq!(
        f.service
            .put_device_list(f.account, Some(2), &again, &[])
            .await,
        Err(ServiceError::Conflict(None))
    );
    // Revoking device 1, then trusting it again, is refused.
    let revoke = f.list(3, &[zero.clone(), two.clone()], &[1]);
    f.service
        .put_device_list(f.account, Some(2), &revoke, &[])
        .await
        .unwrap();
    let readd = f.list(4, &[zero.clone(), one.clone(), two.clone()], &[]);
    assert!(invalid(
        f.service
            .put_device_list(f.account, Some(3), &readd, &[])
            .await
    ));
    // A list signed by another key is refused.
    let stranger = AccountSigningKey::generate(&mut f.rng);
    let forged = Signed::sign(
        stranger.signing_key(),
        &f.list(4, std::slice::from_ref(&zero), &[1])
            .decode_unverified()
            .unwrap(),
    );
    assert!(invalid(
        f.service
            .put_device_list(f.account, Some(3), &forged, &[])
            .await
    ));
    // An entry whose certificate hash doesn't match.
    let mut wrong = f
        .list(4, &[zero.clone(), two.clone()], &[1])
        .decode_unverified()
        .unwrap();
    wrong.devices[1].certificate = CertificateHash(hash::hash(b"other"));
    let wrong = Signed::sign(f.signing.signing_key(), &wrong);
    assert!(invalid(
        f.service
            .put_device_list(f.account, Some(3), &wrong, &[])
            .await
    ));
    // A list for another account.
    let mut elsewhere = f.list(4, &[zero], &[1]).decode_unverified().unwrap();
    elsewhere.account = AccountId::from_bytes([1; 16]);
    let elsewhere = Signed::sign(f.signing.signing_key(), &elsewhere);
    assert!(invalid(
        f.service
            .put_device_list(f.account, Some(3), &elsewhere, &[])
            .await
    ));
    // Unknown accounts.
    assert_eq!(
        f.service
            .put_device_list(AccountId::from_bytes([2; 16]), None, &add_two, &[])
            .await,
        Err(ServiceError::NotFound)
    );
}

#[tokio::test]
async fn commits_from_untrusted_or_revoked_devices_are_refused() {
    let mut f = Fixture::new().await;
    // Device 2 was never trusted.
    let stranger = f.commit(2, None, &[(1, Vec::new())]);
    assert_eq!(
        f.append(None, &stranger).await,
        Err(ServiceError::Untrusted)
    );
    // Device 1 is revoked.
    let zero = f.certificate(0);
    let revoke = f.list(2, &[zero], &[1]);
    f.service
        .put_device_list(f.account, Some(1), &revoke, &[])
        .await
        .unwrap();
    let revoked = f.commit(1, None, &[(1, Vec::new())]);
    assert_eq!(f.append(None, &revoked).await, Err(ServiceError::Untrusted));
    // A header claiming device 0 but signed by device 1.
    let mut forged = f.commit(1, None, &[(1, Vec::new())]);
    let genuine = f.commit(0, None, &[(1, Vec::new())]);
    forged.header = Signed::sign(
        f.devices[1].signing_key(),
        &genuine.header.decode_unverified().unwrap(),
    );
    assert!(invalid(f.append(None, &forged).await));
    f.append(None, &genuine).await.unwrap();
}

#[tokio::test]
async fn malformed_and_stale_commits_are_refused() {
    let mut f = Fixture::new().await;
    let first = f.commit(0, None, &[(1, Vec::new())]);
    let head = f.append(None, &first).await.unwrap();
    // Stale: the current head comes back.
    let stale = f.commit(0, None, &[(2, Vec::new())]);
    assert_eq!(
        f.append(None, &stale).await,
        Err(ServiceError::Conflict(Some(head)))
    );
    // A record changed after signing.
    let mut tampered = f.commit(0, Some(head), &[(2, Vec::new())]);
    if let RecordSlot::Present(bytes) = &mut tampered.records[0] {
        bytes[0] ^= 1;
    }
    assert!(invalid(f.append(Some(head), &tampered).await));
    // A pruned slot in a new commit.
    let mut pruned = f.commit(0, Some(head), &[(2, Vec::new())]);
    pruned.prune(0);
    assert!(invalid(f.append(Some(head), &pruned).await));
    // A commit for another collection.
    let other = CollectionId::from_bytes([3; 16]);
    f.service
        .create_collection(f.account, other, Vec::new(), 30)
        .await
        .unwrap();
    let moved = f.commit(0, None, &[(2, Vec::new())]);
    assert!(invalid(
        f.service.append(f.account, other, None, &moved).await
    ));
    // A chunk nobody uploaded.
    let (ghost, _) = f.chunk(b"never uploaded");
    let wanting = f.commit(0, Some(head), &[(2, vec![ghost])]);
    assert_eq!(
        f.append(Some(head), &wanting).await,
        Err(ServiceError::MissingChunks(vec![ghost]))
    );
    // Over the commit size limit.
    let many: Vec<(u8, Vec<ChunkId>)> = (0..=255).map(|node| (node, Vec::new())).collect();
    let huge = f.commit(0, Some(head), &many);
    let tight = Settings {
        limits: oxisoft_drive_proto::api::Limits {
            max_commit: 1000,
            ..Settings::default().limits
        },
        ..Settings::default()
    };
    let small = Service::new(
        SqliteStore::open(&f.dir.path().join("other.db"))
            .await
            .unwrap(),
        MemBlobStore::new(),
        f.clock.clone(),
        ChaCha20Rng::seed_from_u64(1),
        tight,
    );
    small
        .create_account(f.account, &f.signing.verifying_key(), 1)
        .await
        .unwrap();
    small
        .create_collection(f.account, f.collection, Vec::new(), 1)
        .await
        .unwrap();
    assert_eq!(
        small.append(f.account, f.collection, None, &huge).await,
        Err(ServiceError::TooLarge)
    );
    // No device list at all.
    let fine = f.commit(0, None, &[(1, Vec::new())]);
    assert_eq!(
        small.append(f.account, f.collection, None, &fine).await,
        Err(ServiceError::Untrusted)
    );
    // Someone else's collection is not found.
    let stranger = AccountId::from_bytes([9; 16]);
    f.service
        .create_account(stranger, &f.signing.verifying_key(), 1)
        .await
        .unwrap();
    assert_eq!(
        f.service
            .append(stranger, f.collection, Some(head), &stale)
            .await,
        Err(ServiceError::NotFound)
    );
    assert_eq!(
        f.service.head(stranger, f.collection).await,
        Err(ServiceError::NotFound)
    );
}

#[tokio::test]
async fn a_commit_exactly_at_the_size_limit_passes() {
    let mut f = Fixture::new().await;
    let fine = f.commit(0, None, &[(1, Vec::new())]);
    // Exactly at the limit the size check passes (and the missing device list refuses it);
    // one byte less of limit and the size check refuses it.
    let size = fine.header.bytes().len()
        + fine
            .records
            .iter()
            .map(|slot| match slot {
                RecordSlot::Present(body) => body.len(),
                RecordSlot::Pruned(_) => 0,
            })
            .sum::<usize>();
    for (limit, expected) in [
        (size, ServiceError::Untrusted),
        (size - 1, ServiceError::TooLarge),
    ] {
        let exact = Service::new(
            SqliteStore::open(&f.dir.path().join(format!("exact-{limit}.db")))
                .await
                .unwrap(),
            MemBlobStore::new(),
            f.clock.clone(),
            ChaCha20Rng::seed_from_u64(1),
            Settings {
                limits: oxisoft_drive_proto::api::Limits {
                    max_commit: limit.try_into().unwrap(),
                    ..Settings::default().limits
                },
                ..Settings::default()
            },
        );
        exact
            .create_account(f.account, &f.signing.verifying_key(), 1)
            .await
            .unwrap();
        exact
            .create_collection(f.account, f.collection, Vec::new(), 1)
            .await
            .unwrap();
        assert_eq!(
            exact.append(f.account, f.collection, None, &fine).await,
            Err(expected)
        );
    }
}

#[tokio::test]
async fn leases_objects_and_quotas() {
    let mut f = Fixture::with_quota(3000).await;
    let (id, object) = f.chunk(&[7; 500]);
    let (other_id, other_object) = f.chunk(&[8; 500]);
    let missing = f
        .service
        .missing(f.account, f.collection, &[id, id])
        .await
        .unwrap();
    assert_eq!(missing.ids, [id]);
    assert_eq!(
        missing.lease_expires_ms,
        10 * DAY_MS + Settings::default().lease_ms
    );
    let put = |lease, chunk, object: Vec<u8>| {
        let service = &f.service;
        let (account, collection) = (f.account, f.collection);
        async move {
            service
                .put_chunk(account, collection, lease, chunk, &object)
                .await
        }
    };
    // The lease covers `id` only, in this collection, until it expires.
    assert_eq!(
        put(missing.lease, other_id, other_object.clone()).await,
        Err(ServiceError::BadLease)
    );
    assert_eq!(
        put(LeaseId::from_bytes([1; 16]), id, object.clone()).await,
        Err(ServiceError::BadLease)
    );
    assert!(invalid(
        put(missing.lease, id, b"not an object".to_vec()).await
    ));
    let oversize = vec![1; Settings::default().limits.max_object as usize + 1];
    assert_eq!(
        put(missing.lease, id, oversize).await,
        Err(ServiceError::TooLarge)
    );
    put(missing.lease, id, object.clone()).await.unwrap();
    // Again: a no-op.
    put(missing.lease, id, object.clone()).await.unwrap();
    f.advance(Settings::default().lease_ms);
    assert_eq!(
        put(missing.lease, id, object.clone()).await,
        Err(ServiceError::BadLease)
    );

    // Quota: 3000 bytes. Fill it, then new uploads are refused.
    let mut used = f
        .service
        .meta()
        .account(f.account)
        .await
        .map(|row| row.unwrap().used_bytes)
        .unwrap();
    let mut seed = 0_u8;
    let refused = loop {
        seed += 1;
        let (id, object) = f.chunk(&[seed; 700]);
        let lease = f.service.missing(f.account, f.collection, &[id]).await;
        let Ok(lease) = lease else {
            break lease.map(drop);
        };
        match f
            .service
            .put_chunk(f.account, f.collection, lease.lease, id, &object)
            .await
        {
            Ok(()) => used += object.len() as u64,
            Err(error) => break Err(error),
        }
    };
    assert_eq!(refused, Err(ServiceError::QuotaExceeded));
    assert!(used <= 3000);
    let too_many = vec![id; Settings::default().limits.max_batch as usize + 1];
    assert_eq!(
        f.service.missing(f.account, f.collection, &too_many).await,
        Err(ServiceError::TooLarge)
    );
}

#[tokio::test]
async fn limits_and_quota_hold_exactly_at_their_edge() {
    // One chunk object fills both the object limit and the quota to the byte.
    let mut probe = Fixture::new().await;
    let (_, sample) = probe.chunk(&[5; 300]);
    let size = sample.len() as u64;
    let mut f = Fixture::with_quota(size).await;
    let (id, object) = f.chunk(&[5; 300]);
    let (other, _) = f.chunk(&[6; 300]);
    assert_eq!(object.len() as u64, size);
    let mut settings = Settings::default();
    settings.limits.max_object = size.try_into().unwrap();
    let service = Service::new(
        SqliteStore::open(&f.dir.path().join("edge.db"))
            .await
            .unwrap(),
        MemBlobStore::new(),
        f.clock.clone(),
        ChaCha20Rng::seed_from_u64(2),
        settings,
    );
    service
        .create_account(f.account, &f.signing.verifying_key(), size)
        .await
        .unwrap();
    service
        .create_collection(f.account, f.collection, Vec::new(), 1)
        .await
        .unwrap();
    // A batch of exactly max_batch IDs is fine.
    let batch = vec![id; Settings::default().limits.max_batch as usize];
    let missing = service
        .missing(f.account, f.collection, &batch)
        .await
        .unwrap();
    assert_eq!(missing.ids, [id]);
    // An object of exactly max_object bytes that fills the quota exactly is stored.
    service
        .put_chunk(f.account, f.collection, missing.lease, id, &object)
        .await
        .unwrap();
    // The quota is full now: asking for a chunk the server has still works, a new one not.
    let known = service
        .missing(f.account, f.collection, &[id])
        .await
        .unwrap();
    assert_eq!(known.ids, Vec::<ChunkId>::new());
    assert_eq!(
        service.missing(f.account, f.collection, &[other]).await,
        Err(ServiceError::QuotaExceeded)
    );
}

#[tokio::test]
async fn garbage_collection_counts_expired_sessions_and_pairings() {
    use oxisoft_drive_proto::{DeviceId, PairingId};
    use oxisoft_drive_server_store::{PairingRow, SessionRow, SessionScope};
    let f = Fixture::new().await;
    let now = f.clock.now_ms();
    let device = DeviceId::from_key(&f.devices[0].verifying_key());
    for hash in [[1; 32], [2; 32]] {
        f.service
            .meta()
            .create_session(
                hash,
                &SessionRow {
                    account: f.account,
                    device,
                    expires_ms: now + 1,
                    scope: SessionScope::Full,
                },
            )
            .await
            .unwrap();
    }
    f.service
        .meta()
        .create_pairing(&PairingRow {
            id: PairingId::from_bytes([4; 16]),
            request: vec![1],
            expires_ms: now + 1,
            approval: None,
        })
        .await
        .unwrap();
    assert_eq!(f.service.collect_garbage().await.unwrap().sign_ins, 0);
    f.advance(2);
    // Two sessions and one pairing: three sign-ins.
    assert_eq!(f.service.collect_garbage().await.unwrap().sign_ins, 3);
}

#[tokio::test]
async fn pruning_garbage_collection_and_fsck() {
    let mut f = Fixture::new().await;
    let (old, new, spare) = (f.chunk(b"old"), f.chunk(b"new"), f.chunk(b"spare"));
    f.upload(std::slice::from_ref(&old)).await;
    let first = f.commit(0, None, &[(1, vec![old.0])]);
    let head = f.append(None, &first).await.unwrap();
    f.upload(std::slice::from_ref(&new)).await;
    let second = f.commit(0, Some(head), &[(1, vec![new.0])]);
    f.append(Some(head), &second).await.unwrap();
    // Uploaded under a lease, never committed.
    f.upload(std::slice::from_ref(&spare)).await;

    // Within retention nothing goes; the leased chunk stays while its lease holds.
    assert_eq!(f.service.prune().await.unwrap(), 0);
    let report = f.service.collect_garbage().await.unwrap();
    assert_eq!((report.chunks, report.leases), (0, 0));
    assert_eq!(f.blobs.len(), 3);
    assert!(f.service.fsck().await.unwrap().is_clean());

    // Past the lease: the spare chunk is marked, and goes a grace period later.
    let grace = Settings::default().garbage_grace_ms;
    f.advance(Settings::default().lease_ms);
    let report = f.service.collect_garbage().await.unwrap();
    assert_eq!((report.marked, report.chunks, report.leases), (1, 0, 3));
    assert_eq!(f.blobs.len(), 3);
    f.advance(grace - 1);
    assert_eq!(f.service.collect_garbage().await.unwrap().chunks, 0);
    f.advance(1);
    assert_eq!(f.service.collect_garbage().await.unwrap().chunks, 1);
    // Past retention: the old record goes, and its chunk a grace period later.
    f.advance(30 * DAY_MS);
    assert_eq!(f.service.prune().await.unwrap(), 1);
    assert_eq!(f.service.collect_garbage().await.unwrap().marked, 1);
    f.advance(grace);
    let report = f.service.collect_garbage().await.unwrap();
    assert_eq!(report.chunks, 1);
    assert_eq!(report.bytes, old.1.len() as u64);
    assert_eq!(f.blobs.len(), 1);
    assert_eq!(
        f.service.get_chunk(f.account, f.collection, old.0).await,
        Err(ServiceError::NotFound)
    );
    assert_eq!(
        f.service
            .get_chunk(f.account, f.collection, new.0)
            .await
            .unwrap(),
        new.1
    );
    // The pruned commit still verifies: its record is a hash now.
    let commits = f
        .service
        .commits_after(f.account, f.collection, 0, 10)
        .await
        .unwrap()
        .commits;
    assert!(matches!(commits[0].records[0], RecordSlot::Pruned(_)));
    let key = |id| BlobKey::new(f.account, f.collection, id);
    assert_eq!(
        oxisoft_drive_proto::verify_chain(f.collection, None, &commits, |device| {
            f.devices
                .iter()
                .map(DeviceIdentity::verifying_key)
                .find(|key| oxisoft_drive_proto::DeviceId::from_key(key) == *device)
        })
        .map(|headers| headers.len()),
        Ok(2)
    );

    // fsck finds a missing object, an orphan and a wrong size.
    assert!(f.service.fsck().await.unwrap().is_clean());
    f.blobs.remove(&key(new.0));
    f.blobs.insert(key(spare.0), spare.1.clone());
    let report = f.service.fsck().await.unwrap();
    assert_eq!(report.missing_objects, [key(new.0)]);
    assert_eq!(report.orphan_objects, [key(spare.0)]);
    f.blobs.insert(key(new.0), vec![0; 3]);
    assert_eq!(f.service.fsck().await.unwrap().wrong_sizes, [key(new.0)]);
}

#[tokio::test]
async fn a_failed_object_write_records_nothing() {
    let mut f = Fixture::new().await;
    let (id, object) = f.chunk(b"chunk");
    let missing = f
        .service
        .missing(f.account, f.collection, &[id])
        .await
        .unwrap();
    f.blobs.fail_next(BlobOp::Put);
    assert!(matches!(
        f.service
            .put_chunk(f.account, f.collection, missing.lease, id, &object)
            .await,
        Err(ServiceError::Blob(_))
    ));
    let again = f
        .service
        .missing(f.account, f.collection, &[id])
        .await
        .unwrap();
    assert_eq!(again.ids, [id]);
    f.service
        .put_chunk(f.account, f.collection, again.lease, id, &object)
        .await
        .unwrap();
    assert!(f.service.fsck().await.unwrap().is_clean());
}

/// One step of the garbage-collection property test.
#[derive(Debug, Clone)]
enum Op {
    /// Upload these chunks (by number) under a new lease.
    Upload(Vec<u8>),
    /// Commit a new record of `node` referencing these chunks (those stored).
    Commit(u8, Vec<u8>),
    /// Move the clock forward by this many days.
    Advance(u8),
    Prune,
    Collect,
}

fn op() -> impl proptest::strategy::Strategy<Value = Op> {
    use proptest::prelude::*;
    prop_oneof![
        proptest::collection::vec(0..12_u8, 1..4).prop_map(Op::Upload),
        (0..4_u8, proptest::collection::vec(0..12_u8, 0..3)).prop_map(|(n, c)| Op::Commit(n, c)),
        (0..40_u8).prop_map(Op::Advance),
        Just(Op::Prune),
        Just(Op::Collect),
    ]
}

/// After every collection, exactly the chunks the model keeps are stored: a chunk is needed
/// while a present record references it or an unexpired lease covers it; one that isn't is
/// marked at a collection, and deleted at the first collection a grace period after its mark.
/// A new reference or lease clears the mark (server binary §5).
async fn garbage_run(ops: Vec<Op>) {
    let mut f = Fixture::new().await;
    let grace = Settings::default().garbage_grace_ms;
    let chunks: Vec<(ChunkId, Vec<u8>)> = (0..12_u8).map(|n| f.chunk(&[n; 64])).collect();
    let mut head = None;
    // (lease expiry, chunk numbers) of every lease taken.
    let mut leases: Vec<(u64, Vec<u8>)> = Vec::new();
    // The model: each stored chunk's garbage mark.
    let mut stored: std::collections::BTreeMap<u8, Option<u64>> = std::collections::BTreeMap::new();
    for op in ops {
        match op {
            Op::Upload(numbers) => {
                let batch: Vec<_> = numbers
                    .iter()
                    .map(|n| chunks[usize::from(*n)].clone())
                    .collect();
                f.upload(&batch).await;
                leases.push((
                    f.clock.now_ms() + Settings::default().lease_ms,
                    numbers.clone(),
                ));
                for n in numbers {
                    stored.insert(n, None);
                }
            }
            Op::Commit(node, numbers) => {
                let mut ids = Vec::new();
                for n in numbers {
                    let id = chunks[usize::from(n)].0;
                    if f.service
                        .get_chunk(f.account, f.collection, id)
                        .await
                        .is_ok()
                    {
                        ids.push(id);
                        stored.insert(n, None);
                    }
                }
                let commit = f.commit(0, head, &[(node, ids)]);
                head = Some(f.append(head, &commit).await.unwrap());
            }
            Op::Advance(days) => f.advance(u64::from(days) * DAY_MS),
            Op::Prune => {
                f.service.prune().await.unwrap();
            }
            Op::Collect => {
                f.service.collect_garbage().await.unwrap();
                let now = f.clock.now_ms();
                let mut needed: Vec<ChunkId> = leases
                    .iter()
                    .filter(|(expires, _)| now < *expires)
                    .flat_map(|(_, numbers)| numbers.iter().map(|n| chunks[usize::from(*n)].0))
                    .collect();
                let commits = f
                    .service
                    .commits_after(f.account, f.collection, 0, 1000)
                    .await
                    .unwrap()
                    .commits;
                for commit in &commits {
                    for record in commit.records().unwrap() {
                        needed.extend(record.chunks);
                    }
                }
                stored.retain(|n, mark| {
                    if needed.contains(&chunks[usize::from(*n)].0) {
                        *mark = None;
                        return true;
                    }
                    let marked = *mark.get_or_insert(now);
                    marked > now.saturating_sub(grace)
                });
                for (n, (id, object)) in (0_u8..).zip(&chunks) {
                    let found = f.service.get_chunk(f.account, f.collection, *id).await;
                    if stored.contains_key(&n) {
                        assert_eq!(found.as_ref(), Ok(object), "chunk {n} is gone too early");
                    } else {
                        assert_eq!(found, Err(ServiceError::NotFound), "chunk {n} survived");
                    }
                    if needed.contains(id) {
                        assert!(found.is_ok(), "a needed chunk is gone");
                    }
                }
                assert!(f.service.fsck().await.unwrap().is_clean());
            }
        }
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]
    #[test]
    fn garbage_collection_keeps_exactly_what_is_needed(
        ops in proptest::collection::vec(op(), 1..40)
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let mut ops = ops;
        ops.push(Op::Collect);
        runtime.block_on(garbage_run(ops));
    }
}

#[test]
fn a_restore_is_clean_only_without_missing_or_wrong_sized_objects() {
    // DR-73: each kind of damage on its own makes the report unclean.
    let mut rng = ChaCha20Rng::seed_from_u64(73);
    let key = BlobKey {
        account: AccountId::random(&mut rng),
        collection: CollectionId::random(&mut rng),
        chunk: ChunkBytes([1; 32]),
    };
    assert!(RestoreReport::default().is_clean());
    let missing = RestoreReport {
        missing_objects: vec![key],
        ..RestoreReport::default()
    };
    assert!(!missing.is_clean());
    let wrong_size = RestoreReport {
        wrong_sizes: vec![key],
        ..RestoreReport::default()
    };
    assert!(!wrong_size.is_clean());
}

#[tokio::test]
async fn a_heartbeat_is_alive_until_exactly_its_window_has_passed() {
    // DR-73: a beat `within_ms` old no longer counts.
    let f = Fixture::new().await;
    assert!(!f.service.is_alive("gc", 1000).await.unwrap());
    f.service.beat("gc").await.unwrap();
    assert!(f.service.is_alive("gc", 1000).await.unwrap());
    f.advance(999);
    assert!(f.service.is_alive("gc", 1000).await.unwrap());
    f.advance(1);
    assert!(!f.service.is_alive("gc", 1000).await.unwrap());
}

#[tokio::test]
async fn a_restore_forgets_garbage_and_reports_real_damage() {
    // DR-73: a missing object of a garbage-marked chunk is forgotten and counted; a missing
    // object of a live chunk and an object of the wrong size are reported.
    let mut f = Fixture::new().await;
    let garbage = f.chunk(b"garbage");
    let live = f.chunk(b"live");
    let resized = f.chunk(b"resized");
    f.upload(std::slice::from_ref(&garbage)).await;
    f.advance(Settings::default().lease_ms + 1);
    assert_eq!(f.service.collect_garbage().await.unwrap().marked, 1);
    f.upload(&[live.clone(), resized.clone()]).await;
    let key = |id| BlobKey::new(f.account, f.collection, id);
    f.blobs.remove(&key(garbage.0));
    f.blobs.remove(&key(live.0));
    f.blobs.insert(key(resized.0), vec![0; 3]);
    let report = f.service.repair_after_restore().await.unwrap();
    assert_eq!(
        (
            report.orphans_removed,
            report.forgotten,
            report.missing_objects,
            report.wrong_sizes
        ),
        (0, 1, vec![key(live.0)], vec![key(resized.0)])
    );
    assert_eq!(
        f.service
            .get_chunk(f.account, f.collection, garbage.0)
            .await,
        Err(ServiceError::NotFound)
    );
}

/// An inbox session (photo inbox, DR-123) never passes for a full one: its token gets
/// `Unauthorized` on every route that authenticates.
#[tokio::test]
async fn inbox_sessions_do_not_authenticate_full_routes() {
    use oxisoft_drive_proto::DeviceId;
    use oxisoft_drive_server_store::{SessionRow, SessionScope};
    let f = Fixture::new().await;
    let now = f.clock.now_ms();
    let device = DeviceId::from_key(&f.devices[0].verifying_key());
    for (token, scope) in [
        ("inbox-token", SessionScope::Inbox),
        ("full-token", SessionScope::Full),
    ] {
        f.service
            .meta()
            .create_session(
                *hash::hash(token.as_bytes()).as_bytes(),
                &SessionRow {
                    account: f.account,
                    device,
                    expires_ms: now + 1000,
                    scope,
                },
            )
            .await
            .unwrap();
    }
    assert!(matches!(
        f.service.authenticate("inbox-token").await,
        Err(ServiceError::Unauthorized)
    ));
    let caller = f.service.authenticate("full-token").await.unwrap();
    assert_eq!((caller.account, caller.device), (f.account, device));
}

/// The photo inbox end to end on the service (DR-123): a device grants an inbox key, signs
/// in with it, opens an item and uploads exactly its declared chunks; the inbox session gets
/// nothing else; a full session lists and deletes the item; revoking the device ends it.
#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one story, step by step")]
async fn photo_inbox_write_only_flow() {
    use oxisoft_drive_crypto::keys::{AccountKemKey, FileKey};
    use oxisoft_drive_crypto::sign::{SignContext, SigningKey};
    use oxisoft_drive_proto::{
        DeviceId, INBOX_FORMAT, InboxGrant, InboxItem, InboxKind, InboxPayload, InboxTarget,
        auth_message,
    };
    let mut f = Fixture::new().await;
    let origin = "https://drive.example.com";
    let phone = DeviceId::from_key(&f.devices[0].verifying_key());
    let caller = oxisoft_drive_server::Caller {
        account: f.account,
        device: phone,
    };
    let inbox_key = SigningKey::generate(&mut f.rng);
    let grant = InboxGrant {
        format: INBOX_FORMAT,
        account: f.account,
        device: phone,
        inbox_key: inbox_key.verifying_key(),
        collection: f.collection,
        issued_ms: 1,
    };
    // Only the granting device itself may hand in its grant.
    let other = oxisoft_drive_server::Caller {
        account: f.account,
        device: DeviceId::from_key(&f.devices[1].verifying_key()),
    };
    let signed_grant = Signed::sign(f.devices[0].signing_key(), &grant);
    assert!(invalid(
        f.service.put_inbox_grant(other, &signed_grant).await
    ));
    // Signed by another device's key: refused.
    let forged = Signed::sign(f.devices[1].signing_key(), &grant);
    assert!(invalid(f.service.put_inbox_grant(caller, &forged).await));
    let serial = f
        .service
        .put_inbox_grant(caller, &signed_grant)
        .await
        .unwrap();

    // Sign-in: the device key does not work for the inbox, the inbox key does.
    let challenge = f.service.challenge(phone).await.unwrap();
    let wrong = f.devices[0].signing_key().sign(
        SignContext::InboxAuth,
        &auth_message(origin, &challenge.nonce, phone),
    );
    assert!(matches!(
        f.service
            .inbox_sign_in(phone, &challenge.nonce, &wrong, origin)
            .await,
        Err(ServiceError::Unauthorized)
    ));
    let challenge = f.service.challenge(phone).await.unwrap();
    let full_context = inbox_key.sign(
        SignContext::AuthChallenge,
        &auth_message(origin, &challenge.nonce, phone),
    );
    assert!(matches!(
        f.service
            .inbox_sign_in(phone, &challenge.nonce, &full_context, origin)
            .await,
        Err(ServiceError::Unauthorized)
    ));
    let challenge = f.service.challenge(phone).await.unwrap();
    let answer = inbox_key.sign(
        SignContext::InboxAuth,
        &auth_message(origin, &challenge.nonce, phone),
    );
    let session = f
        .service
        .inbox_sign_in(phone, &challenge.nonce, &answer, origin)
        .await
        .unwrap();
    // The inbox token is no full session, and a full route's check refuses it.
    assert!(matches!(
        f.service.authenticate(&session.token).await,
        Err(ServiceError::Unauthorized)
    ));
    let inbox = f.service.authenticate_inbox(&session.token).await.unwrap();
    assert_eq!(
        (inbox.account, inbox.device, inbox.collection, inbox.grant),
        (f.account, phone, f.collection, serial)
    );
    assert!(f.service.inbox_quota(inbox).await.unwrap() > 0);

    // An item with two chunks.
    let (a, a_object) = f.chunk(b"photo part a");
    let (b, b_object) = f.chunk(b"photo part b");
    let (stray, stray_object) = f.chunk(b"not declared");
    let kem = AccountKemKey::generate(&mut f.rng);
    let mut payload = InboxPayload::new(
        &FileKey::generate(&mut f.rng),
        Name::new("IMG_0001.HEIC").unwrap(),
        InboxKind::Photo,
        24,
        1,
    );
    payload.chunks = vec![ChunkRef { id: a, len: 12 }, ChunkRef { id: b, len: 12 }];
    let target = InboxTarget {
        account: f.account,
        collection: f.collection,
        device: phone,
        kem_epoch: 0,
        chunk_epoch: 0,
    };
    let item = InboxItem::seal(&target, &kem.public_key(), &payload, &mut f.rng, 1).unwrap();
    // Signed by the device key instead of the inbox key: refused.
    let bad = Signed::sign(f.devices[0].signing_key(), &item);
    assert!(invalid(f.service.create_inbox_item(inbox, &bad).await));
    let signed_item = Signed::sign(&inbox_key, &item);
    let id = f
        .service
        .create_inbox_item(inbox, &signed_item)
        .await
        .unwrap();
    assert!(matches!(
        f.service.create_inbox_item(inbox, &signed_item).await,
        Err(ServiceError::Conflict(None))
    ));
    assert!(matches!(
        f.service
            .put_inbox_chunk(inbox, id, stray, &stray_object)
            .await,
        Err(ServiceError::BadLease)
    ));
    assert!(
        !f.service
            .put_inbox_chunk(inbox, id, a, &a_object)
            .await
            .unwrap()
    );
    // Not listed while open.
    let open = f
        .service
        .inbox_items(caller, f.collection, None, 10)
        .await
        .unwrap();
    assert_eq!(open, Vec::new());
    assert!(
        f.service
            .put_inbox_chunk(inbox, id, b, &b_object)
            .await
            .unwrap()
    );
    let listed = f
        .service
        .inbox_items(caller, f.collection, None, 10)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].item.item, id);
    let stored: Signed<InboxGrant> = minicbor::decode(&listed[0].grant).unwrap();
    assert_eq!(stored.hash(), signed_grant.hash());
    // A complete item takes no more uploads.
    assert!(matches!(
        f.service.put_inbox_chunk(inbox, id, a, &a_object).await,
        Err(ServiceError::NotFound)
    ));
    f.service
        .delete_inbox_item(caller, f.collection, id)
        .await
        .unwrap();
    assert!(matches!(
        f.service.delete_inbox_item(caller, f.collection, id).await,
        Err(ServiceError::NotFound)
    ));

    // Revoking the phone ends its inbox session at once.
    let certificates = vec![f.certificate(1)];
    let list = f.list(2, &certificates, &[0]);
    f.service
        .put_device_list(f.account, Some(1), &list, &certificates)
        .await
        .unwrap();
    assert!(matches!(
        f.service.authenticate_inbox(&session.token).await,
        Err(ServiceError::Unauthorized)
    ));
}

/// The photo inbox's edges on the service (DR-123 mutants): the 24 h session cap, the
/// exact expiry of challenge, session and item lease, a sign-in with a nonce of its own, a
/// grant naming another account, the batch limit and the exact quota left.
#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one edge after another")]
async fn photo_inbox_edges() {
    use oxisoft_drive_crypto::keys::{AccountKemKey, FileKey};
    use oxisoft_drive_crypto::sign::{SignContext, SigningKey};
    use oxisoft_drive_proto::{
        DeviceId, INBOX_FORMAT, InboxGrant, InboxItem, InboxKind, InboxPayload, InboxTarget,
        auth_message,
    };
    const DAY: u64 = 24 * 3_600_000;
    let defaults = Settings::default();
    let settings = Settings {
        session_ms: 2 * DAY,
        limits: oxisoft_drive_proto::api::Limits {
            max_batch: 3,
            ..defaults.limits
        },
        ..defaults
    };
    let mut f = Fixture::with_settings(1 << 30, settings).await;
    let origin = "https://drive.example.com";
    let phone = DeviceId::from_key(&f.devices[0].verifying_key());
    let caller = oxisoft_drive_server::Caller {
        account: f.account,
        device: phone,
    };
    let inbox_key = SigningKey::generate(&mut f.rng);
    let grant = InboxGrant {
        format: INBOX_FORMAT,
        account: f.account,
        device: phone,
        inbox_key: inbox_key.verifying_key(),
        collection: f.collection,
        issued_ms: 1,
    };
    // A grant naming another account (and a collection of it) is refused as invalid
    // before any collection lookup, even from the right device.
    let foreign = InboxGrant {
        account: AccountId::random(&mut f.rng),
        collection: CollectionId::random(&mut f.rng),
        ..grant.clone()
    };
    assert!(invalid(
        f.service
            .put_inbox_grant(caller, &Signed::sign(f.devices[0].signing_key(), &foreign))
            .await
    ));
    let signed_grant = Signed::sign(f.devices[0].signing_key(), &grant);
    f.service
        .put_inbox_grant(caller, &signed_grant)
        .await
        .unwrap();
    let answer = |nonce: &[u8; 32]| {
        inbox_key.sign(SignContext::InboxAuth, &auth_message(origin, nonce, phone))
    };

    // A nonce the server never issued, correctly signed: refused (and the real challenge
    // is used up by the attempt).
    let challenge = f.service.challenge(phone).await.unwrap();
    let mut made_up = challenge.nonce;
    made_up[0] ^= 1;
    assert!(matches!(
        f.service
            .inbox_sign_in(phone, &made_up, &answer(&made_up), origin)
            .await,
        Err(ServiceError::Unauthorized)
    ));
    // A challenge answered at its expiry instant: refused.
    let challenge = f.service.challenge(phone).await.unwrap();
    f.advance(Settings::default().challenge_ms);
    assert!(matches!(
        f.service
            .inbox_sign_in(phone, &challenge.nonce, &answer(&challenge.nonce), origin)
            .await,
        Err(ServiceError::Unauthorized)
    ));
    // In time: a session capped at 24 hours although sessions last two days here.
    let challenge = f.service.challenge(phone).await.unwrap();
    let signed_in = f.clock.now_ms();
    let session = f
        .service
        .inbox_sign_in(phone, &challenge.nonce, &answer(&challenge.nonce), origin)
        .await
        .unwrap();
    assert_eq!(session.expires_ms, signed_in + DAY);
    let inbox = f.service.authenticate_inbox(&session.token).await.unwrap();
    assert_eq!(f.service.inbox_quota(inbox).await.unwrap(), 1 << 30);

    // Items: up to max_batch chunks, not one more.
    let kem = AccountKemKey::generate(&mut f.rng);
    let parts: Vec<_> = (0..4u8).map(|n| f.chunk(&[b'p', n])).collect();
    let target = InboxTarget {
        account: f.account,
        collection: f.collection,
        device: phone,
        kem_epoch: 0,
        chunk_epoch: 0,
    };
    let seal = |count: u8, f: &mut Fixture| {
        let mut payload = InboxPayload::new(
            &FileKey::generate(&mut f.rng),
            Name::new("IMG_0002.HEIC").unwrap(),
            InboxKind::Photo,
            2 * u64::from(count),
            1,
        );
        payload.chunks = parts[..usize::from(count)]
            .iter()
            .map(|(id, _)| ChunkRef { id: *id, len: 2 })
            .collect();
        let item = InboxItem::seal(&target, &kem.public_key(), &payload, &mut f.rng, 1).unwrap();
        Signed::sign(&inbox_key, &item)
    };
    let too_many = seal(4, &mut f);
    assert!(matches!(
        f.service.create_inbox_item(inbox, &too_many).await,
        Err(ServiceError::TooLarge)
    ));
    let full = seal(3, &mut f);
    let id = f.service.create_inbox_item(inbox, &full).await.unwrap();
    assert!(
        !f.service
            .put_inbox_chunk(inbox, id, parts[0].0, &parts[0].1)
            .await
            .unwrap()
    );
    assert!(f.service.inbox_quota(inbox).await.unwrap() < 1 << 30);

    // The item's lease ends at its expiry instant: no more chunks then.
    f.advance(Settings::default().lease_ms);
    assert!(matches!(
        f.service
            .put_inbox_chunk(inbox, id, parts[1].0, &parts[1].1)
            .await,
        Err(ServiceError::NotFound)
    ));
    // Nor the session at its own expiry instant (signed in + 24 h = lease_ms after the
    // item was opened).
    assert_eq!(f.clock.now_ms(), signed_in + DAY);
    assert!(matches!(
        f.service.authenticate_inbox(&session.token).await,
        Err(ServiceError::Unauthorized)
    ));
}

/// Asks for `device`'s wipe with a fresh challenge signed by device `signer`.
async fn fetch_wipe(
    f: &Fixture,
    signer: usize,
    device: oxisoft_drive_proto::DeviceId,
    origin: &str,
    sign: impl Fn(
        &Fixture,
        usize,
        oxisoft_drive_proto::DeviceId,
        &[u8; 32],
    ) -> oxisoft_drive_crypto::sign::Signature,
) -> Result<oxisoft_drive_proto::api::WipeAnswer, ServiceError> {
    let challenge = f.service.challenge(device).await.unwrap();
    let signature = sign(f, signer, device, &challenge.nonce);
    f.service
        .fetch_wipe(device, &challenge.nonce, &signature, origin)
        .await
}

/// Remote wipe (DR-124, docs/device-revoke.md §2): only a trusted device stores a verified
/// wipe of a revoked one; only the revoked device itself fetches it, without a session; the
/// stored order still verifies after newer lists; nobody else learns anything.
#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one story, step by step")]
async fn remote_wipe_store_and_fetch() {
    use oxisoft_drive_crypto::sign::{SignContext, Signature};
    use oxisoft_drive_proto::api::{PutWipe, WipeAnswer};
    use oxisoft_drive_proto::{DeviceId, DeviceWipe, auth_message};
    let mut f = Fixture::new().await;
    let origin = "https://drive.example.com";
    let id = |f: &Fixture, device: usize| DeviceId::from_key(&f.devices[device].verifying_key());
    let (keeper, lost, newcomer) = (id(&f, 0), id(&f, 1), id(&f, 2));
    let caller = |device| oxisoft_drive_server::Caller {
        account: f.account,
        device,
    };
    let answer = |f: &Fixture, signer: usize, device: DeviceId, nonce: &[u8; 32]| -> Signature {
        f.devices[signer].signing_key().sign(
            SignContext::AuthChallenge,
            &auth_message(origin, nonce, device),
        )
    };

    // A session the lost device held before the revoke.
    let challenge = f.service.challenge(lost).await.unwrap();
    let old = f
        .service
        .sign_in(
            lost,
            &challenge.nonce,
            &answer(&f, 1, lost, &challenge.nonce),
            origin,
        )
        .await
        .unwrap();
    // Still trusted: fetching its wipe looks like a failed sign-in.
    assert_eq!(
        fetch_wipe(&f, 1, lost, origin, answer).await,
        Err(ServiceError::Unauthorized)
    );

    // Revoke device 1.
    let v2 = f.list(2, &[f.certificate(0)], &[1]);
    f.service
        .put_device_list(f.account, Some(1), &v2, &[])
        .await
        .unwrap();
    assert_eq!(
        f.service.authenticate(&old.token).await,
        Err(ServiceError::Unauthorized)
    );
    let challenge = f.service.challenge(lost).await.unwrap();
    assert_eq!(
        f.service
            .sign_in(
                lost,
                &challenge.nonce,
                &answer(&f, 1, lost, &challenge.nonce),
                origin
            )
            .await,
        Err(ServiceError::Unauthorized)
    );
    // Revoked without a wipe: the current list, nothing else.
    assert_eq!(
        fetch_wipe(&f, 1, lost, origin, answer).await,
        Ok(WipeAnswer::Revoked(Box::new(v2.clone())))
    );

    let v2_list = v2.decode_unverified().unwrap();
    let wipe = DeviceWipe::new(&v2_list, lost, keeper, true, &mut f.rng, 5).unwrap();
    let put = |signer: usize, wipe: &DeviceWipe| PutWipe {
        wipe: Signed::sign(f.devices[signer].signing_key(), wipe),
    };
    // Path and body must name the same device.
    assert!(invalid(
        f.service
            .put_wipe(caller(keeper), newcomer, &put(0, &wipe))
            .await
    ));
    // Another account's caller, or a caller that did not sign it: refused.
    let stranger = oxisoft_drive_server::Caller {
        account: AccountId::from_bytes([9; 16]),
        device: keeper,
    };
    assert!(matches!(
        f.service.put_wipe(stranger, lost, &put(0, &wipe)).await,
        Err(ServiceError::Forbidden(_))
    ));
    assert!(matches!(
        f.service
            .put_wipe(caller(newcomer), lost, &put(0, &wipe))
            .await,
        Err(ServiceError::Forbidden(_))
    ));
    // Forged: signed by the lost device's own key, or a server without any device key.
    assert!(invalid(
        f.service
            .put_wipe(caller(keeper), lost, &put(1, &wipe))
            .await
    ));
    // A wipe of a device that is not revoked (never was in the account).
    let never = DeviceWipe {
        target: newcomer,
        ..wipe.clone()
    };
    assert!(invalid(
        f.service
            .put_wipe(caller(keeper), newcomer, &put(0, &never))
            .await
    ));
    f.service
        .put_wipe(caller(keeper), lost, &put(0, &wipe))
        .await
        .unwrap();

    let verify = |answer: WipeAnswer| match answer {
        WipeAnswer::Wipe(order) => DeviceWipe::verify(
            &order.wipe,
            f.account,
            &f.signing.verifying_key(),
            &order.issuer,
            &order.list,
        )
        .unwrap(),
        WipeAnswer::Revoked(_) => panic!("expected a wipe"),
    };
    let fetched = verify(fetch_wipe(&f, 1, lost, origin, answer).await.unwrap());
    assert_eq!(fetched, wipe);

    // Nobody else learns it: another device's key, the trusted device itself, an unknown
    // device, another origin, a replayed challenge.
    assert_eq!(
        fetch_wipe(&f, 0, lost, origin, answer).await,
        Err(ServiceError::Unauthorized)
    );
    assert_eq!(
        fetch_wipe(&f, 0, keeper, origin, answer).await,
        Err(ServiceError::Unauthorized)
    );
    assert_eq!(
        fetch_wipe(&f, 2, newcomer, origin, answer).await,
        Err(ServiceError::Unauthorized)
    );
    assert_eq!(
        fetch_wipe(
            &f,
            1,
            lost,
            "https://evil.example.com",
            |f, signer, device, nonce| f.devices[signer].signing_key().sign(
                SignContext::AuthChallenge,
                &auth_message(origin, nonce, device)
            )
        )
        .await,
        Err(ServiceError::Unauthorized)
    );
    let challenge = f.service.challenge(lost).await.unwrap();
    let signature = answer(&f, 1, lost, &challenge.nonce);
    assert!(
        f.service
            .fetch_wipe(lost, &challenge.nonce, &signature, origin)
            .await
            .is_ok()
    );
    assert_eq!(
        f.service
            .fetch_wipe(lost, &challenge.nonce, &signature, origin)
            .await,
        Err(ServiceError::Unauthorized)
    );

    // A nonce the server never issued, properly signed, while a real challenge is pending.
    let challenge = f.service.challenge(lost).await.unwrap();
    let mut forged = challenge.nonce;
    forged[0] ^= 1;
    assert_eq!(
        f.service
            .fetch_wipe(lost, &forged, &answer(&f, 1, lost, &forged), origin)
            .await,
        Err(ServiceError::Unauthorized)
    );
    // A challenge at its own expiry instant is refused; one millisecond earlier it works.
    let challenge = f.service.challenge(lost).await.unwrap();
    f.advance(Settings::default().challenge_ms);
    assert_eq!(
        f.service
            .fetch_wipe(
                lost,
                &challenge.nonce,
                &answer(&f, 1, lost, &challenge.nonce),
                origin
            )
            .await,
        Err(ServiceError::Unauthorized)
    );
    let challenge = f.service.challenge(lost).await.unwrap();
    f.advance(Settings::default().challenge_ms - 1);
    assert!(
        f.service
            .fetch_wipe(
                lost,
                &challenge.nonce,
                &answer(&f, 1, lost, &challenge.nonce),
                origin
            )
            .await
            .is_ok()
    );

    // A newer list (device 2 joins): the stored order keeps its own list and still verifies.
    let v3 = f.list(3, &[f.certificate(0), f.certificate(2)], &[1]);
    f.service
        .put_device_list(f.account, Some(2), &v3, &[f.certificate(2)])
        .await
        .unwrap();
    assert_eq!(
        verify(fetch_wipe(&f, 1, lost, origin, answer).await.unwrap()),
        wipe
    );
    // The old wipe is no longer bound to the current list: refused on upload.
    assert!(invalid(
        f.service
            .put_wipe(caller(keeper), lost, &put(0, &wipe))
            .await
    ));
    let reissued = DeviceWipe::new(
        &v3.decode_unverified().unwrap(),
        lost,
        newcomer,
        false,
        &mut f.rng,
        6,
    )
    .unwrap();
    f.service
        .put_wipe(caller(newcomer), lost, &put(2, &reissued))
        .await
        .unwrap();
    assert_eq!(
        verify(fetch_wipe(&f, 1, lost, origin, answer).await.unwrap()),
        reissued
    );
}

/// The key epoch gate (DR-124, docs/device-revoke.md §4): once a collection has a newer key
/// epoch, commits declaring an older one are refused with their own error (not a head
/// conflict, which a client would just retry); the newest epoch is accepted.
#[tokio::test]
async fn commits_under_an_older_key_epoch_are_refused_after_rotation() {
    use oxisoft_drive_proto::api::{CreateCollection, PutKeys};
    use oxisoft_drive_proto::{DeviceId, Envelope, EnvelopeKind};
    let mut f = Fixture::new().await;
    let envelope = |kind, epoch, device: Option<DeviceId>, collection| Envelope {
        kind,
        epoch,
        device,
        collection,
        wrapped: vec![7; 40],
    };
    // A collection created without a key has no gate (older servers' collections).
    let plain = f.commit_at(0, None, &[(1, Vec::new())], 0);
    f.append(None, &plain).await.unwrap();

    let keyed = CollectionId::random(&mut f.rng);
    f.service
        .create_collection_with_key(
            f.account,
            &CreateCollection {
                id: keyed,
                key: envelope(EnvelopeKind::CollectionKey, 0, None, Some(keyed)),
                config: vec![1],
            },
        )
        .await
        .unwrap();
    f.collection = keyed;
    let first = f.commit_at(0, None, &[(1, Vec::new())], 0);
    let head = f.append(None, &first).await.unwrap();

    // Rotation: account epoch 1 with the collection's key of epoch 1.
    let devices: Vec<DeviceId> = (0..2)
        .map(|device| DeviceId::from_key(&f.devices[device].verifying_key()))
        .collect();
    let caller = oxisoft_drive_server::Caller {
        account: f.account,
        device: devices[0],
    };
    let mut batch: Vec<Envelope> = devices
        .iter()
        .map(|device| envelope(EnvelopeKind::AccountKeyToDevice, 1, Some(*device), None))
        .collect();
    batch.push(envelope(EnvelopeKind::AccountKeyToRecovery, 1, None, None));
    batch.push(envelope(EnvelopeKind::OlderAccountKey, 1, None, None));
    batch.push(envelope(EnvelopeKind::CollectionKey, 1, None, Some(keyed)));
    f.service
        .put_keys(
            caller,
            &PutKeys {
                epoch: 1,
                envelopes: batch,
            },
        )
        .await
        .unwrap();

    let stale = f.commit_at(1, Some(head), &[(2, Vec::new())], 0);
    assert_eq!(
        f.append(Some(head), &stale).await,
        Err(ServiceError::KeyEpochMoved(1))
    );
    // Even with a stale head the epoch answer comes first: retrying the same commit is wrong.
    assert_eq!(
        f.append(None, &stale).await,
        Err(ServiceError::KeyEpochMoved(1))
    );
    let fresh = f.commit_at(1, Some(head), &[(2, Vec::new())], 1);
    let head = f.append(Some(head), &fresh).await.unwrap();
    assert_eq!(head.seq, 2);
    // The other collection, without a key, is not affected.
    f.collection = plain.header.decode_unverified().unwrap().collection;
    let plain_head = Head {
        seq: 1,
        hash: plain.hash(),
    };
    let next = f.commit_at(0, Some(plain_head), &[(3, Vec::new())], 0);
    f.append(Some(plain_head), &next).await.unwrap();
}

#[tokio::test]
async fn a_full_disk_refuses_uploads_above_the_reserve_and_reports_usage() {
    use oxisoft_drive_proto::api::ServerBytes;
    use oxisoft_drive_server::{SPACE_CACHE_MS, Space};
    // 10% reserve of a 100 000 byte volume: 90 000 usable.
    let settings = Settings {
        reserve_percent: 10,
        reserve_min: 0,
        ..Settings::default()
    };
    let mut f = Fixture::with_settings(1 << 30, settings).await;
    // No volume (the in-memory default): only the account counts.
    let usage = f.service.storage_usage(f.account).await.unwrap();
    assert_eq!((usage.server_percent, usage.server_bytes), (None, None));
    assert_eq!(f.service.server_storage().await.unwrap(), None);

    let (id, object) = f.chunk(&[1; 500]);
    let size = object.len() as u64;
    // Room for exactly one object: available = reserve + size.
    f.blobs.set_space(Some(Space {
        total: 100_000,
        available: 10_000 + size,
    }));
    f.advance(SPACE_CACHE_MS);
    let usage = f.service.storage_usage(f.account).await.unwrap();
    assert_eq!(usage.server_percent, Some(99));
    // Not an admin: no bytes.
    assert_eq!(usage.server_bytes, None);
    let lease = f
        .service
        .missing(f.account, f.collection, &[id])
        .await
        .unwrap();
    f.service
        .put_chunk(f.account, f.collection, lease.lease, id, &object)
        .await
        .unwrap();
    // The cache still says the old value, but counts the write: the server is full now.
    let storage = f.service.server_storage().await.unwrap().unwrap();
    assert_eq!((storage.percent, storage.room()), (100, 0));
    let (other, other_object) = f.chunk(&[2; 500]);
    assert_eq!(
        f.service.missing(f.account, f.collection, &[other]).await,
        Err(ServiceError::StorageFull)
    );
    // Asking about a chunk the server has still works (nothing to upload).
    let known = f
        .service
        .missing(f.account, f.collection, &[id])
        .await
        .unwrap();
    assert_eq!(known.ids, Vec::<ChunkId>::new());
    // An upload under an older lease is refused before anything is written.
    let objects = f.blobs.len();
    assert_eq!(
        f.service
            .put_chunk(f.account, f.collection, lease.lease, other, &other_object)
            .await,
        Err(ServiceError::BadLease)
    );
    let lease = f
        .service
        .missing(f.account, f.collection, &[id, other])
        .await;
    assert_eq!(lease, Err(ServiceError::StorageFull));
    assert_eq!(f.blobs.len(), objects);

    // Space comes back (a delete, a bigger disk): uploads work again after the cache time.
    f.blobs.set_space(Some(Space {
        total: 100_000,
        available: 50_000,
    }));
    assert_eq!(
        f.service.missing(f.account, f.collection, &[other]).await,
        Err(ServiceError::StorageFull)
    );
    f.advance(SPACE_CACHE_MS);
    let lease = f
        .service
        .missing(f.account, f.collection, &[other])
        .await
        .unwrap();
    f.service
        .put_chunk(f.account, f.collection, lease.lease, other, &other_object)
        .await
        .unwrap();

    // An admin account sees bytes; used includes the write since the measurement.
    f.service.meta().set_admin(f.account, true).await.unwrap();
    let usage = f.service.storage_usage(f.account).await.unwrap();
    assert_eq!(
        usage.server_bytes,
        Some(ServerBytes {
            used: 50_000 + other_object.len() as u64,
            usable: 90_000,
            total: 100_000,
        })
    );
    assert_eq!(usage.account_used, size + other_object.len() as u64);
    assert_eq!(usage.account_quota, 1 << 30);
    // 50 000 + one object of 90 000 usable: 55%, rounded down.
    assert!(other_object.len() < 900);
    assert_eq!(usage.server_percent, Some(55));
}

#[tokio::test]
async fn a_failed_disk_measurement_is_an_error_not_a_free_pass() {
    use oxisoft_drive_server::{SPACE_CACHE_MS, Space};
    let mut f = Fixture::new().await;
    f.blobs.set_space(Some(Space {
        total: 1 << 40,
        available: 1 << 39,
    }));
    f.advance(SPACE_CACHE_MS);
    f.blobs.fail_next(BlobOp::Space);
    let (id, _) = f.chunk(&[3; 100]);
    assert!(matches!(
        f.service.missing(f.account, f.collection, &[id]).await,
        Err(ServiceError::Blob(_))
    ));
    // The next call measures again and goes through.
    f.service
        .missing(f.account, f.collection, &[id])
        .await
        .unwrap();
}
