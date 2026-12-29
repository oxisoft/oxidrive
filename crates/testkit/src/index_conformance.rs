//! The tests every [`IndexStore`] passes (client foundation §5): the in-memory one here, the
//! SQLite one in the client crate. [`index_conformance_tests!`](crate::index_conformance_tests)
//! generates one test per case; the calling crate needs `tokio` with `macros` and `rt`.

#![expect(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "a test suite: every case panics when the index misbehaves"
)]

use oxisoft_drive_core::{
    Alarm, Attested, BaseEntry, BaseKind, FileMeta, IndexState, IndexStore, IndexTxn, RelPath,
    RemoteEntry, RemoteKind, RemoteNode, Stat,
};
use oxisoft_drive_crypto::hash::Digest;
use oxisoft_drive_crypto::keys::FileKey;
use oxisoft_drive_crypto::keys::{AccountKey, DeviceIdentity};
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::api::{Devices, Head};
use oxisoft_drive_proto::{
    AccountId, CertificateHash, ChunkId, ChunkRef, CommitHash, ContentHash, DEVICE_FORMAT,
    DeviceCertificate, DeviceEntry, DeviceId, DeviceList, Name, NodeId, RecordKey, Signed, Version,
};
use rand_core::SeedableRng;

/// Generates one `#[tokio::test]` per case, each on a fresh index made by `$fresh`: an async
/// expression giving `(index, guard)`, where the guard lives until the test ends.
#[macro_export]
macro_rules! index_conformance_tests {
    ($fresh:expr) => {
        $crate::index_conformance_tests!(@cases $fresh;
            starts_empty, round_trips_every_kind, replaces_and_removes, empty_changes_nothing,
            remembers_chain_and_attestations, remembers_the_alarm, remembers_the_device_list);
    };
    (@cases $fresh:expr; $($case:ident),*) => {
        $(
            #[::tokio::test]
            async fn $case() {
                let (index, _guard) = $fresh.await;
                $crate::index_conformance::$case(&index).await;
            }
        )*
    };
}

fn node(n: u8) -> NodeId {
    NodeId::from_bytes([n; 16])
}

fn version(counter: u64) -> Version {
    Version {
        device: DeviceId::from_bytes([3; 16]),
        counter,
    }
}

fn content(n: u8) -> ContentHash {
    ContentHash(Digest::from_bytes([n; 32]))
}

fn path(text: &str) -> RelPath {
    RelPath::parse(text).unwrap()
}

/// A base entry of each kind, with every field set to something unusual.
fn base_file(n: u8) -> BaseEntry {
    BaseEntry {
        path: path(&format!("folder/fïle {n}.txt")),
        kind: BaseKind::File {
            stat: Stat {
                size: u64::MAX - u64::from(n),
                mtime_ms: -1_000 - i64::from(n),
                file_id: u64::MAX,
                executable: true,
                change: 1_234_567_890_123_456_789,
            },
            content: content(n),
        },
        version: version(u64::from(n)),
    }
}

fn base_folder(n: u8) -> BaseEntry {
    BaseEntry {
        path: path(&format!("folder {n}")),
        kind: BaseKind::Folder { file_id: 77 },
        version: version(1),
    }
}

fn remote(n: u8, kind: RemoteKind) -> RemoteEntry {
    let file = matches!(kind, RemoteKind::File { .. }).then(|| FileMeta {
        chunks: vec![
            ChunkRef {
                id: ChunkId(Digest::from_bytes([n; 32])),
                len: 4096,
            },
            ChunkRef {
                id: ChunkId(Digest::from_bytes([n + 1; 32])),
                len: 1,
            },
        ],
        mtime_ms: 1_790_000_000_000,
        executable: false,
        epoch: 2,
        // A record rewritten by a key rotation keeps the old chunks' key (DR-124).
        content_key: (n % 2 == 0)
            .then(|| RecordKey::file(&FileKey::from_record_bytes([n + 100; 32]))),
    });
    RemoteEntry {
        node: RemoteNode {
            parent: (n > 1).then(|| node(1)),
            name: Name::new(&format!("name {n}")).unwrap(),
            kind,
            version: version(u64::from(n) * 10),
        },
        file,
        // Index stores keep each node's key (DR-121); a tombstone keeps the old one too.
        key: Some(RecordKey::file(&FileKey::from_record_bytes([n; 32]))),
        key_gen: u32::from(n),
    }
}

fn head(seq: u64) -> Head {
    Head {
        seq,
        hash: CommitHash(Digest::from_bytes([u8::try_from(seq % 256).unwrap(); 32])),
    }
}

fn device(n: u8) -> DeviceId {
    DeviceId::from_bytes([n; 16])
}

fn attested(seq: u64, time_ms: u64) -> Attested {
    let head = head(seq);
    Attested {
        seq,
        hash: head.hash,
        time_ms,
    }
}

/// What the index should hold after `txns`.
fn expected(txns: &[&IndexTxn]) -> IndexState {
    let mut state = IndexState::default();
    for txn in txns {
        txn.apply_to(&mut state);
    }
    state
}

/// A new index holds nothing.
pub async fn starts_empty<I: IndexStore>(index: &I) {
    assert_eq!(index.load().await.unwrap(), IndexState::default());
}

/// Every kind of entry comes back as it went in.
pub async fn round_trips_every_kind<I: IndexStore>(index: &I) {
    let txn = IndexTxn {
        put: vec![(node(1), base_folder(1)), (node(2), base_file(2))],
        remove: Vec::new(),
        remote: vec![
            (node(1), remote(1, RemoteKind::Folder)),
            (
                node(2),
                remote(
                    2,
                    RemoteKind::File {
                        content: content(9),
                        size: 4097,
                    },
                ),
            ),
            (node(3), remote(3, RemoteKind::Deleted)),
        ],
        head: Some(head(300)),
        counter: Some(41),
        chain: vec![head(299), head(300)],
        attested: vec![(device(7), attested(298, 1_790_000_000_123))],
        halt: Some(Box::new(Alarm::Fork {
            device: device(7),
            seq: 299,
            attested: head(1299).hash,
            ours: head(299).hash,
        })),
        devices: Some(Box::new(device_list(3, vec![device(8)]))),
    };
    index.apply(txn.clone()).await.unwrap();
    assert_eq!(index.load().await.unwrap(), expected(&[&txn]));
}

/// Later changes replace entries, remove them, and move the head and counter on.
pub async fn replaces_and_removes<I: IndexStore>(index: &I) {
    let first = IndexTxn {
        put: vec![
            (node(1), base_folder(1)),
            (node(2), base_file(2)),
            (node(3), base_file(3)),
        ],
        remote: vec![(node(1), remote(1, RemoteKind::Folder))],
        head: Some(head(1)),
        counter: Some(1),
        ..IndexTxn::default()
    };
    let second = IndexTxn {
        put: vec![(node(2), base_file(20))],
        remove: vec![node(3), node(9)],
        remote: vec![(node(1), remote(1, RemoteKind::Deleted))],
        head: Some(head(2)),
        counter: None,
        ..IndexTxn::default()
    };
    index.apply(first.clone()).await.unwrap();
    index.apply(second.clone()).await.unwrap();
    let loaded = index.load().await.unwrap();
    assert_eq!(loaded, expected(&[&first, &second]));
    assert_eq!(loaded.counter, 1);
    assert_eq!(loaded.base.len(), 2);
}

/// An empty change is fine and changes nothing.
pub async fn empty_changes_nothing<I: IndexStore>(index: &I) {
    let txn = IndexTxn {
        counter: Some(5),
        ..IndexTxn::default()
    };
    index.apply(txn.clone()).await.unwrap();
    index.apply(IndexTxn::default()).await.unwrap();
    assert_eq!(index.load().await.unwrap(), expected(&[&txn]));
}

/// The chain grows by sequence number and a device's newer attestation replaces its older one
/// (DR-136); other devices' stay.
pub async fn remembers_chain_and_attestations<I: IndexStore>(index: &I) {
    let first = IndexTxn {
        head: Some(head(2)),
        chain: vec![head(1), head(2)],
        attested: vec![(device(7), attested(1, 10)), (device(8), attested(2, 20))],
        ..IndexTxn::default()
    };
    let second = IndexTxn {
        chain: vec![head(3)],
        attested: vec![(device(7), attested(3, u64::from(u32::MAX) * 1_000))],
        ..IndexTxn::default()
    };
    index.apply(first.clone()).await.unwrap();
    index.apply(second.clone()).await.unwrap();
    let loaded = index.load().await.unwrap();
    assert_eq!(loaded, expected(&[&first, &second]));
    assert_eq!(loaded.chain.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(loaded.chain[&3], head(3).hash);
    assert_eq!(loaded.attested.len(), 2);
    assert_eq!(
        loaded.attested[&device(7)],
        attested(3, u64::from(u32::MAX) * 1_000)
    );
    assert_eq!(loaded.attested[&device(8)], attested(2, 20));
}

/// A stored alarm round trips in both kinds, a later one replaces it, and transactions
/// without one leave it (DR-136).
pub async fn remembers_the_alarm<I: IndexStore>(index: &I) {
    let fork = Alarm::Fork {
        device: device(7),
        seq: 4,
        attested: head(40).hash,
        ours: head(4).hash,
    };
    let first = IndexTxn {
        halt: Some(Box::new(fork)),
        ..IndexTxn::default()
    };
    index.apply(first.clone()).await.unwrap();
    assert_eq!(index.load().await.unwrap().halted, Some(fork));
    let unrelated = IndexTxn {
        counter: Some(3),
        ..IndexTxn::default()
    };
    index.apply(unrelated).await.unwrap();
    assert_eq!(index.load().await.unwrap().halted, Some(fork));
    for withheld in [
        Alarm::Withheld {
            device: device(8),
            seq: u64::from(u32::MAX) + 9,
            ours: None,
        },
        Alarm::Withheld {
            device: device(9),
            seq: 12,
            ours: Some(11),
        },
    ] {
        index
            .apply(IndexTxn {
                halt: Some(Box::new(withheld)),
                ..IndexTxn::default()
            })
            .await
            .unwrap();
        let loaded = index.load().await.unwrap();
        assert_eq!(loaded.halted, Some(withheld));
        assert_eq!(loaded.counter, 3);
    }
}

/// An account-signed device list with one certificate (DR-137), always from the same keys.
fn device_list(version: u64, revoked: Vec<DeviceId>) -> Devices {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([37; 32]);
    let account = AccountId::random(&mut rng);
    let account_key = SigningKey::generate(&mut rng);
    let identity = DeviceIdentity::generate(&mut rng);
    let certificate = DeviceCertificate::new(
        account,
        (identity.verifying_key(), identity.kem_public_key()),
        "läptop",
        &AccountKey::generate(&mut rng, 0).meta(),
        &mut rng,
        1,
    )
    .unwrap();
    let device = certificate.device;
    let certificate = Signed::sign(&account_key, &certificate);
    Devices {
        list: Signed::sign(
            &account_key,
            &DeviceList {
                format: DEVICE_FORMAT,
                account,
                version,
                devices: vec![DeviceEntry {
                    device,
                    certificate: CertificateHash(certificate.hash()),
                }],
                revoked,
            },
        ),
        certificates: vec![certificate],
    }
}

/// The remembered device list (DR-137) round-trips byte for byte, survives unrelated
/// transactions and is replaced by a newer one.
pub async fn remembers_the_device_list<I: IndexStore>(index: &I) {
    assert_eq!(index.load().await.unwrap().devices, None);
    let first = device_list(1, Vec::new());
    index
        .apply(IndexTxn {
            devices: Some(Box::new(first.clone())),
            ..IndexTxn::default()
        })
        .await
        .unwrap();
    assert_eq!(index.load().await.unwrap().devices, Some(first.clone()));
    index
        .apply(IndexTxn {
            counter: Some(5),
            ..IndexTxn::default()
        })
        .await
        .unwrap();
    assert_eq!(index.load().await.unwrap().devices, Some(first));
    let second = device_list(u64::from(u32::MAX) + 2, vec![device(9), device(10)]);
    index
        .apply(IndexTxn {
            devices: Some(Box::new(second.clone())),
            ..IndexTxn::default()
        })
        .await
        .unwrap();
    let loaded = index.load().await.unwrap();
    assert_eq!(loaded.devices, Some(second));
    assert_eq!(loaded.counter, 5);
}
