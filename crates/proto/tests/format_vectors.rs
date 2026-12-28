//! Frozen format vectors (engineering standards §2, requirement N4).
//!
//! Every object below is built from a seeded RNG, so its encoding is deterministic; the
//! BLAKE3 fingerprints are frozen. A failure means a stored or transmitted format changed:
//! that needs a new format version, not an updated constant.
//!
//! The ML-DSA-65 half of a hybrid signature is hedged (FIPS 204): it differs on every run. So
//! fingerprints cover encodings with that half zeroed, and a commit signed on 2026-12-27 is
//! stored whole: it must keep decoding and verifying, and its hash is frozen (DR-120).
//!
//! Node format 2 (per-node keys, DR-121, 2026-12-27) replaced the single root record with a
//! three-level tree and a move. That drew more from the seeded RNG, so the envelope and pairing
//! code fingerprints moved with it although their formats did not change (their sources were
//! untouched; the deterministic envelope aad and auth message stayed equal).

use std::fmt::Write as _;

use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::keys::{
    AccountKey, AccountSigningKey, CollectionKey, DeviceIdentity, FileKey, MetaKey, NodeKey,
};
use oxisoft_drive_crypto::pairing::PairingSecret;
use oxisoft_drive_crypto::sign::{ED25519_SIGNATURE_LEN, SIGNATURE_LEN};
use oxisoft_drive_proto::{
    AccountId, ChunkId, ChunkRef, CollectionId, Commit, CommitDraft, ContentHash,
    DeviceCertificate, DeviceId, Envelope, EnvelopeKind, FileInfo, NODE_FORMAT, Name, NodeId,
    NodeKind, NodePayload, NodeRecord, PairingCode, PairingId, ProtoError, RecordContext,
    RecordKey, Signed, Version, auth_message, keys_hash,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn fingerprint(bytes: &[u8]) -> String {
    hash::hash(bytes)
        .as_bytes()
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn cbor<T: minicbor::Encode<()>>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = minicbor::encode(value, &mut out);
    out
}

/// Zeroes the ML-DSA-65 half of every hybrid signature in a CBOR encoding: a byte string of
/// exactly the signature length, keeping the deterministic Ed25519 half.
#[expect(
    clippy::unwrap_used,
    reason = "test helper: the signature length fits a u16"
)]
fn mask_ml_dsa(mut encoded: Vec<u8>) -> Vec<u8> {
    let len = u16::try_from(SIGNATURE_LEN).unwrap().to_be_bytes();
    let header = [0x59, len[0], len[1]];
    let mut at = 0;
    let mut masked = 0;
    while let Some(found) = encoded[at..]
        .windows(header.len())
        .position(|window| window == header)
    {
        let start = at + found + header.len() + ED25519_SIGNATURE_LEN;
        let end = at + found + header.len() + SIGNATURE_LEN;
        encoded[start..end].fill(0);
        masked += 1;
        at = end;
    }
    assert!(masked > 0, "no signature found to mask");
    encoded
}

fn seeded() -> (
    ChaCha20Rng,
    AccountId,
    AccountKey,
    AccountSigningKey,
    DeviceIdentity,
) {
    let mut rng = ChaCha20Rng::from_seed([0x0e; 32]);
    let account = AccountId::random(&mut rng);
    let account_key = AccountKey::generate(&mut rng, 0);
    let signing = AccountSigningKey::generate(&mut rng);
    let device = DeviceIdentity::generate(&mut rng);
    (rng, account, account_key, signing, device)
}

fn outputs() -> Result<Vec<(&'static str, String)>, ProtoError> {
    sample().map(|(outputs, _, _)| outputs)
}

type Outputs = Vec<(&'static str, String)>;

/// The sample tree's records and the keys a full reader starts from.
struct Tree {
    meta: MetaKey,
    root_key: NodeKey,
    context: RecordContext,
    /// `docs`, `docs/2026`, `docs/2026/report.pdf`, in commit order.
    records: [NodeRecord; 3],
    /// `report.pdf` moved to the root, in commit 2.
    moved: NodeRecord,
}

/// The sample tree (DR-121): folder `docs` in the root, folder `2026` in it, file
/// `report.pdf` in that, each record sealed under its parent's key; then the file moved.
fn tree(
    rng: &mut ChaCha20Rng,
    collection_key: &CollectionKey,
    collection: CollectionId,
    device_id: DeviceId,
) -> Result<Tree, ProtoError> {
    let meta = collection_key.meta();
    let root_key = collection_key.root();
    let docs_key = NodeKey::generate(rng);
    let year_key = NodeKey::generate(rng);
    let file_key = FileKey::generate(rng);
    let docs = NodeId::random(rng);
    let year = NodeId::random(rng);
    let file = NodeId::random(rng);
    let first = RecordContext {
        collection,
        seq: 1,
        epoch: 0,
    };
    let version = |counter| Version {
        device: device_id,
        counter,
    };
    let folder = |parent, name: &str, key: &NodeKey, counter| -> Result<_, ProtoError> {
        Ok(NodePayload {
            format: NODE_FORMAT,
            parent,
            name: Name::new(name)?,
            kind: NodeKind::Folder,
            version: version(counter),
            base: None,
            key: Some(RecordKey::folder(key)),
            key_gen: 0,
        })
    };
    let file_payload = |parent, counter, base| -> Result<_, ProtoError> {
        Ok(NodePayload {
            format: NODE_FORMAT,
            parent,
            name: Name::new("report.pdf")?,
            kind: NodeKind::File(FileInfo {
                sealed: None,
                size: 1234,
                mtime_ms: 1_790_000_000_000,
                executable: false,
                content_hash: ContentHash(hash::hash(b"content")),
                chunks: vec![ChunkRef {
                    id: ChunkId(hash::hash(b"chunk")),
                    len: 1234,
                }],
            }),
            version: version(counter),
            base,
            key: Some(RecordKey::file(&file_key)),
            key_gen: 0,
        })
    };
    let docs_record = NodeRecord::seal(
        docs,
        &folder(None, "docs", &docs_key, 1)?,
        &meta,
        &root_key,
        rng,
        &first,
    )?;
    let year_record = NodeRecord::seal(
        year,
        &folder(Some(docs), "2026", &year_key, 2)?,
        &meta,
        &docs_key,
        rng,
        &first,
    )?;
    let record = NodeRecord::seal(
        file,
        &file_payload(Some(year), 3, None)?,
        &meta,
        &year_key,
        rng,
        &first,
    )?;
    // Moving the file to the root re-seals one record under the root key; the file key and
    // the content stay as they are.
    let moved = NodeRecord::seal(
        file,
        &file_payload(None, 4, Some(version(3)))?,
        &meta,
        &root_key,
        rng,
        &RecordContext { seq: 2, ..first },
    )?;
    Ok(Tree {
        meta,
        root_key,
        context: first,
        records: [docs_record, year_record, record],
        moved,
    })
}

/// The frozen outputs, the commit among them, and the tree it carries.
fn sample() -> Result<(Outputs, Commit, Tree), ProtoError> {
    let (mut rng, account, account_key, signing, device) = seeded();
    let collection_key = CollectionKey::generate(&mut rng, 0);
    let collection = CollectionId::random(&mut rng);
    let device_id = DeviceId::from_key(&device.verifying_key());

    let certificate = DeviceCertificate::new(
        account,
        (device.verifying_key(), device.kem_public_key()),
        "laptop",
        &account_key.meta(),
        &mut rng,
        1_790_000_000_000,
    )?;
    let signed_certificate = Signed::sign(signing.signing_key(), &certificate);

    let tree = tree(&mut rng, &collection_key, collection, device_id)?;
    let [docs_record, year_record, record] = &tree.records;
    let moved = &tree.moved;
    let commit = Commit::create(
        device.signing_key(),
        &CommitDraft {
            collection,
            seq: 1,
            prev: None,
            epoch: 0,
            time_ms: 1_790_000_000_000,
        },
        &tree.records,
    );
    let envelope = Envelope {
        kind: EnvelopeKind::CollectionKey,
        epoch: 0,
        device: None,
        collection: Some(collection),
        wrapped: account_key.wrap(&mut rng, b"placeholder", &collection_key)?,
    };
    let secret = PairingSecret::generate(&mut rng);
    let code = PairingCode::new(
        "https://drive.example".into(),
        PairingId::random(&mut rng),
        keys_hash(&device.verifying_key(), &device.kem_public_key()),
        &secret,
    );

    let outputs = vec![
        ("device id", fingerprint(device_id.as_bytes())),
        (
            "signed certificate",
            fingerprint(&mask_ml_dsa(cbor(&signed_certificate))),
        ),
        ("folder record", fingerprint(&cbor(docs_record))),
        ("subfolder record", fingerprint(&cbor(year_record))),
        ("file record", fingerprint(&cbor(record))),
        ("moved file record", fingerprint(&cbor(moved))),
        ("commit", fingerprint(&mask_ml_dsa(cbor(&commit)))),
        ("commit header", fingerprint(commit.header.bytes())),
        ("envelope", fingerprint(&cbor(&envelope))),
        ("envelope aad", fingerprint(&envelope.aad(account))),
        (
            "auth message",
            fingerprint(&auth_message("https://drive.example", &[7; 32], device_id)),
        ),
        ("pairing code", fingerprint(&code.to_bytes())),
    ];
    Ok((outputs, commit, tree))
}

const FROZEN: [(&str, &str); 12] = [
    (
        "device id",
        "c2092f44b253906c6cab4324438337971fa2d5a16ed5371f6c73347580392615",
    ),
    (
        "signed certificate",
        "d9af4b18cf497f3ae8152eebacbdf9591012f02a5bec7abd15ccadd46c7f4a8f",
    ),
    (
        "folder record",
        "c4bccf0ab1589889603e259c4bad5337547221224d1caa49883fdb1236d6d859",
    ),
    (
        "subfolder record",
        "1dbfc541477e472f242747d26b2f71d8ae02b48a4028e156b6d73133b33e323c",
    ),
    (
        "file record",
        "5446bb49f46edde822d9a20ecb8d6c877cbbab912443b0b84f4cea4bee0026d8",
    ),
    (
        "moved file record",
        "6d05c4e790890bde7793a7666080de89b318f764046c969df21fcebe8a357807",
    ),
    (
        "commit",
        "55a6f83961e180de8a76c69a89b1bbe3a0c8b6464c0c5257edae864656969698",
    ),
    (
        "commit header",
        "fbf74ba52568d3ed8daa48502fce38005c961582fa8e61e3780bedea499bccfa",
    ),
    (
        "envelope",
        "4aca2ef5dc75081c5799b36c9d236b83383443cdb364303b60f7254382b7722c",
    ),
    (
        "envelope aad",
        "02ab287b37b173e3fefaf03b4ac451c757d2950acea81f98cfce0ab386f67f58",
    ),
    (
        "auth message",
        "c33a9fe548b0839b49cae1f8352d2dd5244d992027880e20b83a8429a661f727",
    ),
    (
        "pairing code",
        "b50ffb68f2f02d8860ebb06bf42773ecc1b84617debf03d0299f8f1db2b24ef2",
    ),
];

#[test]
fn formats_are_frozen() {
    let expected: Vec<(&str, String)> = FROZEN
        .iter()
        .map(|(name, digest)| (*name, (*digest).to_owned()))
        .collect();
    assert_eq!(outputs().unwrap(), expected);
}

/// A full reader opens the tree top-down: each locator names the parent, whose record gave
/// the key; a folder's key opens its subtree and nothing above it; a move keeps the file key.
#[test]
fn the_tree_opens_top_down() {
    let (_, _, tree) = sample().unwrap();
    let Tree {
        meta,
        root_key,
        context,
        records: [docs, year, file],
        moved,
    } = tree;
    assert_eq!(docs.locate(&meta, &context).unwrap(), None);
    let docs_payload = docs.open(&meta, &root_key, &context).unwrap();
    let docs_key = docs_payload.folder_key().unwrap();
    assert_eq!(year.locate(&meta, &context).unwrap(), Some(docs.node));
    let year_key = year
        .open(&meta, &docs_key, &context)
        .unwrap()
        .folder_key()
        .unwrap();
    assert_eq!(file.locate(&meta, &context).unwrap(), Some(year.node));
    let file_payload = file.open(&meta, &year_key, &context).unwrap();
    assert_eq!(file_payload.name.as_str(), "report.pdf");
    // Keys don't reach up or sideways.
    assert!(docs.open(&meta, &year_key, &context).is_err());
    assert!(file.open(&meta, &docs_key, &context).is_err());
    assert!(file.open(&meta, &root_key, &context).is_err());
    // The move: one record under the root key, same file key, data untouched.
    let moved_context = RecordContext { seq: 2, ..context };
    assert_eq!(moved.locate(&meta, &moved_context).unwrap(), None);
    let moved_payload = moved.open(&meta, &root_key, &moved_context).unwrap();
    assert_eq!(moved_payload.key, file_payload.key);
    assert_eq!(moved_payload.chunk_ids(), file_payload.chunk_ids());
    assert_eq!(moved.chunks, file.chunks);
}

/// A commit as written on 2026-12-27 (keys from seed `0x0e`), hex.
const STORED_COMMIT: &str = include_str!("vectors/commit-2026-12-27.hex");
/// Its hash, which the next commit links to.
const STORED_COMMIT_HASH: &str = "4879b5352206d5a502678784cf945119d14b7802af01992a06d5850f01210527";

#[test]
fn a_stored_commit_still_verifies() {
    let text: String = STORED_COMMIT.split_whitespace().collect();
    let bytes: Vec<u8> = text
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let commit: Commit = minicbor::decode(&bytes).unwrap();
    let (_, _, _, _, device) = seeded();
    let key = device.verifying_key();
    let collection = commit.header.decode_unverified().unwrap().collection;
    let headers =
        oxisoft_drive_proto::verify_chain(collection, None, std::slice::from_ref(&commit), |id| {
            (*id == DeviceId::from_key(&key)).then(|| key.clone())
        })
        .unwrap();
    assert_eq!(headers.len(), 1);
    assert_eq!(fingerprint(commit.hash().0.as_bytes()), STORED_COMMIT_HASH);
    assert_eq!(cbor(&commit), bytes, "re-encodes to the stored bytes");
}

/// Writes a fresh commit for `STORED_COMMIT`; run by hand only when a new format is frozen.
#[test]
#[ignore = "writes the stored vector"]
fn write_stored_commit() {
    let (_, commit, _) = sample().unwrap();
    let hex = cbor(&commit).iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    });
    let lines: Vec<&str> = hex
        .as_bytes()
        .chunks(96)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    std::fs::write(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/commit-2026-12-27.hex"
        ),
        lines.join("\n") + "\n",
    )
    .unwrap();
    println!("hash {}", fingerprint(commit.hash().0.as_bytes()));
}
