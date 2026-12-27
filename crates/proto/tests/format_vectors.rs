//! Frozen format vectors (engineering standards §2, requirement N4).
//!
//! Every object below is built from a seeded RNG, so its encoding is deterministic; the
//! BLAKE3 fingerprints are frozen. A failure means a stored or transmitted format changed:
//! that needs a new format version, not an updated constant.
//!
//! The ML-DSA-65 half of a hybrid signature is hedged (FIPS 204): it differs on every run. So
//! fingerprints cover encodings with that half zeroed, and a commit signed on 2026-12-27 is
//! stored whole: it must keep decoding and verifying, and its hash is frozen (DR-120).

use std::fmt::Write as _;

use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::keys::{AccountKey, AccountSigningKey, CollectionKey, DeviceIdentity};
use oxisoft_drive_crypto::pairing::PairingSecret;
use oxisoft_drive_crypto::sign::{ED25519_SIGNATURE_LEN, SIGNATURE_LEN};
use oxisoft_drive_proto::{
    AccountId, ChunkId, ChunkRef, CollectionId, Commit, CommitDraft, ContentHash,
    DeviceCertificate, DeviceId, Envelope, EnvelopeKind, FileInfo, NODE_FORMAT, Name, NodeId,
    NodeKind, NodePayload, NodeRecord, PairingCode, PairingId, ProtoError, RecordContext, Signed,
    Version, auth_message, keys_hash,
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
    sample().map(|(outputs, _)| outputs)
}

type Outputs = Vec<(&'static str, String)>;

/// The frozen outputs, and the commit among them.
fn sample() -> Result<(Outputs, Commit), ProtoError> {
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

    let payload = NodePayload {
        format: NODE_FORMAT,
        parent: None,
        name: Name::new("report.pdf")?,
        kind: NodeKind::File(FileInfo {
            size: 1234,
            mtime_ms: 1_790_000_000_000,
            executable: false,
            content_hash: ContentHash(hash::hash(b"content")),
            chunks: vec![ChunkRef {
                id: ChunkId(hash::hash(b"chunk")),
                len: 1234,
            }],
        }),
        version: Version {
            device: device_id,
            counter: 1,
        },
        base: None,
    };
    let record = NodeRecord::seal(
        NodeId::random(&mut rng),
        &payload,
        &collection_key.meta(),
        &mut rng,
        &RecordContext {
            collection,
            seq: 1,
            epoch: 0,
        },
    )?;
    let commit = Commit::create(
        device.signing_key(),
        &CommitDraft {
            collection,
            seq: 1,
            prev: None,
            epoch: 0,
            time_ms: 1_790_000_000_000,
        },
        std::slice::from_ref(&record),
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
        ("node record", fingerprint(&cbor(&record))),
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
    Ok((outputs, commit))
}

const FROZEN: [(&str, &str); 9] = [
    (
        "device id",
        "c2092f44b253906c6cab4324438337971fa2d5a16ed5371f6c73347580392615",
    ),
    (
        "signed certificate",
        "d9af4b18cf497f3ae8152eebacbdf9591012f02a5bec7abd15ccadd46c7f4a8f",
    ),
    (
        "node record",
        "a49c011a38a516129f8745f5e719cbbe2fa04a1d120081f4c6fc3ff4b51d1216",
    ),
    (
        "commit",
        "dd8e7f2135a0561e2f6a3c17fef23fa3e1773946d52be31f9d8988724a8f8c9a",
    ),
    (
        "commit header",
        "03a428820d60f301c1c361ba4b784f16beb0e72317e07d13e7526270839d4b2b",
    ),
    (
        "envelope",
        "26a938d76472b80698a3a5308462a5ab39250e1bf1ccef88ff4d58e0b5959bc8",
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
        "2535f02a3469a9f9629f2f38789e247555a911ebfdaf41ecb226b0127633ea22",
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

/// A commit as written on 2026-12-27 (keys from seed `0x0e`), hex.
const STORED_COMMIT: &str = include_str!("vectors/commit-2026-12-27.hex");
/// Its hash, which the next commit links to.
const STORED_COMMIT_HASH: &str = "a7b9e4de51db11a74d888382c9a4ec96de3bc320610871785249fa4560c7e2d5";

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
    let (_, commit) = sample().unwrap();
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
