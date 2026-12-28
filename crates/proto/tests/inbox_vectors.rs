//! Frozen format vectors of the photo inbox (DR-123, docs/photo-inbox.md; engineering
//! standards §2, requirement N4).
//!
//! Built from their own seeded RNG, so they never move with the main vectors in
//! `format_vectors.rs`. A failure means an inbox format changed: that needs a new
//! [`INBOX_FORMAT`], not an updated constant. ML-DSA-65 halves of signatures are hedged and
//! zeroed before fingerprinting, as in the main vectors.

use std::fmt::Write as _;

use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::keys::{AccountKemKey, CollectionKey, DeviceIdentity, FileKey};
use oxisoft_drive_crypto::sign::{ED25519_SIGNATURE_LEN, SIGNATURE_LEN, SigningKey};
use oxisoft_drive_proto::{
    AccountId, ChunkId, ChunkRef, CollectionId, DeviceId, INBOX_FORMAT, InboxGrant, InboxItem,
    InboxKind, InboxPayload, InboxTarget, Name, ProtoError, Signed, inbox_node_id,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn fingerprint(bytes: &[u8]) -> String {
    hex(hash::hash(bytes).as_bytes())
}

fn cbor<T: minicbor::Encode<()>>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = minicbor::encode(value, &mut out);
    out
}

/// Zeroes the ML-DSA-65 half of every hybrid signature in a CBOR encoding.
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

fn chunk(rng: &mut ChaCha20Rng, len: u32) -> ChunkRef {
    // Any random 16 bytes stand in for a chunk's content here.
    let seed = CollectionId::random(rng);
    ChunkRef {
        id: ChunkId(hash::hash(seed.as_bytes())),
        len,
    }
}

/// A grant and an item with two content chunks and a thumbnail, then the claimed node ID.
fn outputs() -> Result<Vec<(&'static str, String)>, ProtoError> {
    let mut rng = ChaCha20Rng::from_seed([0x1b; 32]);
    let account = AccountId::random(&mut rng);
    let collection = CollectionId::random(&mut rng);
    let collection_key = CollectionKey::generate(&mut rng, 3);
    let kem = AccountKemKey::generate(&mut rng);
    let identity = DeviceIdentity::generate(&mut rng);
    let device = DeviceId::from_key(&identity.verifying_key());
    let inbox_key = SigningKey::generate(&mut rng);
    let grant = InboxGrant {
        format: INBOX_FORMAT,
        account,
        device,
        inbox_key: inbox_key.verifying_key(),
        collection,
        issued_ms: 1_798_000_000_000,
    };
    let signed_grant = Signed::sign(identity.signing_key(), &grant);

    let file_key = FileKey::generate(&mut rng);
    let mut payload = InboxPayload::new(
        &file_key,
        Name::new("IMG_2026.HEIC")?,
        InboxKind::Photo,
        3_145_728,
        1_798_000_000_123,
    );
    payload.taken_ms = Some(1_798_000_000_000);
    payload.chunks = vec![chunk(&mut rng, 2_097_152), chunk(&mut rng, 1_048_576)];
    payload.thumbs = vec![chunk(&mut rng, 16_384)];
    let target = InboxTarget {
        account,
        collection,
        device,
        kem_epoch: 0,
        chunk_epoch: collection_key.epoch(),
    };
    let item = InboxItem::seal(
        &target,
        &kem.public_key(),
        &payload,
        &mut rng,
        1_798_000_000_456,
    )?;
    let signed_item = Signed::sign(&inbox_key, &item);

    // The vectors open the way a claimer opens them.
    let verified = InboxItem::verify(&signed_item, &grant)?;
    assert_eq!(verified.open(kem.secret_key())?, payload);

    Ok(vec![
        ("payload", fingerprint(&cbor(&payload))),
        ("sealed", fingerprint(&item.sealed)),
        ("item", fingerprint(&cbor(&item))),
        (
            "grant signed",
            fingerprint(&mask_ml_dsa(cbor(&signed_grant))),
        ),
        ("item signed", fingerprint(&mask_ml_dsa(cbor(&signed_item)))),
        (
            "node id",
            hex(inbox_node_id(&collection_key.id(), item.item).as_bytes()),
        ),
    ])
}

const FROZEN: [(&str, &str); 6] = [
    (
        "payload",
        "576442826c781b3b1a2b5d2234ee3716fd411e657c78b86169b8d313719075da",
    ),
    (
        "sealed",
        "3025f4d6bf363d27f253e8712997e28ab27011c37bd5b401f9bb13ce801b03ee",
    ),
    (
        "item",
        "0f3685c7b8ac393131f583d01d2de6fea03821d6265a33501738a200daf143ea",
    ),
    (
        "grant signed",
        "d8d5dcb7af3b116f3911a269cbd4047794f250b00ba1cfd66e098decef5557a0",
    ),
    (
        "item signed",
        "d5c5ef75bf9509a3ff743c328a2e28f4e3bfcb742bb56ad7a0a7563e074eb8c9",
    ),
    ("node id", "5b00034f19127694eb225180205e6555"),
];

#[test]
fn inbox_formats_are_frozen() -> Result<(), ProtoError> {
    let outputs = outputs()?;
    let frozen: Vec<(&str, String)> = FROZEN
        .iter()
        .map(|(name, value)| (*name, (*value).to_owned()))
        .collect();
    assert_eq!(outputs, frozen);
    Ok(())
}
