//! Frozen format vectors (engineering standards §2, requirement N4).
//!
//! Chunk boundaries, IDs and uncompressed objects from a seeded RNG are fully deterministic;
//! their BLAKE3 fingerprints are frozen here (refrozen 2026-12-27 for chunk format 2, per-file
//! keys, DR-121). A failure means the stored format or the
//! chunking changed: that breaks existing data and deduplication, and needs a new format
//! version, not an updated constant.
//!
//! zstd output may legitimately change between zstd versions, so compressed objects are not
//! fingerprinted. Instead, a compressed object written on 2026-12-27 is stored whole and must
//! keep opening.

use std::fmt::Write as _;

use oxisoft_drive_chunking::{ChunkError, ChunkKeys, ChunkParams, Chunker, open_chunk, seal_chunk};
use oxisoft_drive_crypto::keys::FileKey;
use oxisoft_drive_crypto::{CryptoError, hash};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

const COLLECTION_ID: [u8; 16] = [0x42; 16];

fn fingerprint(bytes: &[u8]) -> String {
    hash::hash(bytes)
        .as_bytes()
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn text() -> String {
    "frozen format vector ".repeat(1000)
}

fn outputs() -> Result<Vec<(&'static str, String)>, ChunkError> {
    let mut rng = ChaCha20Rng::from_seed([0x0c; 32]);
    let file = FileKey::generate(&mut rng);
    let mut data = vec![0; 6 * 1024 * 1024];
    rng.fill_bytes(&mut data);

    let chunker = Chunker::new(&file.chunking(), ChunkParams::DEFAULT);
    let lengths: Vec<u8> = chunker
        .chunks(&data)
        .flat_map(|chunk| u32::try_from(chunk.len()).unwrap_or(u32::MAX).to_le_bytes())
        .collect();

    let keys = ChunkKeys::new(&file, 1);
    let compressed = seal_chunk(&keys, &mut rng, &COLLECTION_ID, text().as_bytes())?;
    let raw = seal_chunk(&keys, &mut rng, &COLLECTION_ID, &data[..100_000])?;
    open_chunk(&keys, &COLLECTION_ID, &raw.id, &raw.object)?;

    Ok(vec![
        ("chunk lengths", fingerprint(&lengths)),
        ("compressed id", fingerprint(compressed.id.as_bytes())),
        ("raw id", fingerprint(raw.id.as_bytes())),
        ("raw object", fingerprint(&raw.object)),
    ])
}

const FROZEN: [(&str, &str); 4] = [
    (
        "chunk lengths",
        "964d4b6abf2fbc8bdfd081ee119ec7484576b126ed22e991491e512f46773989",
    ),
    (
        "compressed id",
        "d8bb0ab0789d33592d1aa77a8f39efb43ba7fc2ebed0d44e684b074d08a8f3d1",
    ),
    (
        "raw id",
        "30baa4b34f058f8d87e677e0c6a62c9b5dadbf7dc5fa02ad0954b21d1ef94fb9",
    ),
    (
        "raw object",
        "d34d2d81ea01001065e151512f366e24f6e8d8250c6c1476b6c5540aaee2cfc1",
    ),
];

/// A compressed chunk object of format 2 (per-file keys, DR-121) as written on 2026-12-27
/// under suite 2 (file key from seed `0x0c`, epoch 1).
const STORED_COMPRESSED_OBJECT: [&str; 3] = [
    "02020100000095eef9959d0a8789d984ea1c7786b0bf720af26fc7e528d6b30a",
    "a80e86b37651d0e802a09ea7f5da114e6661ffc77928d3ec862fcd8e9b226d06",
    "b7ec793d065d3a95c4b9ca3eb7045978dc550470841d5fe11a556625c539",
];

/// A format 1 object (collection-wide chunk keys, before DR-121), written on 2026-12-27: it
/// must be refused by version, never opened.
const FORMAT_1_OBJECT: [&str; 3] = [
    "01020100000095eef9959d0a8789d984ea1c7786b0bf720af26fc7e528d68cca",
    "ee8ac69f654e346b46e759600bb0dfddb18659e9ac23f9fc7180b497af9579cd",
    "a4786c50ddb31309c33d06d46c7474ad368f0e7410b0bcbf02c214d384ba",
];

#[test]
fn formats_are_frozen() {
    let expected: Vec<(&str, String)> = FROZEN
        .iter()
        .map(|(name, digest)| (*name, (*digest).to_owned()))
        .collect();
    assert_eq!(outputs().unwrap(), expected);
}

#[test]
fn a_stored_compressed_object_still_opens() {
    let object = from_hex(&STORED_COMPRESSED_OBJECT);
    let mut rng = ChaCha20Rng::from_seed([0x0c; 32]);
    let keys = ChunkKeys::new(&FileKey::generate(&mut rng), 1);
    let text = text();
    let id = keys.chunk_id(text.as_bytes());
    let opened = open_chunk(&keys, &COLLECTION_ID, &id, &object).unwrap();
    assert_eq!(&*opened, text.as_bytes());
    assert!(object.len() < 200, "stored compressed");
}

/// The retired suite 1 (Ed25519-only signatures) is refused from the header, before any key
/// is tried (DR-120).
#[test]
fn an_object_of_the_retired_suite_is_refused() {
    let mut object = from_hex(&STORED_COMPRESSED_OBJECT);
    object[1] = 1;
    let mut rng = ChaCha20Rng::from_seed([0x0c; 32]);
    let keys = ChunkKeys::new(&FileKey::generate(&mut rng), 1);
    let id = keys.chunk_id(text().as_bytes());
    assert!(matches!(
        open_chunk(&keys, &COLLECTION_ID, &id, &object),
        Err(ChunkError::Crypto(CryptoError::UnsupportedSuite(1)))
    ));
}

#[test]
fn a_format_1_object_is_refused() {
    let object = from_hex(&FORMAT_1_OBJECT);
    let mut rng = ChaCha20Rng::from_seed([0x0c; 32]);
    let keys = ChunkKeys::new(&FileKey::generate(&mut rng), 1);
    let id = keys.chunk_id(text().as_bytes());
    assert_eq!(
        open_chunk(&keys, &COLLECTION_ID, &id, &object),
        Err(ChunkError::UnsupportedVersion(1))
    );
}

/// Prints a fresh compressed object; used once to write [`STORED_COMPRESSED_OBJECT`].
#[test]
#[ignore = "generator, run by hand"]
fn print_stored_compressed_object() {
    let mut rng = ChaCha20Rng::from_seed([0x0c; 32]);
    let keys = ChunkKeys::new(&FileKey::generate(&mut rng), 1);
    let sealed = seal_chunk(&keys, &mut rng, &COLLECTION_ID, text().as_bytes()).unwrap();
    let hex = sealed.object.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    });
    println!("STORED {hex}");
}

#[expect(
    clippy::unwrap_used,
    reason = "test helper: a damaged vector must fail the test"
)]
fn from_hex(parts: &[&str]) -> Vec<u8> {
    parts
        .concat()
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
