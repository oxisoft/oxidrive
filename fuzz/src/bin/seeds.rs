//! Writes the seed corpus: valid encodings built like the frozen format vectors
//! (crates/proto/tests/format_vectors.rs), one file per object, laid out the way each target
//! reads its input. libFuzzer mutates these to reach the deep decoding paths quickly.
//!
//! Usage: `cargo run --bin seeds [corpus dir, default "corpus"]`.

use std::path::{Path, PathBuf};
use std::{env, fs, io};

use oxisoft_drive_chunking::seal_chunk;
use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::kem::{self, WrapContext};
use oxisoft_drive_crypto::keys::{
    AccountKemKey, AccountKey, AccountSigningKey, CollectionKey, DeviceIdentity, FileKey,
};
use oxisoft_drive_crypto::keystore::KeystoreKey;
use oxisoft_drive_crypto::pairing::PairingSecret;
use oxisoft_drive_crypto::recovery::RecoveryKey;
use oxisoft_drive_fuzz::{AAD, CHUNK_COLLECTION, CHUNK_CONTENT, chunk_keys, frame_inner, keys};
use oxisoft_drive_proto::{
    AccountId, ChunkId, ChunkRef, CollectionId, Commit, CommitDraft, ContentHash,
    DeviceCertificate, DeviceId, Envelope, EnvelopeKind, FileInfo, NODE_FORMAT, Name, NodeId,
    NodeKind, NodePayload, NodeRecord, PairingCode, PairingId, RecordContext, RecordKey, Signed,
    Version, keys_hash,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

type Error = Box<dyn std::error::Error>;

fn cbor<T: minicbor::Encode<()>>(value: &T) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    minicbor::encode(value, &mut out)?;
    Ok(out)
}

fn write(
    dir: &Path,
    target: &str,
    name: &str,
    selector: Option<u8>,
    bytes: &[u8],
) -> io::Result<()> {
    let dir = dir.join(target);
    fs::create_dir_all(&dir)?;
    let mut data = Vec::with_capacity(bytes.len() + 1);
    data.extend(selector);
    data.extend_from_slice(bytes);
    fs::write(dir.join(format!("seed-{name}")), data)
}

fn main() -> Result<(), Error> {
    let dir = env::args_os()
        .nth(1)
        .map_or_else(|| PathBuf::from("corpus"), PathBuf::from);
    let mut rng = ChaCha20Rng::from_seed([0x0e; 32]);
    let account = AccountId::random(&mut rng);
    let account_key = AccountKey::generate(&mut rng, 0);
    let signing = AccountSigningKey::generate(&mut rng);
    let device = DeviceIdentity::generate(&mut rng);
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
    let name = Name::new("report.pdf")?;
    let payload = NodePayload {
        format: NODE_FORMAT,
        parent: None,
        name: name.clone(),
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
        version: Version {
            device: device_id,
            counter: 1,
        },
        base: None,
        key: Some(RecordKey::file(&FileKey::generate(&mut rng))),
        key_gen: 0,
    };
    let record = NodeRecord::seal(
        NodeId::random(&mut rng),
        &payload,
        &collection_key.meta(),
        &collection_key.root(),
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
        device: Some(device_id),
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

    let t = "proto_decode";
    write(&dir, t, "envelope", Some(0), &cbor(&envelope)?)?;
    write(&dir, t, "node-record", Some(1), &cbor(&record)?)?;
    write(&dir, t, "node-payload", Some(2), &cbor(&payload)?)?;
    write(&dir, t, "commit", Some(3), &cbor(&commit)?)?;
    write(
        &dir,
        t,
        "signed-certificate",
        Some(5),
        &cbor(&signed_certificate)?,
    )?;
    write(&dir, t, "pairing-code", Some(9), &cbor(&code)?)?;
    write(&dir, t, "name", Some(10), &cbor(&name)?)?;

    write(&dir, "pairing_code", "code", None, &code.to_bytes())?;

    let t = "crypto_keys";
    write(
        &dir,
        t,
        "kem-public",
        None,
        &device.kem_public_key().to_bytes(),
    )?;
    write(
        &dir,
        t,
        "verifying",
        None,
        &device.verifying_key().to_bytes(),
    )?;
    write(
        &dir,
        t,
        "keystore",
        None,
        device.to_keystore_bytes().as_slice(),
    )?;
    let words = RecoveryKey::generate(&mut rng).to_words()?;
    write(&dir, t, "recovery-words", None, words.as_bytes())?;

    // Envelopes that open with the target's fixed keys, so mutations reach the key decoding.
    let k = keys();
    let t = "key_unwrap";
    let fresh = CollectionKey::generate(&mut rng, 3);
    write(
        &dir,
        t,
        "collection",
        Some(0),
        &k.account.wrap(&mut rng, AAD, &fresh)?,
    )?;
    let older = AccountKey::generate(&mut rng, 2);
    write(
        &dir,
        t,
        "older-account",
        Some(1),
        &k.account.wrap(&mut rng, AAD, &older)?,
    )?;
    let sign = AccountSigningKey::generate(&mut rng);
    write(
        &dir,
        t,
        "signing",
        Some(2),
        &k.account.wrap(&mut rng, AAD, &sign)?,
    )?;
    let kem_key = AccountKemKey::generate(&mut rng);
    write(
        &dir,
        t,
        "kem",
        Some(3),
        &k.account.wrap(&mut rng, AAD, &kem_key)?,
    )?;
    let sealed = k.recovery.wrap_account_key(&mut rng, AAD, &older)?;
    write(&dir, t, "recovery", Some(4), &sealed)?;
    let to = k.device_kem.public_key();
    let sealed = kem::wrap_to(&mut rng, &to, WrapContext::AccountKeyToDevice, AAD, &older)?;
    write(&dir, t, "to-device", Some(5), &sealed)?;
    let sealed = kem::wrap_to(
        &mut rng,
        &to,
        WrapContext::CollectionKeyToAccount,
        AAD,
        &fresh,
    )?;
    write(&dir, t, "to-account", Some(6), &sealed)?;

    // Keystore key files (raw, hex, words) and a keystore file sealed with the fixed key.
    let t = "keystore_open";
    let raw: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
    write(&dir, t, "key-raw", Some(0), &raw)?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    write(&dir, t, "key-hex", Some(0), format!("{hex}\n").as_bytes())?;
    let words = KeystoreKey::generate(&mut rng).to_words()?;
    write(&dir, t, "key-words", Some(0), words.as_bytes())?;
    let payload = [
        account.as_bytes().as_slice(),
        device.to_keystore_bytes().as_slice(),
    ]
    .concat();
    let file = k.keystore.seal(&mut rng, &payload)?;
    write(&dir, t, "file", Some(1), &file)?;
    write(&dir, t, "file-header", Some(1), &file[..5])?;

    // Chunk objects (mode 0: whole objects under the ID of CHUNK_CONTENT) and authenticated
    // inner content (mode 1: padded content, mode 2: flags + original length + stored bytes).
    let t = "chunk_open";
    let sealed = seal_chunk(chunk_keys(), &mut rng, &CHUNK_COLLECTION, CHUNK_CONTENT)?;
    let object = sealed.object;
    write(&dir, t, "object", Some(0), &object)?;
    write(&dir, t, "empty", Some(0), &[])?;
    write(&dir, t, "header-only", Some(0), &object[..6])?;
    let mut future = object.clone();
    future[0] = 2;
    write(&dir, t, "future-version", Some(0), &future)?;
    let mut suite = object.clone();
    suite[1] = 9;
    write(&dir, t, "unknown-suite", Some(0), &suite)?;
    let mut epoch = object.clone();
    epoch[2] = 7;
    write(&dir, t, "other-epoch", Some(0), &epoch)?;
    let text = "the quick brown fox jumps over the lazy dog ".repeat(200);
    let compressed = zstd::bulk::compress(text.as_bytes(), 3)?;
    let len = |n: usize| u32::try_from(n).map(u32::to_le_bytes);
    let plain = [&[0u8][..], &len(CHUNK_CONTENT.len())?, CHUNK_CONTENT].concat();
    let packed = [&[1u8][..], &len(text.len())?, &compressed].concat();
    for (name, framed) in [("plain", &plain), ("compressed", &packed)] {
        write(&dir, t, &format!("framed-{name}"), Some(2), framed)?;
        let inner = frame_inner(framed).ok_or("frame")?;
        write(&dir, t, &format!("inner-{name}"), Some(1), &inner)?;
    }
    write(
        &dir,
        t,
        "inner-empty",
        Some(1),
        &frame_inner(&[0; 5]).ok_or("frame")?,
    )?;
    Ok(())
}
