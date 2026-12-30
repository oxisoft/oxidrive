//! Frozen format vectors (engineering standards §2, requirement N4).
//!
//! Every output below comes from a seeded RNG, so it is fully deterministic. Its BLAKE3 hash is
//! frozen here. If a test fails, a stored format or a derivation changed: that breaks existing
//! data and needs a new suite, not an updated constant.
//!
//! The ML-DSA-65 half of a hybrid signature is hedged (FIPS 204, fresh randomness per
//! signature), so only the deterministic Ed25519 half is fingerprinted; the whole signature
//! must still verify (`frozen_outputs_are_valid`), and the ML-DSA-65 key derivation is pinned
//! by the frozen verifying key and the IETF example key test in `sign.rs` (DR-120).

use oxisoft_drive_crypto::hash::{self, KeyedHasher};
use oxisoft_drive_crypto::kem::{self, SealContext, WrapContext};
use oxisoft_drive_crypto::keys::{
    AccountKemKey, AccountKey, CollectionKey, DeviceIdentity, FileKey, NodeKey,
};
use oxisoft_drive_crypto::keystore::KeystoreKey;
use oxisoft_drive_crypto::pairing::PairingSecret;
use oxisoft_drive_crypto::recovery::RecoveryKey;
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_crypto::sign::{ED25519_SIGNATURE_LEN, SignContext};
use oxisoft_drive_crypto::{CryptoError, aead};
use std::fmt::Write as _;

use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

fn fingerprint(bytes: &[u8]) -> String {
    hash::hash(bytes)
        .as_bytes()
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Name and fingerprint of every frozen output.
fn outputs() -> Result<Vec<(&'static str, String)>, CryptoError> {
    let mut rng = rng(0x0d);
    let collection = CollectionKey::generate(&mut rng, 3);
    let account = AccountKey::generate(&mut rng, 2);
    let device = DeviceIdentity::generate(&mut rng);
    let recovery = RecoveryKey::generate(&mut rng);

    let sealed_meta = aead::seal(&collection.meta(), &mut rng, b"aad", b"node record")?;
    // DR-121 retired the collection-wide data and thumbnail keys (now per file, see
    // `node_key_outputs`). Their two nonces are still drawn so every later fingerprint stays
    // exactly as frozen on 2026-12-27.
    rng.fill_bytes(&mut [0; 24]);
    rng.fill_bytes(&mut [0; 24]);
    let chunk_id = hash::keyed_hash(&collection.id(), b"chunk");
    let mut streaming = KeyedHasher::new(&collection.id());
    streaming.update(b"whole ").update(b"file");
    let wrapped_collection = account.wrap(&mut rng, b"ck", &collection)?;
    let wrapped_to_device = kem::wrap_to(
        &mut rng,
        &device.kem_public_key(),
        WrapContext::AccountKeyToDevice,
        b"device",
        &account,
    )?;
    let wrapped_recovery = recovery
        .wrap_key()
        .wrap_account_key(&mut rng, b"recovery", &account)?;
    let signature = device.signing_key().sign(SignContext::Commit, b"commit");
    let sealed_account_meta = aead::seal(&account.meta(), &mut rng, b"aad", b"device name")?;
    let pairing = PairingSecret::generate(&mut rng);
    let pairing_mac = pairing.mac(b"approval");

    Ok(vec![
        ("sealed meta", fingerprint(&sealed_meta)),
        ("chunk id", fingerprint(chunk_id.as_bytes())),
        ("streaming id", fingerprint(streaming.finalize().as_bytes())),
        ("wrapped collection key", fingerprint(&wrapped_collection)),
        ("wrapped to device", fingerprint(&wrapped_to_device)),
        ("wrapped for recovery", fingerprint(&wrapped_recovery)),
        ("device keystore", fingerprint(&*device.to_keystore_bytes())),
        (
            "device verifying key",
            fingerprint(&device.verifying_key().to_bytes()),
        ),
        (
            "device kem public key",
            fingerprint(&device.kem_public_key().to_bytes()),
        ),
        (
            "signature, ed25519 half",
            fingerprint(&signature.to_bytes()[..ED25519_SIGNATURE_LEN]),
        ),
        ("sealed account meta", fingerprint(&sealed_account_meta)),
        ("pairing mac", fingerprint(pairing_mac.as_bytes())),
        (
            "recovery words",
            fingerprint(recovery.to_words()?.as_bytes()),
        ),
    ])
}

const FROZEN: [(&str, &str); 13] = [
    (
        "sealed meta",
        "10cce71dfec84bad9fab870fd82a67f925abbbc101fd8937c83739f8a9a2915a",
    ),
    (
        "chunk id",
        "3957978616bd0555a3a62f1671aa4dc514802eedb0204bf73f1bc3cc1863ec77",
    ),
    (
        "streaming id",
        "6d9b82e921151d050a96efa404c68abc3bb32f080728b3b78fd7471cd44393b0",
    ),
    (
        "wrapped collection key",
        "04f4a2da2ffc8761fd4083f3d6d0aa97cfeeaf20f1293484281539f5296235d4",
    ),
    (
        "wrapped to device",
        "07c6a4f72a0d8cd2d62f6194435774299fa8cbed9f0a908bb45e75ffc2f8d97a",
    ),
    (
        "wrapped for recovery",
        "2b2ea3533489aa231a32710f7b643e3c0493b1a117a69acd7259f2adf9e2ca8e",
    ),
    (
        "device keystore",
        "17d28e6cd857550ae1482d9c4075cf44e5c1d8991c087c0a4c6ca921d7d0b123",
    ),
    (
        "device verifying key",
        "71ed789715aaf2fb8a6e70261ffd6eba6a8282a631a0c93cf40ff0205c752f8e",
    ),
    (
        "device kem public key",
        "6f72eed0e7543ae5ae16de71f3c10d02d7685f17d0a309e1ba916490f2870423",
    ),
    (
        "signature, ed25519 half",
        "19706f00165c742ace0da8716cbf4da9d16460cdd1bb5e81b41fd9da79858351",
    ),
    (
        "sealed account meta",
        "c89bdc14bfdd5bf81067023be47ba704a36082395747c58f7c81d28b16202716",
    ),
    (
        "pairing mac",
        "a2ed279e19b0b45ecffa97af8defb5b134453c4977ab6fdb859c86d11214ff3f",
    ),
    (
        "recovery words",
        "45d5270bcd2b020e258abbc1fc16251f49f63c2b019dd1c5d5a063af1deafaf3",
    ),
];

#[test]
fn formats_are_frozen() {
    let actual = outputs().unwrap();
    let expected: Vec<(&str, String)> = FROZEN
        .iter()
        .map(|(name, digest)| (*name, (*digest).to_owned()))
        .collect();
    assert_eq!(actual, expected);
}

/// The frozen outputs also still decrypt and verify, so the vectors describe working data.
#[test]
fn frozen_outputs_are_valid() {
    let mut rng = rng(0x0d);
    let collection = CollectionKey::generate(&mut rng, 3);
    let account = AccountKey::generate(&mut rng, 2);
    let device = DeviceIdentity::generate(&mut rng);
    let _recovery = RecoveryKey::generate(&mut rng);
    let sealed_meta = aead::seal(&collection.meta(), &mut rng, b"aad", b"node record").unwrap();
    assert_eq!(
        &*aead::open(&collection.meta(), b"aad", &sealed_meta).unwrap(),
        b"node record"
    );
    let wrapped = account.wrap(&mut rng, b"ck", &collection).unwrap();
    assert_eq!(
        account
            .unwrap::<CollectionKey>(b"ck", &wrapped)
            .unwrap()
            .epoch(),
        3
    );
    let signature = device.signing_key().sign(SignContext::Commit, b"commit");
    assert!(
        device
            .verifying_key()
            .verify(SignContext::Commit, b"commit", &signature)
            .is_ok()
    );
}

/// Node keys (DR-121, docs/node-keys.md): a three-level tree (root, folder, file) from a fixed
/// seed. Kept apart from [`outputs`] so the older vectors' RNG stream stays unchanged.
fn node_key_outputs() -> Result<Vec<(&'static str, String)>, CryptoError> {
    let mut rng = rng(0x21);
    let collection = CollectionKey::generate(&mut rng, 0);
    let folder = NodeKey::generate(&mut rng);
    let file = FileKey::generate(&mut rng);
    let root = collection.root();
    let sealed_under_root = aead::seal(&root, &mut rng, b"aad", b"folder record")?;
    let sealed_under_folder = aead::seal(&folder, &mut rng, b"aad", b"file record")?;
    let sealed_chunk = aead::seal(&file.data(), &mut rng, b"aad", b"chunk")?;
    let sealed_thumb = aead::seal(&file.thumb(), &mut rng, b"aad", b"thumb")?;
    let sealed_hint = aead::seal(&folder.hint(), &mut rng, b"aad", b"locator")?;
    let chunk_id = hash::keyed_hash(&file.id(), b"chunk");
    let gear: Vec<u8> = hash::gear_table(&file.chunking())
        .iter()
        .flat_map(|entry| entry.to_le_bytes())
        .collect();
    Ok(vec![
        ("folder key bytes", fingerprint(&*folder.to_record_bytes())),
        ("file key bytes", fingerprint(&*file.to_record_bytes())),
        ("sealed under root key", fingerprint(&sealed_under_root)),
        ("sealed under folder key", fingerprint(&sealed_under_folder)),
        ("file sealed chunk", fingerprint(&sealed_chunk)),
        ("file sealed thumb", fingerprint(&sealed_thumb)),
        ("sealed under hint key", fingerprint(&sealed_hint)),
        ("file chunk id", fingerprint(chunk_id.as_bytes())),
        ("file gear table", fingerprint(&gear)),
    ])
}

const FROZEN_NODE_KEYS: [(&str, &str); 9] = [
    (
        "folder key bytes",
        "c2383123802a168312c5f37220bc8db778a2234f44e1c558729424f95678af2b",
    ),
    (
        "file key bytes",
        "12158241f7c4c855754deb836cd6c51b86867aececa114a0fb8740557b706534",
    ),
    (
        "sealed under root key",
        "fee15dff3c79d1f06256bffd63e8d92f6cd0dd2c95949b4342da627319e12711",
    ),
    (
        "sealed under folder key",
        "acd7b50a2406ff9b4972ae5e9ce877a9945fcd966ce34cc0c9516c7f9e31ca5d",
    ),
    (
        "file sealed chunk",
        "38f5cfd99e285c916886d945710b5d8196af3de37eaa5a294240f848a9983f9f",
    ),
    (
        "file sealed thumb",
        "64e0d6241810519af20a6a71cd1461a130a6e01dc5902e0e05d9782666e443f5",
    ),
    (
        "sealed under hint key",
        "144e9e6d0677cf4df69c5c33757bbc72bb835f0863561a4835cb346044c72a80",
    ),
    (
        "file chunk id",
        "f988f8605f68307c9ddb7e1c94533a0233fbc3d6c982110c1d6273438d26b014",
    ),
    (
        "file gear table",
        "f7e7ab50859be5d22395f3fa90bdfd37e841d33338a4ef5ee45dc0844de307e6",
    ),
];

#[test]
fn node_key_formats_are_frozen() {
    let actual = node_key_outputs().unwrap();
    let expected: Vec<(&str, String)> = FROZEN_NODE_KEYS
        .iter()
        .map(|(name, digest)| (*name, (*digest).to_owned()))
        .collect();
    assert_eq!(actual, expected);
}

/// Photo inbox (DR-123, docs/photo-inbox.md): the account KEM key, a payload sealed to it and an
/// inbox key's item signature. Own seed, so the older vectors' RNG stream stays unchanged.
fn inbox_outputs() -> Result<Vec<(&'static str, String)>, CryptoError> {
    let mut rng = rng(0x23);
    let account_kem = AccountKemKey::generate(&mut rng);
    let inbox_key = SigningKey::generate(&mut rng);
    let sealed = kem::seal_to(
        &mut rng,
        &account_kem.public_key(),
        SealContext::InboxItem,
        b"inbox aad",
        b"inbox payload",
    )?;
    let signature = inbox_key.sign(SignContext::InboxItem, &sealed);
    let opened = kem::open_with(
        account_kem.secret_key(),
        SealContext::InboxItem,
        b"inbox aad",
        &sealed,
    )?;
    assert_eq!(&*opened, b"inbox payload");
    inbox_key
        .verifying_key()
        .verify(SignContext::InboxItem, &sealed, &signature)?;
    Ok(vec![
        (
            "account kem public key",
            fingerprint(&account_kem.public_key().to_bytes()),
        ),
        (
            "inbox verifying key",
            fingerprint(&inbox_key.verifying_key().to_bytes()),
        ),
        ("sealed inbox payload", fingerprint(&sealed)),
        (
            "inbox item signature, ed25519 half",
            fingerprint(&signature.to_bytes()[..ED25519_SIGNATURE_LEN]),
        ),
    ])
}

const FROZEN_INBOX: [(&str, &str); 4] = [
    (
        "account kem public key",
        "34b79c05873958c35a36f1c6108afcb81324f944521aec39580c1034801070cc",
    ),
    (
        "inbox verifying key",
        "16db080250d782eff2aa6cb931b14458fc4c4e4b3aac047edeaf87f7e283f0e7",
    ),
    (
        "sealed inbox payload",
        "fa24d534633768f52542414c281b92d52e5b6600908810d59a266ee48c8d24c5",
    ),
    (
        "inbox item signature, ed25519 half",
        "baa90fd7ae0e04e27c59459bb66fc8b2d630a334805a592095557a015ea0165a",
    ),
];

#[test]
fn inbox_formats_are_frozen() {
    let actual = inbox_outputs().unwrap();
    let expected: Vec<(&str, String)> = FROZEN_INBOX
        .iter()
        .map(|(name, digest)| (*name, (*digest).to_owned()))
        .collect();
    assert_eq!(actual, expected);
}

/// Keystore file (DR-116, docs/client.md "Device keystore"): a fixed raw key, so the frozen
/// context and the file layout are pinned independently of the key generator.
fn keystore_outputs() -> Result<Vec<(&'static str, String)>, CryptoError> {
    let key = KeystoreKey::from_key_file(&[0x42; 32])?;
    let file = key.seal(&mut rng(0x16), b"keystore payload")?;
    assert_eq!(&file[..5], b"OXKS\x01");
    assert_eq!(&*key.open(&file)?, b"keystore payload");
    let generated = KeystoreKey::generate(&mut rng(0x17));
    Ok(vec![
        ("keystore file", fingerprint(&file)),
        ("keystore words", fingerprint(key.to_words()?.as_bytes())),
        (
            "generated keystore words",
            fingerprint(generated.to_words()?.as_bytes()),
        ),
    ])
}

const FROZEN_KEYSTORE: [(&str, &str); 3] = [
    (
        "keystore file",
        "177e6e07f4fb5dbe238d36fe7bb572a1eef8893ef7d84903e580bc501d239c21",
    ),
    (
        "keystore words",
        "aa04f4669917815563b1f8263304be8405d41418b5fa12ed45763bb28c1700e8",
    ),
    (
        "generated keystore words",
        "a817ca54d1a27a4e9ec3ffd5a17194f7c715edd207949e0e66698514bc410043",
    ),
];

#[test]
fn keystore_formats_are_frozen() {
    let actual = keystore_outputs().unwrap();
    let expected: Vec<(&str, String)> = FROZEN_KEYSTORE
        .iter()
        .map(|(name, digest)| (*name, (*digest).to_owned()))
        .collect();
    assert_eq!(actual, expected);
}
