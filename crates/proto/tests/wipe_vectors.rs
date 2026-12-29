//! Frozen format vectors of the remote wipe (DR-124, docs/device-revoke.md; engineering
//! standards §2, requirement N4).
//!
//! Built from their own seeded RNG, so they never move with the other vectors. A failure
//! means the wipe format or its signature context changed: that needs a new [`WIPE_FORMAT`],
//! not an updated constant. The ML-DSA-65 half of a signature is hedged and zeroed before
//! fingerprinting; the Ed25519 half is deterministic and freezes the signature context.

use std::fmt::Write as _;

use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::keys::{AccountKey, DeviceIdentity};
use oxisoft_drive_crypto::sign::{ED25519_SIGNATURE_LEN, SIGNATURE_LEN, SigningKey};
use oxisoft_drive_proto::{
    AccountId, CertificateHash, DEVICE_FORMAT, DeviceCertificate, DeviceEntry, DeviceList,
    DeviceWipe, ProtoError, Signed, WIPE_FORMAT,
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

fn certificate(
    rng: &mut ChaCha20Rng,
    account: AccountId,
    account_key: &SigningKey,
    meta: &AccountKey,
    name: &str,
) -> Result<(DeviceIdentity, Signed<DeviceCertificate>), ProtoError> {
    let identity = DeviceIdentity::generate(rng);
    let certificate = DeviceCertificate::new(
        account,
        (identity.verifying_key(), identity.kem_public_key()),
        name,
        &meta.meta(),
        rng,
        1_798_000_000_000,
    )?;
    Ok((identity, Signed::sign(account_key, &certificate)))
}

/// A laptop wipes a revoked phone, with files.
fn outputs() -> Result<Vec<(&'static str, String)>, ProtoError> {
    let mut rng = ChaCha20Rng::from_seed([0x24; 32]);
    let account = AccountId::random(&mut rng);
    let account_key = SigningKey::generate(&mut rng);
    let meta = AccountKey::generate(&mut rng, 0);
    let (laptop, laptop_certificate) =
        certificate(&mut rng, account, &account_key, &meta, "laptop")?;
    let (_phone, phone_certificate) = certificate(&mut rng, account, &account_key, &meta, "phone")?;
    let laptop_id = laptop_certificate.decode_unverified()?.device;
    let phone_id = phone_certificate.decode_unverified()?.device;
    let devices = DeviceList {
        format: DEVICE_FORMAT,
        account,
        version: 7,
        devices: vec![DeviceEntry {
            device: laptop_id,
            certificate: CertificateHash(laptop_certificate.hash()),
        }],
        revoked: vec![phone_id],
    };
    let signed_devices = Signed::sign(&account_key, &devices);
    let wipe = DeviceWipe::new(
        &devices,
        phone_id,
        laptop_id,
        true,
        &mut rng,
        1_798_000_000_789,
    )?;
    assert_eq!(wipe.format, WIPE_FORMAT);
    let signed = Signed::sign(laptop.signing_key(), &wipe);

    // The vectors verify the way the target verifies them.
    let verified = DeviceWipe::verify(
        &signed,
        account,
        &account_key.verifying_key(),
        &laptop_certificate,
        &signed_devices,
    )?;
    assert_eq!(verified, wipe);

    Ok(vec![
        ("wipe", fingerprint(&cbor(&wipe))),
        ("nonce", hex(&wipe.nonce)),
        ("wipe signed", fingerprint(&mask_ml_dsa(cbor(&signed)))),
    ])
}

const FROZEN: [(&str, &str); 3] = [
    (
        "wipe",
        "461b447738677c097b0072083d485be007ac9b4bb358f1fabe3cf88e78efd00b",
    ),
    ("nonce", "2e4e173cc030338f9a9a7bd524f33b8d"),
    (
        "wipe signed",
        "b5e572161ab03b3573a50b27f40789a30740e09fc0d84e41333bcc0d0f8ec5a1",
    ),
];

#[test]
fn wipe_formats_are_frozen() -> Result<(), ProtoError> {
    let outputs = outputs()?;
    let frozen: Vec<(&str, String)> = FROZEN
        .iter()
        .map(|(name, value)| (*name, (*value).to_owned()))
        .collect();
    assert_eq!(outputs, frozen);
    Ok(())
}
