//! Shared code of the fuzz targets: what each target feeds the hostile bytes to, so the
//! targets and the seed corpus generator agree on the input layout.
//!
//! Every function here must return normally for ANY input: a panic, a hang or an unbounded
//! allocation is a bug in the decoder under test (the server and peers are untrusted).

use std::sync::OnceLock;

use oxisoft_drive_crypto::kem::{self, KemPublicKey, KemSecretKey, WrapContext};
use oxisoft_drive_crypto::keys::{
    AccountKemKey, AccountKey, AccountSigningKey, CollectionKey, DeviceIdentity, RecoveryWrapKey,
};
use oxisoft_drive_crypto::recovery::RecoveryKey;
use oxisoft_drive_crypto::sign::{VERIFYING_KEY_LEN, VerifyingKey};
use oxisoft_drive_crypto::{aead, keys::DEVICE_IDENTITY_LEN};
use oxisoft_drive_proto::api;
use oxisoft_drive_proto::{
    Commit, CommitHeader, DeviceCertificate, DeviceList, Envelope, HeadAttestation,
    KemKeyPublication, Name, NodePayload, NodeRecord, PairingCode, Signed,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

/// Decodes `bytes` as `T` and, for signed objects, the signed bytes inside.
macro_rules! decoders {
    ($($sel:literal => $ty:ty $(, inner $signable:ty)?;)*) => {
        /// Decodes `data[1..]` as the type selected by `data[0]` (see [`PROTO_TYPES`]).
        pub fn proto_decode(data: &[u8]) {
            let Some((&sel, bytes)) = data.split_first() else { return };
            match sel {
                $($sel => {
                    let decoded = minicbor::decode::<$ty>(bytes);
                    $(
                        if let Ok(signed) = &decoded {
                            let _ = Signed::<$signable>::decode_unverified(signed);
                        }
                    )?
                    drop(decoded);
                })*
                _ => {}
            }
        }

        /// Selector byte and type name of every decoder [`proto_decode`] reaches.
        pub const PROTO_TYPES: &[(u8, &str)] = &[$(($sel, stringify!($ty))),*];
    };
}

decoders! {
    0 => Envelope;
    1 => NodeRecord;
    2 => NodePayload;
    3 => Commit;
    4 => Signed<CommitHeader>, inner CommitHeader;
    5 => Signed<DeviceCertificate>, inner DeviceCertificate;
    6 => Signed<DeviceList>, inner DeviceList;
    7 => Signed<KemKeyPublication>, inner KemKeyPublication;
    8 => HeadAttestation;
    9 => PairingCode;
    10 => Name;
    11 => api::ServerInfo;
    12 => api::Limits;
    13 => api::ChallengeRequest;
    14 => api::Challenge;
    15 => api::SessionRequest;
    16 => api::Session;
    17 => api::CreateAccount;
    18 => api::AccountCreated;
    19 => api::Devices;
    20 => api::PutDevices;
    21 => api::Keys;
    22 => api::PutKeys;
    23 => api::PairingRequest;
    24 => api::PairingCreated;
    25 => api::PairingState;
    26 => api::PairingApproval;
    27 => api::Recovery;
    28 => api::CreateCollection;
    29 => api::PatchCollection;
    30 => api::CollectionInfo;
    31 => api::Head;
    32 => api::Commits;
    33 => api::AppendCommit;
    34 => api::AppendResult;
    35 => api::MissingRequest;
    36 => api::Missing;
    37 => api::Event;
    38 => api::ErrorBody;
}

/// The pairing code a new device scans or pastes.
pub fn pairing_code(data: &[u8]) {
    let _ = PairingCode::from_bytes(data);
}

/// Public keys and key material read from storage or the wire.
pub fn crypto_keys(data: &[u8]) {
    let _ = KemPublicKey::from_bytes(data);
    if let Some(bytes) = data.first_chunk::<VERIFYING_KEY_LEN>() {
        let _ = VerifyingKey::from_bytes(bytes);
    }
    if let Some(bytes) = data.first_chunk::<DEVICE_IDENTITY_LEN>() {
        let _ = DeviceIdentity::from_keystore_bytes(bytes);
    }
    if let Ok(words) = std::str::from_utf8(data) {
        let _ = RecoveryKey::from_words(words);
    }
}

/// Fixed keys the unwrap target opens hostile envelopes with.
pub struct Keys {
    /// Symmetric wraps (collection, signing and KEM keys, older epochs).
    pub account: AccountKey,
    /// The account key wrapped to a device.
    pub device_kem: KemSecretKey,
    /// The account key wrapped with the recovery key.
    pub recovery: RecoveryWrapKey,
    /// Node record payloads.
    pub collection: CollectionKey,
}

/// The fixed keys, derived from a seeded RNG so a crash reproduces.
pub fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut rng = ChaCha20Rng::from_seed([0x61; 32]);
        Keys {
            account: AccountKey::generate(&mut rng, 0),
            device_kem: KemSecretKey::generate(&mut rng),
            recovery: RecoveryKey::generate(&mut rng).wrap_key(),
            collection: CollectionKey::generate(&mut rng, 0),
        }
    })
}

/// Associated data the unwrap target uses for every open.
pub const AAD: &[u8] = b"oxidrive fuzz";

/// Opens `data[1..]` as the envelope kind selected by `data[0]`.
pub fn key_unwrap(data: &[u8]) {
    let Some((&sel, sealed)) = data.split_first() else {
        return;
    };
    let keys = keys();
    match sel % 8 {
        0 => drop(keys.account.unwrap::<CollectionKey>(AAD, sealed)),
        1 => drop(keys.account.unwrap::<AccountKey>(AAD, sealed)),
        2 => drop(keys.account.unwrap::<AccountSigningKey>(AAD, sealed)),
        3 => drop(keys.account.unwrap::<AccountKemKey>(AAD, sealed)),
        4 => drop(keys.recovery.unwrap_account_key(AAD, sealed)),
        5 => drop(kem::unwrap_with::<AccountKey>(
            &keys.device_kem,
            WrapContext::AccountKeyToDevice,
            AAD,
            sealed,
        )),
        6 => drop(kem::unwrap_with::<CollectionKey>(
            &keys.device_kem,
            WrapContext::CollectionKeyToAccount,
            AAD,
            sealed,
        )),
        _ => drop(aead::open(&keys.collection.meta(), AAD, sealed)),
    }
}
