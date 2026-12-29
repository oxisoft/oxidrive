//! Shared code of the fuzz targets: what each target feeds the hostile bytes to, so the
//! targets and the seed corpus generator agree on the input layout.
//!
//! Every function here must return normally for ANY input: a panic, a hang or an unbounded
//! allocation is a bug in the decoder under test (the server and peers are untrusted).

use std::sync::OnceLock;

use oxisoft_drive_chunking::{ChunkKeys, MAX_CHUNK_LEN, object_epoch, open_chunk, padme};
use oxisoft_drive_crypto::hash::Digest;
use oxisoft_drive_crypto::kem::{self, KemPublicKey, KemSecretKey, WrapContext};
use oxisoft_drive_crypto::keys::{
    AccountKemKey, AccountKey, AccountSigningKey, CollectionKey, DeviceIdentity, FileKey,
    RecoveryWrapKey,
};
use oxisoft_drive_crypto::keystore::KeystoreKey;
use oxisoft_drive_crypto::recovery::RecoveryKey;
use oxisoft_drive_crypto::sign::{VERIFYING_KEY_LEN, VerifyingKey};
use oxisoft_drive_crypto::suite::Suite;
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
    /// The file the chunk target seals and opens chunk objects of (DR-121: chunk keys are
    /// per file).
    pub file: FileKey,
    /// Opens hostile keystore files (DR-116).
    pub keystore: KeystoreKey,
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
            file: FileKey::generate(&mut rng),
            keystore: KeystoreKey::generate(&mut rng),
        }
    })
}

/// Reads `data[1..]` as a keystore key file (`data[0]` even) or opens it as a keystore file
/// with the fixed keystore key (`data[0]` odd). Both read bytes from disk the admin or an
/// attacker with file access controls (DR-116).
pub fn keystore_open(data: &[u8]) {
    let Some((&sel, bytes)) = data.split_first() else {
        return;
    };
    if sel % 2 == 0 {
        drop(KeystoreKey::from_key_file(bytes));
    } else {
        drop(keys().keystore.open(bytes));
    }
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

/// Collection ID the chunk target seals and opens chunk objects under.
pub const CHUNK_COLLECTION: [u8; 16] = [0x93; 16];

/// The chunk ID mode 0 of [`chunk_open`] opens raw objects under: the ID of this content, so
/// a validly sealed seed passes every check.
pub const CHUNK_CONTENT: &[u8] = b"oxidrive fuzz chunk";

/// The chunk keys of the fixed file key, at the fixed collection key's epoch.
pub fn chunk_keys() -> &'static ChunkKeys {
    static KEYS: OnceLock<ChunkKeys> = OnceLock::new();
    KEYS.get_or_init(|| ChunkKeys::new(&keys().file, keys().collection.epoch()))
}

/// Header and AAD of a chunk object, as `crates/chunking/src/object.rs` builds them (chunking
/// design §4). Kept here instead of a hook in the chunking crate: the format is frozen, and a
/// drift only makes the authenticated modes fail to open, which the seeds show at once.
fn chunk_header_and_aad(epoch: u32, id: &Digest) -> ([u8; 6], Vec<u8>) {
    let mut header = [0; 6];
    header[0] = oxisoft_drive_chunking::FORMAT_VERSION;
    header[1] = Suite::CURRENT.id();
    header[2..].copy_from_slice(&epoch.to_le_bytes());
    let aad = [
        b"oxidrive chunk v1".as_slice(),
        &header,
        &CHUNK_COLLECTION,
        id.as_bytes(),
    ]
    .concat();
    (header, aad)
}

/// The chunk ID that hostile inner content claims, so well-formed content also reaches the
/// final ID check and the success path: the ID of its stored bytes (decompressed, capped at
/// the declared length, when flagged).
fn claimed_id(inner: &[u8]) -> Digest {
    let keys = chunk_keys();
    let stored = inner.get(9..).and_then(|rest| {
        let len = u32::from_le_bytes(inner.get(5..9)?.try_into().ok()?) as usize;
        rest.get(..len)
    });
    let Some(stored) = stored else {
        return keys.chunk_id(&[]);
    };
    if inner[0] & 1 == 0 {
        return keys.chunk_id(stored);
    }
    let original = u32::from_le_bytes([inner[1], inner[2], inner[3], inner[4]]) as usize;
    match zstd::bulk::decompress(stored, original.min(MAX_CHUNK_LEN)) {
        Ok(content) => keys.chunk_id(&content),
        Err(_) => keys.chunk_id(&[]),
    }
}

/// Seals `inner` as the decrypted content of a chunk object, the way a collection member
/// holding the key could: authentication passes, so `open_chunk` reaches its parsing of the
/// padded content.
pub fn forge_chunk(inner: &[u8]) -> (Digest, Vec<u8>) {
    let keys = chunk_keys();
    let id = claimed_id(inner);
    let (header, aad) = chunk_header_and_aad(keys.epoch(), &id);
    let mut rng = ChaCha20Rng::from_seed([0x93; 32]);
    let sealed = aead::seal(&self::keys().file.data(), &mut rng, &aad, inner)
        .expect("fuzz inputs are far below the AEAD limit");
    (id, [&header[..], &sealed].concat())
}

/// Frames `data` = flags (1) ‖ original length (u32 LE) ‖ stored bytes as padded inner
/// content with a correct stored length and Padmé zero padding, so mutations of hostile
/// stored bytes (zstd frames above all) reach decompression instead of failing the framing.
pub fn frame_inner(data: &[u8]) -> Option<Vec<u8>> {
    let (head, stored) = data.split_first_chunk::<5>()?;
    let stored_len = u32::try_from(stored.len()).ok()?;
    let padded = usize::try_from(padme(9u32.checked_add(stored_len)?)).ok()?;
    let mut inner = Vec::with_capacity(padded);
    inner.extend_from_slice(head);
    inner.extend_from_slice(&stored_len.to_le_bytes());
    inner.extend_from_slice(stored);
    inner.resize(padded, 0);
    Some(inner)
}

/// Opens a chunk object from the untrusted server, in the mode selected by `data[0]`:
/// 0 = `data[1..]` is the whole object (header, epoch, AEAD paths); 1 = `data[1..]` is
/// authenticated inner content (see [`forge_chunk`]); 2 = the same through [`frame_inner`].
pub fn chunk_open(data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let keys = chunk_keys();
    match sel % 3 {
        0 => {
            let _ = object_epoch(rest);
            let id = keys.chunk_id(CHUNK_CONTENT);
            drop(open_chunk(keys, &CHUNK_COLLECTION, &id, rest));
        }
        mode => {
            let inner = if mode == 1 {
                rest.to_vec()
            } else {
                let Some(inner) = frame_inner(rest) else {
                    return;
                };
                inner
            };
            let (id, object) = forge_chunk(&inner);
            assert_eq!(object_epoch(&object), Ok(keys.epoch()));
            if let Ok(plaintext) = open_chunk(keys, &CHUNK_COLLECTION, &id, &object) {
                assert_eq!(keys.chunk_id(&plaintext), id);
            }
        }
    }
}
