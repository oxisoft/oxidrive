//! A collection's name and configuration (the `config` of `CreateCollection` and
//! `CollectionInfo`, server API §4), sealed with the account meta key.
//!
//! Plaintext: a CBOR map `{0: format, 1: name, 2: [min, avg, max]}`. Every device of the
//! account reads the chunking parameters from here, so all of them chunk the collection the
//! same way. The associated data binds the sealed config to its account and collection: a
//! server can't move a config to another collection or account (Alex approved, DR-139).
//! Unknown keys are ignored on read; a newer format is refused.

use minicbor::{Decode, Encode};
use oxisoft_drive_chunking::ChunkParams;
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::aead;
use oxisoft_drive_crypto::keys::AccountMetaKey;

use crate::{AccountId, CollectionId, ProtoError, cbor};

/// Format version of the collection configuration.
pub const COLLECTION_CONFIG_FORMAT: u8 = 1;

const CONFIG_AAD_LABEL: &[u8] = b"oxidrive collection config";

#[derive(Encode, Decode)]
#[cbor(map)]
struct Plain {
    #[n(0)]
    format: u8,
    #[n(1)]
    name: String,
    #[n(2)]
    chunk_params: [u32; 3],
}

/// A collection's display name and chunking parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionConfig {
    /// The display name (any text, never shown to the server).
    pub name: String,
    /// How files of the collection are chunked.
    pub chunk_params: ChunkParams,
}

impl CollectionConfig {
    /// A new collection's config: the name and the default chunking parameters.
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            chunk_params: ChunkParams::DEFAULT,
        }
    }

    /// Seals the config for `collection` of `account`.
    ///
    /// # Errors
    ///
    /// Only if sealing fails, which can't happen for configs under 256 GiB.
    pub fn seal<R: CryptoRng>(
        &self,
        meta: &AccountMetaKey,
        rng: &mut R,
        account: AccountId,
        collection: CollectionId,
    ) -> Result<Vec<u8>, ProtoError> {
        let plain = Plain {
            format: COLLECTION_CONFIG_FORMAT,
            name: self.name.clone(),
            chunk_params: [
                self.chunk_params.min(),
                self.chunk_params.avg(),
                self.chunk_params.max(),
            ],
        };
        let bytes = zeroize::Zeroizing::new(cbor::to_vec(&plain));
        Ok(aead::seal(
            meta,
            rng,
            &config_aad(account, collection),
            &bytes,
        )?)
    }

    /// Opens a sealed config of `collection` of `account`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Crypto`] with the wrong key or a config moved from another collection
    /// or account, [`ProtoError::Decode`] for a malformed plaintext,
    /// [`ProtoError::UnsupportedFormat`] for another format version, and
    /// [`ProtoError::Inconsistent`] for chunking parameters this code can't use.
    pub fn open(
        sealed: &[u8],
        meta: &AccountMetaKey,
        account: AccountId,
        collection: CollectionId,
    ) -> Result<Self, ProtoError> {
        let bytes = aead::open(meta, &config_aad(account, collection), sealed)?;
        let plain: Plain = minicbor::decode(&bytes)?;
        if plain.format != COLLECTION_CONFIG_FORMAT {
            return Err(ProtoError::UnsupportedFormat(plain.format));
        }
        let [min, avg, max] = plain.chunk_params;
        let chunk_params = ChunkParams::new(min, avg, max)
            .map_err(|_| ProtoError::Inconsistent("chunk params"))?;
        Ok(Self {
            name: plain.name,
            chunk_params,
        })
    }
}

fn config_aad(account: AccountId, collection: CollectionId) -> Vec<u8> {
    [CONFIG_AAD_LABEL, account.as_bytes(), collection.as_bytes()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use minicbor::Encoder;
    use oxisoft_drive_crypto::keys::AccountKey;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::from_seed([3; 32])
    }

    fn ids() -> (AccountId, CollectionId) {
        (
            AccountId::from_bytes([1; 16]),
            CollectionId::from_bytes([2; 16]),
        )
    }

    fn seal_raw(meta: &AccountMetaKey, plaintext: &[u8]) -> Vec<u8> {
        let (account, collection) = ids();
        aead::seal(
            meta,
            &mut rng(),
            &config_aad(account, collection),
            plaintext,
        )
        .unwrap()
    }

    #[test]
    fn round_trip_with_default_and_custom_params() {
        let meta = AccountKey::generate(&mut rng(), 0).meta();
        let (account, collection) = ids();
        let mut config = CollectionConfig::new("Photos");
        assert_eq!(config.chunk_params, ChunkParams::DEFAULT);
        for params in [
            ChunkParams::DEFAULT,
            ChunkParams::new(64, 256, 1024).unwrap(),
        ] {
            config.chunk_params = params;
            let sealed = config.seal(&meta, &mut rng(), account, collection).unwrap();
            let back = CollectionConfig::open(&sealed, &meta, account, collection).unwrap();
            assert_eq!(back, config);
        }
    }

    #[test]
    fn a_moved_config_or_another_key_is_refused() {
        let meta = AccountKey::generate(&mut rng(), 0).meta();
        let (account, collection) = ids();
        let sealed = CollectionConfig::new("Docs")
            .seal(&meta, &mut rng(), account, collection)
            .unwrap();
        let other_collection = CollectionId::from_bytes([9; 16]);
        let other_account = AccountId::from_bytes([9; 16]);
        let other_meta = AccountKey::generate(&mut ChaCha20Rng::from_seed([4; 32]), 0).meta();
        for result in [
            CollectionConfig::open(&sealed, &meta, account, other_collection),
            CollectionConfig::open(&sealed, &meta, other_account, collection),
            CollectionConfig::open(&sealed, &other_meta, account, collection),
        ] {
            assert!(matches!(result, Err(ProtoError::Crypto(_))), "{result:?}");
        }
    }

    fn plaintext(format: u8, params: [u32; 3], extra: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut e = Encoder::new(&mut out);
        e.map(if extra { 4 } else { 3 }).unwrap();
        e.u8(0).unwrap().u8(format).unwrap();
        e.u8(1).unwrap().str("Music").unwrap();
        e.u8(2).unwrap().encode(params).unwrap();
        if extra {
            e.u8(7).unwrap().str("from a newer client").unwrap();
        }
        out
    }

    #[test]
    fn unknown_keys_are_ignored() {
        let meta = AccountKey::generate(&mut rng(), 0).meta();
        let (account, collection) = ids();
        let params = [256 * 1024, 1024 * 1024, 4 * 1024 * 1024];
        let sealed = seal_raw(&meta, &plaintext(1, params, true));
        let config = CollectionConfig::open(&sealed, &meta, account, collection).unwrap();
        assert_eq!(config.name, "Music");
        assert_eq!(config.chunk_params, ChunkParams::DEFAULT);
    }

    #[test]
    fn another_format_or_bad_params_are_refused() {
        let meta = AccountKey::generate(&mut rng(), 0).meta();
        let (account, collection) = ids();
        let good = [256 * 1024, 1024 * 1024, 4 * 1024 * 1024];
        for format in [0, 2] {
            let sealed = seal_raw(&meta, &plaintext(format, good, false));
            let result = CollectionConfig::open(&sealed, &meta, account, collection);
            assert!(
                matches!(result, Err(ProtoError::UnsupportedFormat(f)) if f == format),
                "{result:?}"
            );
        }
        let sealed = seal_raw(&meta, &plaintext(1, [1024, 256, 64], false));
        let result = CollectionConfig::open(&sealed, &meta, account, collection);
        assert!(
            matches!(result, Err(ProtoError::Inconsistent("chunk params"))),
            "{result:?}"
        );
        let sealed = seal_raw(&meta, b"not cbor");
        let result = CollectionConfig::open(&sealed, &meta, account, collection);
        assert!(matches!(result, Err(ProtoError::Decode(_))), "{result:?}");
    }
}
