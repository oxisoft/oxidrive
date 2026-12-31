//! Creating and joining collections (crypto design §5.3, server API §4), both sans-I/O.
//!
//! [`create_collection`] makes a new collection's key for the newest account key epoch, wraps it
//! with that account key and seals the [`CollectionConfig`] with its meta key: one
//! `POST /v1/collections` request. [`open_collection`] is the other side, for any device of the
//! account: it opens every key envelope of a `GET /v1/collections` entry with the account key
//! of the envelope's epoch and reads the sealed config, so every device chunks the collection
//! the same way.
//!
//! Nothing here changes a wire format; every type is the existing proto one.

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::keys::{AccountKey, CollectionKey};
use oxisoft_drive_proto::api::{CollectionInfo, CreateCollection, Head};
use oxisoft_drive_proto::{
    AccountId, CollectionConfig, CollectionId, Envelope, EnvelopeKind, ProtoError,
};

use crate::CollectionKeys;

/// Why a collection could not be created or opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CollectionError {
    /// No account key was given.
    #[error("no account key")]
    NoAccountKey,
    /// The collection has no key envelope at all.
    #[error("the collection has no key")]
    NoKey,
    /// An envelope's epoch has no account key on this device.
    #[error("no account key for epoch {0}")]
    MissingAccountKey(u32),
    /// An envelope is not a collection key of this collection, doesn't open, or holds a key
    /// of another epoch.
    #[error("a key envelope of the collection doesn't open")]
    Envelope,
    /// Two envelopes for the same epoch.
    #[error("two keys for epoch {0}")]
    DuplicateEpoch(u32),
    /// The sealed config opens with none of the account keys, or is malformed.
    #[error("collection config: {0}")]
    Config(ProtoError),
    /// Wrapping or sealing failed.
    #[error("wrapping failed")]
    Wrap,
}

/// A new collection: the request for the server and the key the device keeps.
pub struct NewCollection {
    /// The request for `POST /v1/collections`.
    pub request: CreateCollection,
    /// The collection key, at the account key's epoch.
    pub key: CollectionKey,
}

impl std::fmt::Debug for NewCollection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewCollection")
            .field("id", &self.request.id)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// Builds a new collection of `account` with `config`, keyed for the newest of
/// `account_keys`.
///
/// # Errors
///
/// [`CollectionError::NoAccountKey`] for an empty slice, [`CollectionError::Wrap`] if
/// wrapping or sealing fails (never with valid keys).
pub fn create_collection<R: CryptoRng>(
    rng: &mut R,
    account: AccountId,
    account_keys: &[AccountKey],
    config: &CollectionConfig,
) -> Result<NewCollection, CollectionError> {
    let newest = account_keys
        .iter()
        .max_by_key(|key| key.epoch())
        .ok_or(CollectionError::NoAccountKey)?;
    let id = CollectionId::random(rng);
    let key = CollectionKey::generate(rng, newest.epoch());
    let mut envelope = Envelope {
        kind: EnvelopeKind::CollectionKey,
        epoch: newest.epoch(),
        device: None,
        collection: Some(id),
        wrapped: Vec::new(),
    };
    envelope.wrapped = newest
        .wrap(rng, &envelope.aad(account), &key)
        .map_err(|_| CollectionError::Wrap)?;
    let sealed = config
        .seal(&newest.meta(), rng, account, id)
        .map_err(|_| CollectionError::Wrap)?;
    Ok(NewCollection {
        request: CreateCollection {
            id,
            key: envelope,
            config: sealed,
        },
        key,
    })
}

/// A collection as one device of the account sees it.
#[derive(Debug)]
pub struct OpenedCollection {
    /// Its ID.
    pub id: CollectionId,
    /// Its display name and chunking parameters.
    pub config: CollectionConfig,
    /// Its keys, every epoch the server holds.
    pub keys: CollectionKeys,
    /// Retention for versions and trash, in days.
    pub retention_days: u32,
    /// Its head, if any commit exists.
    pub head: Option<Head>,
}

/// Opens a collection listed by `GET /v1/collections` with the account keys this device holds.
///
/// Every envelope must be this collection's key, open with the account key of its epoch and
/// hold a key of that epoch. The config was sealed with the meta key of the epoch current when
/// it was written, so the account keys are tried newest first.
///
/// # Errors
///
/// A [`CollectionError`] naming the first check that failed; nothing is returned half-opened.
pub fn open_collection(
    info: &CollectionInfo,
    account: AccountId,
    account_keys: &[AccountKey],
) -> Result<OpenedCollection, CollectionError> {
    let mut keys: Option<CollectionKeys> = None;
    let mut seen = std::collections::BTreeSet::new();
    for envelope in &info.keys {
        if envelope.kind != EnvelopeKind::CollectionKey
            || envelope.collection != Some(info.id)
            || envelope.device.is_some()
        {
            return Err(CollectionError::Envelope);
        }
        if !seen.insert(envelope.epoch) {
            return Err(CollectionError::DuplicateEpoch(envelope.epoch));
        }
        let account_key = account_keys
            .iter()
            .find(|key| key.epoch() == envelope.epoch)
            .ok_or(CollectionError::MissingAccountKey(envelope.epoch))?;
        let key: CollectionKey = account_key
            .unwrap(&envelope.aad(account), &envelope.wrapped)
            .map_err(|_| CollectionError::Envelope)?;
        if key.epoch() != envelope.epoch {
            return Err(CollectionError::Envelope);
        }
        match keys.as_mut() {
            Some(keys) => keys.add(key),
            None => keys = Some(CollectionKeys::new(key)),
        }
    }
    let keys = keys.ok_or(CollectionError::NoKey)?;
    let mut newest_first: Vec<&AccountKey> = account_keys.iter().collect();
    newest_first.sort_by_key(|key| std::cmp::Reverse(key.epoch()));
    let mut last = CollectionError::NoAccountKey;
    let mut config = None;
    for account_key in newest_first {
        match CollectionConfig::open(&info.config, &account_key.meta(), account, info.id) {
            Ok(opened) => {
                config = Some(opened);
                break;
            }
            // Another epoch's meta key: try the next one.
            Err(error @ ProtoError::Crypto(_)) => last = CollectionError::Config(error),
            // It opened but is malformed or too new: no other key will help.
            Err(other) => return Err(CollectionError::Config(other)),
        }
    }
    let config = config.ok_or(last)?;
    Ok(OpenedCollection {
        id: info.id,
        config,
        keys,
        retention_days: info.retention_days,
        head: info.head,
    })
}

#[cfg(test)]
mod tests;
