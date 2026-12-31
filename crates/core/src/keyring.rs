//! A signed-in device's account keys from `GET /v1/keys` (crypto design §5): every account key
//! epoch wrapped to this device, and the account signing key wrapped under one of them.
//!
//! Sans-I/O like the rest of the core: the caller fetches the envelopes and keeps the result in
//! memory only. Nothing here changes a wire format.

use oxisoft_drive_crypto::kem::{KemSecretKey, WrapContext, unwrap_with};
use oxisoft_drive_crypto::keys::{AccountKey, AccountSigningKey};
use oxisoft_drive_proto::api::Keys;
use oxisoft_drive_proto::{AccountId, DeviceId, EnvelopeKind};

/// The keys a signed-in device can open.
pub struct DeviceKeys {
    /// Every account key epoch wrapped to this device, oldest first.
    pub account_keys: Vec<AccountKey>,
    /// The account signing key.
    pub signing_key: AccountSigningKey,
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeys")
            .field("epochs", &self.account_keys.len())
            .finish_non_exhaustive()
    }
}

/// Why the served keys were refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeysError {
    /// No account key is wrapped to this device.
    #[error("no account key for this device")]
    NoAccountKey,
    /// An account key envelope for this device doesn't open, holds another epoch, or repeats
    /// an epoch.
    #[error("an account key envelope for this device doesn't open")]
    Envelope,
    /// No account signing key envelope opens with the account keys.
    #[error("no account signing key opens")]
    NoSigningKey,
}

/// Opens this device's account keys and the account signing key from the served envelopes.
///
/// Envelopes for other devices are ignored; one for this device that doesn't open is an error
/// (the server or a peer sent garbage). The signing key is taken from the newest epoch whose
/// envelope opens.
///
/// # Errors
///
/// [`KeysError`].
pub fn open_device_keys(
    kem: &KemSecretKey,
    device: DeviceId,
    account: AccountId,
    keys: &Keys,
) -> Result<DeviceKeys, KeysError> {
    let mut account_keys: Vec<AccountKey> = Vec::new();
    for envelope in &keys.envelopes {
        if envelope.kind != EnvelopeKind::AccountKeyToDevice || envelope.device != Some(device) {
            continue;
        }
        if envelope.collection.is_some() {
            return Err(KeysError::Envelope);
        }
        let key: AccountKey = unwrap_with(
            kem,
            WrapContext::AccountKeyToDevice,
            &envelope.aad(account),
            &envelope.wrapped,
        )
        .map_err(|_| KeysError::Envelope)?;
        if key.epoch() != envelope.epoch || account_keys.iter().any(|k| k.epoch() == key.epoch()) {
            return Err(KeysError::Envelope);
        }
        account_keys.push(key);
    }
    if account_keys.is_empty() {
        return Err(KeysError::NoAccountKey);
    }
    account_keys.sort_by_key(AccountKey::epoch);
    let mut signing = keys
        .envelopes
        .iter()
        .filter(|e| e.kind == EnvelopeKind::AccountSigningKey && e.device.is_none())
        .collect::<Vec<_>>();
    signing.sort_by_key(|e| std::cmp::Reverse(e.epoch));
    let signing_key = signing
        .into_iter()
        .find_map(|envelope| {
            let key = account_keys.iter().find(|k| k.epoch() == envelope.epoch)?;
            key.unwrap::<AccountSigningKey>(&envelope.aad(account), &envelope.wrapped)
                .ok()
        })
        .ok_or(KeysError::NoSigningKey)?;
    Ok(DeviceKeys {
        account_keys,
        signing_key,
    })
}

#[cfg(test)]
mod tests;
