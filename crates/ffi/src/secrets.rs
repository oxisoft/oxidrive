//! The seam where a front end keeps this device's secrets (DR-116, moved here in DR-125).
//!
//! Only the device identity and the account it belongs to are stored. Everything else comes
//! from the server and is unwrapped on use, so a store holds one small record and losing it
//! means pairing again, not losing data.
//!
//! The daemon brings a keystore file and the OS keyring (`oxisoft-drive-daemon`'s `secrets`
//! module); the mobile app brings a store backed by the platform's hardware-wrapped keys.
//! [`MemoryStore`] is for tests: a device stored there lasts one run.

use std::sync::Mutex;

use oxisoft_drive_crypto::CryptoError;
use oxisoft_drive_crypto::keys::{DEVICE_IDENTITY_LEN, DeviceIdentity};
use oxisoft_drive_proto::AccountId;
use zeroize::Zeroizing;

/// This device's secrets: who it is and which account it belongs to.
#[derive(Debug)]
pub struct DeviceSecrets {
    /// The account this device is a member of.
    pub account: AccountId,
    /// The device's own signing and KEM keys.
    pub identity: DeviceIdentity,
}

/// Why a store could not load or save.
#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    /// The stored identity bytes are not a valid identity (corrupt or foreign data).
    #[error("the stored device identity is invalid")]
    Invalid,
    /// The keystore key does not open the keystore file: the wrong key, or the file was
    /// changed or cut short.
    #[error(
        "the keystore key does not open the keystore file (wrong key, or the file was changed)"
    )]
    WrongKey,
    /// The keystore key file holds no valid key (neither 32 raw bytes, 64 hex digits nor the
    /// 24 words). The contents never appear here.
    #[error("the keystore key file holds no valid key: {0}")]
    BadKey(CryptoError),
    /// The store itself failed (keyring locked, file unreadable, lock poisoned).
    #[error("the secret store failed: {0}")]
    Store(String),
}

/// Keeps [`DeviceSecrets`] between uses.
///
/// `load` returns a fresh copy each time (rebuilt from the stored bytes), because the key
/// types are not `Clone` on purpose: every holder of a key owns its own copy and wipes it
/// on drop.
pub trait SecretStore: Send + Sync {
    /// The stored secrets, or `None` if this device has not signed up or paired yet.
    ///
    /// # Errors
    ///
    /// [`SecretError`] if the store fails or holds invalid data.
    fn load(&self) -> Result<Option<DeviceSecrets>, SecretError>;

    /// Stores the secrets, replacing any earlier ones.
    ///
    /// # Errors
    ///
    /// [`SecretError::Store`] if the store fails; the earlier secrets are kept then.
    fn save(&self, secrets: &DeviceSecrets) -> Result<(), SecretError>;

    /// Forgets the secrets (device removed from the account).
    ///
    /// # Errors
    ///
    /// [`SecretError::Store`] if the store fails.
    fn clear(&self) -> Result<(), SecretError>;
}

struct Stored {
    account: AccountId,
    identity: Zeroizing<[u8; DEVICE_IDENTITY_LEN]>,
}

/// Secrets in memory only, gone when the daemon stops. For tests.
#[derive(Default)]
pub struct MemoryStore {
    stored: Mutex<Option<Stored>>,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let present = self.stored.lock().is_ok_and(|stored| stored.is_some());
        f.debug_struct("MemoryStore")
            .field("present", &present)
            .finish_non_exhaustive()
    }
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn locked(&self) -> Result<std::sync::MutexGuard<'_, Option<Stored>>, SecretError> {
        self.stored
            .lock()
            .map_err(|_| SecretError::Store("memory store lock poisoned".to_owned()))
    }
}

impl SecretStore for MemoryStore {
    fn load(&self) -> Result<Option<DeviceSecrets>, SecretError> {
        let stored = self.locked()?;
        let Some(stored) = stored.as_ref() else {
            return Ok(None);
        };
        let identity = DeviceIdentity::from_keystore_bytes(&stored.identity)
            .map_err(|_| SecretError::Invalid)?;
        Ok(Some(DeviceSecrets {
            account: stored.account,
            identity,
        }))
    }

    fn save(&self, secrets: &DeviceSecrets) -> Result<(), SecretError> {
        let identity = secrets.identity.to_keystore_bytes();
        *self.locked()? = Some(Stored {
            account: secrets.account,
            identity,
        });
        Ok(())
    }

    fn clear(&self) -> Result<(), SecretError> {
        *self.locked()? = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    use super::*;

    fn secrets(seed: u8) -> DeviceSecrets {
        DeviceSecrets {
            account: AccountId::from_bytes([seed; 16]),
            identity: DeviceIdentity::generate(&mut ChaCha20Rng::from_seed([seed; 32])),
        }
    }

    #[test]
    fn empty_store_loads_nothing() {
        assert!(MemoryStore::new().load().unwrap().is_none());
    }

    #[test]
    fn saved_secrets_load_back_as_the_same_device() {
        let store = MemoryStore::new();
        let original = secrets(1);
        store.save(&original).unwrap();
        for _ in 0..2 {
            let loaded = store.load().unwrap().unwrap();
            assert_eq!(loaded.account, original.account);
            assert_eq!(
                loaded.identity.verifying_key(),
                original.identity.verifying_key()
            );
            assert_eq!(
                loaded.identity.kem_public_key(),
                original.identity.kem_public_key()
            );
        }
    }

    #[test]
    fn save_replaces_and_clear_forgets() {
        let store = MemoryStore::new();
        store.save(&secrets(1)).unwrap();
        let second = secrets(2);
        store.save(&second).unwrap();
        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded.account, second.account);
        assert_eq!(
            loaded.identity.verifying_key(),
            second.identity.verifying_key()
        );
        store.clear().unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn debug_shows_no_key_material() {
        let store = MemoryStore::new();
        assert_eq!(format!("{store:?}"), "MemoryStore { present: false, .. }");
        store.save(&secrets(3)).unwrap();
        assert_eq!(format!("{store:?}"), "MemoryStore { present: true, .. }");
    }
}
