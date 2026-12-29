//! Where the daemon keeps this device's secrets (docs/client.md, "Keys").
//!
//! Only the device identity and the account it belongs to are stored here. Everything
//! else comes from the server and is unwrapped on use: the account key from the envelope
//! sent to this device's KEM key, the collection keys from their envelopes under the
//! account key. So a store holds one small record, and losing it means pairing again, not
//! losing data.
//!
//! [`SecretStore`] is the seam (DR-116):
//! - [`FileStore`]: headless servers. A keystore file sealed under a generated 256-bit
//!   keystore key (crypto's `keystore` module), the key read from a key file
//!   (`OXIDRIVE_KEYSTORE_KEY_FILE`). No passphrase.
//! - the OS keyring for desktops (DR-116 part 3).
//! - [`MemoryStore`]: tests; a device stored there lasts one daemon run.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use oxisoft_drive_crypto::keys::{DEVICE_IDENTITY_LEN, DeviceIdentity};
use oxisoft_drive_crypto::keystore::KeystoreKey;
use oxisoft_drive_crypto::{CryptoError, CryptoRng};
use oxisoft_drive_proto::AccountId;
use rand_core::UnwrapErr;
use zeroize::Zeroizing;

/// The environment variable naming the keystore key file of a headless device.
pub const KEY_FILE_VAR: &str = "OXIDRIVE_KEYSTORE_KEY_FILE";
/// The keystore file's name inside the daemon's data directory.
pub const KEYSTORE_FILE: &str = "keystore";

/// The OS CSPRNG.
pub type OsRng = UnwrapErr<getrandom::SysRng>;

/// The OS CSPRNG, ready to use.
#[must_use]
pub const fn os_rng() -> OsRng {
    UnwrapErr(getrandom::SysRng)
}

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

/// Length of a [`FileStore`] payload: the account id, then the device identity.
const PAYLOAD_LEN: usize = 16 + DEVICE_IDENTITY_LEN;

fn encode_payload(secrets: &DeviceSecrets) -> Zeroizing<Vec<u8>> {
    let mut payload = Zeroizing::new(Vec::with_capacity(PAYLOAD_LEN));
    payload.extend_from_slice(secrets.account.as_bytes());
    payload.extend_from_slice(&*secrets.identity.to_keystore_bytes());
    payload
}

fn decode_payload(payload: &[u8]) -> Result<DeviceSecrets, SecretError> {
    let (account, identity) = payload
        .split_first_chunk::<16>()
        .ok_or(SecretError::Invalid)?;
    let identity: &[u8; DEVICE_IDENTITY_LEN] =
        identity.try_into().map_err(|_| SecretError::Invalid)?;
    Ok(DeviceSecrets {
        account: AccountId::from_bytes(*account),
        identity: DeviceIdentity::from_keystore_bytes(identity)
            .map_err(|_| SecretError::Invalid)?,
    })
}

/// Secrets in a keystore file sealed under the keystore key (headless servers).
///
/// The file is crypto's keystore format v1 (`OXKS`, version, XChaCha20-Poly1305); its
/// payload is the account id (16 bytes) followed by the device identity
/// ([`DEVICE_IDENTITY_LEN`] bytes). Writes are atomic (a temporary file in the same
/// directory, synced, renamed over) and the file is readable only by this user.
pub struct FileStore {
    path: PathBuf,
    key: KeystoreKey,
}

impl std::fmt::Debug for FileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl FileStore {
    /// A store at `path` sealed under `key`. Touches nothing until used.
    #[must_use]
    pub const fn new(path: PathBuf, key: KeystoreKey) -> Self {
        Self { path, key }
    }

    /// A store at `path` whose key is read from `key_file` (raw, hex, or the 24 words).
    ///
    /// # Errors
    ///
    /// [`SecretError::Store`] if the key file can't be read, [`SecretError::BadKey`] if it
    /// holds no valid key.
    pub fn with_key_file(path: PathBuf, key_file: &Path) -> Result<Self, SecretError> {
        let contents = Zeroizing::new(std::fs::read(key_file).map_err(|error| {
            SecretError::Store(format!(
                "can't read the keystore key file {}: {error}",
                key_file.display()
            ))
        })?);
        let key = KeystoreKey::from_key_file(&contents).map_err(SecretError::BadKey)?;
        Ok(Self::new(path, key))
    }

    /// Where the keystore file lives.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// As [`SecretStore::save`], with the nonce drawn from `rng` (tests pass a seeded one).
    ///
    /// # Errors
    ///
    /// [`SecretError::Store`] if the file can't be written; the earlier file is kept then.
    pub fn save_with<R: CryptoRng>(
        &self,
        rng: &mut R,
        secrets: &DeviceSecrets,
    ) -> Result<(), SecretError> {
        let file = self
            .key
            .seal(rng, &encode_payload(secrets))
            .map_err(|error| SecretError::Store(error.to_string()))?;
        let io = |error: std::io::Error| {
            SecretError::Store(format!(
                "can't write the keystore file {}: {error}",
                self.path.display()
            ))
        };
        let dir = self
            .path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        crate::config::create_private_dir(dir).map_err(io)?;
        // NamedTempFile creates the file 0600 on Unix, before any byte is written.
        let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(io)?;
        temp.write_all(&file).map_err(io)?;
        temp.as_file().sync_all().map_err(io)?;
        temp.persist(&self.path).map_err(|error| io(error.error))?;
        Ok(())
    }
}

impl SecretStore for FileStore {
    fn load(&self) -> Result<Option<DeviceSecrets>, SecretError> {
        let file = match std::fs::read(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(SecretError::Store(format!(
                    "can't read the keystore file {}: {error}",
                    self.path.display()
                )));
            }
        };
        let payload = self.key.open(&file).map_err(|error| match error {
            CryptoError::Decrypt => SecretError::WrongKey,
            _ => SecretError::Invalid,
        })?;
        decode_payload(&payload).map(Some)
    }

    fn save(&self, secrets: &DeviceSecrets) -> Result<(), SecretError> {
        self.save_with(&mut os_rng(), secrets)
    }

    fn clear(&self) -> Result<(), SecretError> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(SecretError::Store(format!(
                "can't remove the keystore file {}: {error}",
                self.path.display()
            ))),
        }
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

    fn key(seed: u8) -> KeystoreKey {
        KeystoreKey::generate(&mut ChaCha20Rng::from_seed([seed; 32]))
    }

    fn assert_same(loaded: &DeviceSecrets, original: &DeviceSecrets) {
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

    #[test]
    fn file_store_round_trips_replaces_and_clears() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join(KEYSTORE_FILE);
        let store = FileStore::new(path.clone(), key(1));
        assert!(store.load().unwrap().is_none());
        store.clear().unwrap();
        let first = secrets(1);
        store.save(&first).unwrap();
        assert_same(&store.load().unwrap().unwrap(), &first);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..5], b"OXKS\x01");
        assert_eq!(
            bytes.len(),
            PAYLOAD_LEN + oxisoft_drive_crypto::keystore::OVERHEAD
        );
        let second = secrets(2);
        store.save(&second).unwrap();
        assert_same(&store.load().unwrap().unwrap(), &second);
        // A new store with the same key (a daemon restart) finds the device.
        assert_same(
            &FileStore::new(path.clone(), key(1))
                .load()
                .unwrap()
                .unwrap(),
            &second,
        );
        store.clear().unwrap();
        assert!(!path.exists());
        assert!(store.load().unwrap().is_none());
        // Only the keystore file was left in the directory: no temporary files.
        store.save(&first).unwrap();
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(KEYSTORE_FILE)]);
    }

    #[cfg(unix)]
    #[test]
    fn file_store_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new").join(KEYSTORE_FILE);
        FileStore::new(path.clone(), key(1))
            .save(&secrets(1))
            .unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    #[test]
    fn file_store_refuses_a_wrong_key_and_damage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        let store = FileStore::new(path.clone(), key(1));
        store
            .save_with(&mut ChaCha20Rng::from_seed([9; 32]), &secrets(1))
            .unwrap();
        assert!(matches!(
            FileStore::new(path.clone(), key(2)).load(),
            Err(SecretError::WrongKey)
        ));
        let good = std::fs::read(&path).unwrap();
        let mut tampered = good.clone();
        *tampered.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &tampered).unwrap();
        assert!(matches!(store.load(), Err(SecretError::WrongKey)));
        std::fs::write(&path, &good[..good.len() - 1]).unwrap();
        assert!(matches!(store.load(), Err(SecretError::WrongKey)));
        std::fs::write(&path, &good[..3]).unwrap();
        assert!(matches!(store.load(), Err(SecretError::Invalid)));
        std::fs::write(&path, b"not a keystore file").unwrap();
        assert!(matches!(store.load(), Err(SecretError::Invalid)));
    }

    #[test]
    fn file_store_refuses_a_payload_of_the_wrong_shape() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        let key = key(1);
        let mut rng = ChaCha20Rng::from_seed([5; 32]);
        for len in [0, 15, 16, PAYLOAD_LEN - 1, PAYLOAD_LEN + 1] {
            std::fs::write(&path, key.seal(&mut rng, &vec![0; len]).unwrap()).unwrap();
            let store = FileStore::new(path.clone(), self::key(1));
            assert!(
                matches!(store.load(), Err(SecretError::Invalid)),
                "len {len}"
            );
        }
    }

    #[test]
    fn file_store_reads_its_key_from_a_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        FileStore::new(path.clone(), key(3))
            .save(&secrets(4))
            .unwrap();
        let key_file = dir.path().join("key");
        std::fs::write(&key_file, format!("{}\n", *key(3).to_words().unwrap())).unwrap();
        let store = FileStore::with_key_file(path.clone(), &key_file).unwrap();
        assert_same(&store.load().unwrap().unwrap(), &secrets(4));
        std::fs::write(&key_file, "not the words").unwrap();
        assert!(matches!(
            FileStore::with_key_file(path.clone(), &key_file),
            Err(SecretError::BadKey(_))
        ));
        let missing = dir.path().join("missing");
        let err = FileStore::with_key_file(path, &missing).unwrap_err();
        assert!(matches!(err, SecretError::Store(_)));
        assert!(err.to_string().contains("missing"));
    }

    #[test]
    fn file_store_debug_shows_the_path_only() {
        let store = FileStore::new(PathBuf::from("/k/keystore"), key(1));
        assert_eq!(
            format!("{store:?}"),
            "FileStore { path: \"/k/keystore\", .. }"
        );
        assert_eq!(store.path(), Path::new("/k/keystore"));
    }
}
