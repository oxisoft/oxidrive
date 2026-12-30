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

/// Makes a new keystore key and writes it to `key_file` as the 24 words (one line),
/// readable only by this user. Returns the words, for showing to the admin once.
///
/// An existing key file is kept unless `replace` is set: a keystore sealed under the old
/// key can't be opened without it.
///
/// # Errors
///
/// [`SecretError::Store`] if the file exists (and `replace` is not set) or can't be
/// written.
pub fn init_key_file<R: CryptoRng>(
    rng: &mut R,
    key_file: &Path,
    replace: bool,
) -> Result<Zeroizing<String>, SecretError> {
    let words = KeystoreKey::generate(rng)
        .to_words()
        .map_err(|error| SecretError::Store(error.to_string()))?;
    let io = |error: std::io::Error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            SecretError::Store(format!(
                "the keystore key file {} already exists; it may seal this device's \
                 keystore, so it is kept (pass --replace to overwrite it)",
                key_file.display()
            ))
        } else {
            SecretError::Store(format!(
                "can't write the keystore key file {}: {error}",
                key_file.display()
            ))
        }
    };
    write_private(key_file, &[words.as_bytes(), b"\n"], replace).map_err(io)?;
    Ok(words)
}

/// Writes `parts` to `path` atomically (a temporary file in the same directory, synced,
/// renamed over), creating the directory 0700. `NamedTempFile` makes the file 0600 on Unix
/// before any byte is written. Without `replace` an existing file is kept
/// (`AlreadyExists`).
fn write_private(path: &Path, parts: &[&[u8]], replace: bool) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::config::create_private_dir(dir)?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    for part in parts {
        temp.write_all(part)?;
    }
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path).map_err(|error| error.error)?;
    } else {
        temp.persist_noclobber(path).map_err(|error| error.error)?;
    }
    Ok(())
}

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
        write_private(&self.path, &[&file], true).map_err(io)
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

/// Secrets in an OS keyring entry (desktops): Secret Service on Linux and FreeBSD, the
/// Keychain on macOS, the Credential Manager on Windows. One entry per server, service
/// [`KEYRING_SERVICE`], user = the server's origin; the value is the same 80-byte record
/// the keystore file holds (account id, then device identity). Nothing on disk.
///
/// The calls block (a D-Bus round trip on Linux): async callers run them on a blocking
/// thread.
pub struct KeyringStore {
    entry: keyring_core::Entry,
}

/// The keyring service name of every oxidrive entry.
pub const KEYRING_SERVICE: &str = "io.oxisoft.oxidrive";

impl std::fmt::Debug for KeyringStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringStore").finish_non_exhaustive()
    }
}

fn keyring_error(error: keyring_core::Error) -> SecretError {
    match error {
        keyring_core::Error::BadEncoding(_) | keyring_core::Error::BadDataFormat(..) => {
            SecretError::Invalid
        }
        // Display of these variants names the store and the reason, never the secret.
        other => SecretError::Store(format!("OS keyring: {other}")),
    }
}

impl KeyringStore {
    /// The entry for `origin` in `store` (from [`os_keyring`], or a mock in tests).
    ///
    /// # Errors
    ///
    /// [`SecretError::Store`] if the keyring refuses the entry's name.
    pub fn new(
        store: &std::sync::Arc<keyring_core::CredentialStore>,
        origin: &str,
    ) -> Result<Self, SecretError> {
        let entry = keyring_core::Entry::new_in_store(store, KEYRING_SERVICE, origin)
            .map_err(keyring_error)?;
        Ok(Self { entry })
    }
}

impl SecretStore for KeyringStore {
    fn load(&self) -> Result<Option<DeviceSecrets>, SecretError> {
        match self.entry.get_secret() {
            Ok(secret) => {
                let secret = Zeroizing::new(secret);
                decode_payload(&secret).map(Some)
            }
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(error) => Err(keyring_error(error)),
        }
    }

    fn save(&self, secrets: &DeviceSecrets) -> Result<(), SecretError> {
        self.entry
            .set_secret(&encode_payload(secrets))
            .map_err(keyring_error)
    }

    fn clear(&self) -> Result<(), SecretError> {
        match self.entry.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(error) => Err(keyring_error(error)),
        }
    }
}

/// This platform's OS keyring.
///
/// # Errors
///
/// [`SecretError::Store`] if there is none or it can't be reached (no Secret Service on a
/// headless Linux box: use [`FileStore`] there).
pub fn os_keyring() -> Result<std::sync::Arc<keyring_core::CredentialStore>, SecretError> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    let store = zbus_secret_service_keyring_store::Store::new()
        .map(|store| store as std::sync::Arc<keyring_core::CredentialStore>);
    #[cfg(target_os = "macos")]
    let store = apple_native_keyring_store::keychain::Store::new()
        .map(|store| store as std::sync::Arc<keyring_core::CredentialStore>);
    #[cfg(windows)]
    let store = windows_native_keyring_store::Store::new()
        .map(|store| store as std::sync::Arc<keyring_core::CredentialStore>);
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "macos",
        windows
    )))]
    let store: keyring_core::Result<std::sync::Arc<keyring_core::CredentialStore>> = Err(
        keyring_core::Error::NotSupportedByStore("no OS keyring on this platform".to_owned()),
    );
    store.map_err(keyring_error)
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
    fn file_store_reports_a_keystore_path_it_cannot_read_or_remove() {
        // Only a missing file means "no device yet"; any other I/O error (here the path is a
        // directory) must surface instead of looking like an empty keystore.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEYSTORE_FILE);
        std::fs::create_dir(&path).unwrap();
        let store = FileStore::new(path.clone(), key(1));
        assert!(matches!(store.load(), Err(SecretError::Store(_))));
        assert!(matches!(store.clear(), Err(SecretError::Store(_))));
        assert!(path.is_dir());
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
    fn init_key_file_writes_words_that_open_a_store_and_keeps_an_old_key() {
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("etc").join("key");
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        let words = init_key_file(&mut rng, &key_file, false).unwrap();
        assert_eq!(words.split(' ').count(), 24);
        assert_eq!(
            std::fs::read_to_string(&key_file).unwrap(),
            format!("{}\n", *words)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&key_file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let path = dir.path().join(KEYSTORE_FILE);
        FileStore::with_key_file(path.clone(), &key_file)
            .unwrap()
            .save(&secrets(5))
            .unwrap();
        // A second init without --replace keeps the key that seals the keystore.
        let err = init_key_file(&mut rng, &key_file, false).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert!(err.to_string().contains("--replace"), "{err}");
        let store = FileStore::with_key_file(path.clone(), &key_file).unwrap();
        assert_same(&store.load().unwrap().unwrap(), &secrets(5));
        // With replace a new key is written, and it no longer opens the old keystore.
        let new_words = init_key_file(&mut rng, &key_file, true).unwrap();
        assert_ne!(*new_words, *words);
        let store = FileStore::with_key_file(path, &key_file).unwrap();
        assert!(matches!(store.load(), Err(SecretError::WrongKey)));
        let names: Vec<_> = std::fs::read_dir(key_file.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from("key")]);
    }

    #[test]
    fn keyring_store_round_trips_per_server_and_clears() {
        let store: std::sync::Arc<keyring_core::CredentialStore> =
            keyring_core::mock::Store::new().unwrap();
        let one = KeyringStore::new(&store, "https://one.example").unwrap();
        let two = KeyringStore::new(&store, "https://two.example").unwrap();
        assert!(one.load().unwrap().is_none());
        one.clear().unwrap();
        one.save(&secrets(1)).unwrap();
        two.save(&secrets(2)).unwrap();
        assert_same(&one.load().unwrap().unwrap(), &secrets(1));
        assert_same(&two.load().unwrap().unwrap(), &secrets(2));
        // A new handle on the same entry (a daemon restart) finds the device.
        let again = KeyringStore::new(&store, "https://one.example").unwrap();
        assert_same(&again.load().unwrap().unwrap(), &secrets(1));
        let raw = keyring_core::Entry::new_in_store(&store, KEYRING_SERVICE, "https://one.example")
            .unwrap()
            .get_secret()
            .unwrap();
        assert_eq!(raw.len(), PAYLOAD_LEN);
        one.save(&secrets(3)).unwrap();
        assert_same(&again.load().unwrap().unwrap(), &secrets(3));
        one.clear().unwrap();
        assert!(again.load().unwrap().is_none());
        assert_same(&two.load().unwrap().unwrap(), &secrets(2));
        assert_eq!(format!("{one:?}"), "KeyringStore { .. }");
    }

    #[test]
    fn keyring_store_refuses_foreign_values_and_reports_failures() {
        let store: std::sync::Arc<keyring_core::CredentialStore> =
            keyring_core::mock::Store::new().unwrap();
        let origin = "https://d.example";
        let entry = keyring_core::Entry::new_in_store(&store, KEYRING_SERVICE, origin).unwrap();
        let keyring = KeyringStore::new(&store, origin).unwrap();
        for len in [0, 16, PAYLOAD_LEN - 1, PAYLOAD_LEN + 1] {
            entry.set_secret(&vec![0; len]).unwrap();
            assert!(
                matches!(keyring.load(), Err(SecretError::Invalid)),
                "len {len}"
            );
        }
        let mock: &keyring_core::mock::Cred = entry.as_any().downcast_ref().unwrap();
        mock.set_error(keyring_core::Error::NoStorageAccess(
            "locked".to_owned().into(),
        ));
        let err = keyring.load().unwrap_err();
        assert!(matches!(err, SecretError::Store(_)));
        assert!(err.to_string().contains("OS keyring"), "{err}");
        mock.set_error(keyring_core::Error::BadEncoding(vec![1, 2, 3]));
        assert!(matches!(keyring.load(), Err(SecretError::Invalid)));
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
