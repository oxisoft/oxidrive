//! This device's account lifecycle behind the bridge (DR-125 stage 3): sign up, pair,
//! approve, unlock and lock over [`crate::account`] and a [`SecretStore`].
//!
//! [`Device`] is what both front ends hold: the mobile app in process, the daemon behind its
//! IPC. It keeps the pending pairing and the unlocked state in memory; the only thing that
//! outlives it is what the [`SecretStore`] keeps. Every error leaves as a [`DriveError`],
//! built from static reasons so no name, path or key reaches a log.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use oxisoft_drive_client::http::{Api, ApiError, Trust};
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_proto::PairingCode;
use oxisoft_drive_proto::api::ErrorCode;

use crate::account::{
    AccountError, ApproveRequest, PendingPairing, SignupRequest, approve_pairing, finish_pairing,
    request_pairing, signup,
};
use crate::secrets::{SecretError, SecretStore};
use crate::{AccountState, DriveError, RecoveryPhrase, Server};

/// How long one [`Device::pair_finish`] call waits for the approval, in seconds.
pub const PAIR_WAIT_S: u64 = 30;

/// A pairing code as the user carries it: its bytes in lowercase hex (shown as a QR code).
#[must_use]
pub fn encode_pairing_code(code: &PairingCode) -> String {
    use std::fmt::Write as _;
    code.to_bytes().iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Reads a pairing code typed or scanned by the user; `None` if it is not one.
#[must_use]
pub fn decode_pairing_code(text: &str) -> Option<PairingCode> {
    let text = text.trim().as_bytes();
    if text.is_empty() || text.len() % 2 != 0 {
        return None;
    }
    let digit = |d: u8| char::from(d).to_digit(16);
    let bytes = text
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[high, low]| u8::try_from(digit(*high)? * 16 + digit(*low)?).ok())
        .collect::<Option<Vec<u8>>>()?;
    PairingCode::from_bytes(&bytes).ok()
}

/// The API of `server`, pinned if it has a pin.
///
/// # Errors
///
/// [`DriveError::Refused`] for a malformed pin, [`DriveError::Transport`] if TLS cannot be set
/// up.
pub fn connect(server: &Server) -> Result<Api, DriveError> {
    let trust = match &server.pin {
        Some(pin) => Trust::pinned_from_hex(pin).map_err(|_| {
            DriveError::Refused("the certificate pin is not 64 hex digits".to_owned())
        })?,
        None => Trust::System,
    };
    Api::new(&server.origin, trust)
        .map_err(|_| DriveError::Transport("the TLS setup failed".to_owned()))
}

#[derive(Default)]
struct State {
    server: Option<Server>,
    pending: Option<(Server, PendingPairing)>,
    unlocked: bool,
}

/// This device: its account state and the account operations of [`crate::Drive`].
///
/// `rng` gives a fresh CSPRNG per operation (the OS one in production); `device_name` is
/// sealed into this device's certificate at sign-up and used as the default name of the
/// devices it approves.
pub struct Device<F> {
    store: Arc<dyn SecretStore>,
    rng: F,
    name: String,
    now_ms: fn() -> u64,
    state: Mutex<State>,
}

impl<F> std::fmt::Debug for Device<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device").finish_non_exhaustive()
    }
}

fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

impl<F, R> Device<F>
where
    F: Fn() -> R,
    R: CryptoRng,
{
    /// A device over `store`. `server` is the server remembered from an earlier run (the
    /// daemon's config; `None` on a fresh install). Starts locked.
    pub fn new(
        store: Arc<dyn SecretStore>,
        server: Option<Server>,
        device_name: String,
        rng: F,
    ) -> Self {
        Self {
            store,
            rng,
            name: device_name,
            now_ms: wall_clock_ms,
            state: Mutex::new(State {
                server,
                ..State::default()
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // The state holds no invariant a panic could break halfway: keep going.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The server this device talks to, once signed up or paired.
    #[must_use]
    pub fn server(&self) -> Option<Server> {
        self.state().server.clone()
    }

    /// Where this device stands with its account.
    ///
    /// # Errors
    ///
    /// [`DriveError::Keys`] if the secret store fails.
    pub fn account_state(&self) -> Result<AccountState, DriveError> {
        let state = self.state();
        if state.pending.is_some() {
            return Ok(AccountState::Pairing);
        }
        if !has_secrets(self.store.as_ref())? {
            return Ok(AccountState::SignedOut);
        }
        Ok(if state.unlocked {
            AccountState::Unlocked
        } else {
            AccountState::Locked
        })
    }

    /// Creates an account on `server` from `invite`; this device is its first member and
    /// stays unlocked.
    ///
    /// # Errors
    ///
    /// As [`crate::Drive::sign_up`].
    pub async fn sign_up(
        &self,
        server: Server,
        invite: String,
    ) -> Result<RecoveryPhrase, DriveError> {
        let api = connect(&server)?;
        let mut rng = (self.rng)();
        let done = signup(
            &mut rng,
            &api,
            self.store.as_ref(),
            SignupRequest {
                invite: &invite,
                device_name: &self.name,
                now_ms: (self.now_ms)(),
            },
        )
        .await
        .map_err(account_error)?;
        let mut state = self.state();
        state.server = Some(server);
        state.pending = None;
        state.unlocked = true;
        Ok(RecoveryPhrase::new(done.recovery_words))
    }

    /// Starts pairing this device into an existing account on `server`; the answer is the
    /// code to approve on a signed-in device. A new request replaces a pending one.
    ///
    /// # Errors
    ///
    /// As [`crate::Drive::pair_request`].
    pub async fn pair_request(&self, server: Server) -> Result<String, DriveError> {
        let api = connect(&server)?;
        let mut rng = (self.rng)();
        let pending = request_pairing(&mut rng, &api, self.store.as_ref())
            .await
            .map_err(account_error)?;
        let code = encode_pairing_code(pending.code());
        self.state().pending = Some((server, pending));
        Ok(code)
    }

    /// Waits up to [`PAIR_WAIT_S`] for the approval of the pending pairing. `Ok(false)`
    /// while it still waits (ask again); `Ok(true)` once this device joined (unlocked).
    ///
    /// # Errors
    ///
    /// As [`crate::Drive::pair_finish`]; an expired or refused pairing is dropped.
    pub async fn pair_finish_within(&self, wait_s: u64) -> Result<bool, DriveError> {
        let (server, pending) = self.state().pending.take().ok_or(DriveError::NotPairing)?;
        let api = connect(&server)?;
        match finish_pairing(&api, self.store.as_ref(), pending, wait_s).await {
            Ok(Ok(_account)) => {
                let mut state = self.state();
                state.server = Some(server);
                state.unlocked = true;
                Ok(true)
            }
            Ok(Err(still)) => {
                self.state().pending = Some((server, still));
                Ok(false)
            }
            Err(failure) => Err(account_error(failure)),
        }
    }

    /// Waits until the pending pairing is approved (asking again every [`PAIR_WAIT_S`]).
    ///
    /// # Errors
    ///
    /// As [`crate::Drive::pair_finish`].
    pub async fn pair_finish(&self) -> Result<(), DriveError> {
        while !self.pair_finish_within(PAIR_WAIT_S).await? {}
        Ok(())
    }

    /// Approves another device's pairing code from this unlocked device.
    ///
    /// # Errors
    ///
    /// As [`crate::Drive::approve`].
    pub async fn approve(&self, code: String, name: Option<String>) -> Result<(), DriveError> {
        let server = {
            let state = self.state();
            if !state.unlocked {
                return Err(if has_secrets(self.store.as_ref())? {
                    DriveError::Locked
                } else {
                    DriveError::NotSignedIn
                });
            }
            state.server.clone().ok_or(DriveError::NotSignedIn)?
        };
        let code = decode_pairing_code(&code)
            .ok_or_else(|| DriveError::Refused("this is not a pairing code".to_owned()))?;
        let api = connect(&server)?;
        let mut rng = (self.rng)();
        approve_pairing(
            &mut rng,
            &api,
            self.store.as_ref(),
            ApproveRequest {
                code: &code,
                device_name: name.as_deref().unwrap_or(NEW_DEVICE_NAME),
                now_ms: (self.now_ms)(),
            },
        )
        .await
        .map_err(account_error)?;
        Ok(())
    }

    /// Opens this device's keys: checks the store holds a valid identity.
    ///
    /// # Errors
    ///
    /// [`DriveError::NotSignedIn`] or [`DriveError::Keys`].
    pub fn unlock(&self) -> Result<(), DriveError> {
        // Loading rebuilds the identity from the stored bytes: a damaged store fails here.
        let secrets = self.store.load().map_err(|error| store_error(&error))?;
        if secrets.is_none() {
            return Err(DriveError::NotSignedIn);
        }
        self.state().unlocked = true;
        Ok(())
    }

    /// Closes the keys again.
    pub fn lock(&self) {
        self.state().unlocked = false;
    }
}

/// The name a newly approved device gets when the user gives none.
pub const NEW_DEVICE_NAME: &str = "paired device";

fn has_secrets(store: &dyn SecretStore) -> Result<bool, DriveError> {
    Ok(store.load().map_err(|error| store_error(&error))?.is_some())
}

fn store_error(error: &SecretError) -> DriveError {
    DriveError::Keys(
        match error {
            SecretError::Invalid => "the stored device identity is invalid",
            SecretError::WrongKey => "the keystore key does not open the keystore",
            SecretError::BadKey(_) => "the keystore key file holds no valid key",
            SecretError::Store(_) => "the secret store failed",
        }
        .to_owned(),
    )
}

fn api_error(error: &ApiError) -> DriveError {
    let refused = |reason: &str| DriveError::Refused(reason.to_owned());
    match error {
        ApiError::Server { code, .. } => match code {
            ErrorCode::QuotaExceeded | ErrorCode::StorageFull => DriveError::Full,
            ErrorCode::NotFound => DriveError::NotFound,
            ErrorCode::BadRequest => refused("bad request"),
            ErrorCode::Unauthorized => refused("not signed in on the server"),
            ErrorCode::Forbidden => refused("forbidden"),
            ErrorCode::Conflict => refused("conflict"),
            ErrorCode::TooLarge => refused("too large"),
            ErrorCode::RateLimited => refused("rate limited, try again later"),
            ErrorCode::Unsupported => refused("unsupported by this server"),
            ErrorCode::KeyEpochMoved => refused("the folder keys changed, try again"),
            ErrorCode::Internal => DriveError::Transport("server error".to_owned()),
        },
        ApiError::Network(_) => DriveError::Transport("network".to_owned()),
        ApiError::Tls(_) => DriveError::Transport("TLS".to_owned()),
        ApiError::Decode(_) => DriveError::Transport("unexpected answer".to_owned()),
    }
}

fn account_error(error: AccountError) -> DriveError {
    let refused = |reason: &str| DriveError::Refused(reason.to_owned());
    match error {
        AccountError::AlreadySignedIn => DriveError::AlreadySignedIn,
        AccountError::NotSignedIn => DriveError::NotSignedIn,
        AccountError::Server(error) => api_error(&error),
        AccountError::Store(error) => store_error(&error),
        AccountError::Expired => refused("the pairing expired or was already approved"),
        AccountError::WrongServer => refused("the pairing code is for another server"),
        AccountError::Mismatch => refused("the server confirmed a different account"),
        AccountError::Pairing(_) => refused("the pairing check failed"),
        AccountError::Devices(_) => refused("the server's device list failed its check"),
        AccountError::Keys(_) => DriveError::Keys("the account keys do not open".to_owned()),
        AccountError::Build(_) | AccountError::Words(_) => {
            DriveError::Keys("the account could not be built".to_owned())
        }
        AccountError::Collection(_) => refused("a collection failed its check"),
        AccountError::NoSuchCollection(_) | AccountError::CollectionGone => DriveError::NotFound,
        AccountError::AmbiguousCollection(_) => refused("more than one collection has that name"),
        AccountError::NameTaken(_) => refused("a collection with that name exists already"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use oxisoft_drive_server::Settings;
    use oxisoft_drive_testkit::ServiceServer;
    use oxisoft_drive_testkit::http_server::{prepare, start, stop};
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    use super::*;
    use crate::secrets::MemoryStore;

    const DAY_MS: u64 = 24 * 60 * 60 * 1000;

    fn device(seed: u64) -> Device<impl Fn() -> ChaCha20Rng> {
        let next = AtomicU64::new(seed);
        Device::new(
            Arc::new(MemoryStore::new()),
            None,
            "laptop".to_owned(),
            move || ChaCha20Rng::seed_from_u64(next.fetch_add(1, Ordering::Relaxed)),
        )
    }

    #[test]
    fn sign_up_pair_approve_lock_and_unlock() {
        let prepared = prepare(1, None, "");
        let invite = {
            let admin = ServiceServer::sqlite_at(
                &prepared.dir.path().join("data"),
                None,
                Settings::default(),
            )
            .unwrap();
            admin
                .run(admin.service().create_invite(DAY_MS, ""))
                .unwrap()
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let handle = start(&prepared).await;
            let server = Server {
                origin: prepared.origin.clone(),
                pin: None,
            };
            let laptop = device(1_000);
            let phone = device(2_000);
            assert_eq!(laptop.account_state(), Ok(AccountState::SignedOut));
            assert_eq!(laptop.unlock(), Err(DriveError::NotSignedIn));
            assert_eq!(
                laptop.approve("00".to_owned(), None).await,
                Err(DriveError::NotSignedIn)
            );

            let phrase = laptop
                .sign_up(server.clone(), invite.clone())
                .await
                .unwrap();
            assert_eq!(phrase.word_count(), 24);
            assert_eq!(laptop.account_state(), Ok(AccountState::Unlocked));
            assert_eq!(laptop.server(), Some(server.clone()));
            assert_eq!(
                laptop.sign_up(server.clone(), invite.clone()).await.err(),
                Some(DriveError::AlreadySignedIn)
            );

            // Pairing: the phone shows a code, the laptop approves it, the phone joins.
            assert_eq!(phone.pair_finish().await, Err(DriveError::NotPairing));
            let code = phone.pair_request(server.clone()).await.unwrap();
            assert_eq!(phone.account_state(), Ok(AccountState::Pairing));
            assert_eq!(phone.pair_finish_within(0).await, Ok(false));
            assert_eq!(phone.account_state(), Ok(AccountState::Pairing));

            // A locked laptop approves nothing; garbage is not a code.
            laptop.lock();
            assert_eq!(laptop.account_state(), Ok(AccountState::Locked));
            assert_eq!(
                laptop.approve(code.clone(), None).await,
                Err(DriveError::Locked)
            );
            laptop.unlock().unwrap();
            assert!(matches!(
                laptop.approve("zz".to_owned(), None).await,
                Err(DriveError::Refused(_))
            ));
            laptop
                .approve(code.clone(), Some("phone".to_owned()))
                .await
                .unwrap();
            phone.pair_finish().await.unwrap();
            assert_eq!(phone.account_state(), Ok(AccountState::Unlocked));
            assert_eq!(phone.server(), Some(server.clone()));

            // The same code twice: refused, with a reason that names nothing.
            let again = laptop.approve(code, None).await;
            assert!(matches!(again, Err(DriveError::Refused(_))), "{again:?}");
            stop(handle).await;
        });
    }

    #[test]
    fn pairing_codes_round_trip_as_hex() {
        assert!(decode_pairing_code("").is_none());
        assert!(decode_pairing_code("abc").is_none());
        assert!(decode_pairing_code("zz").is_none());
        assert!(decode_pairing_code("00").is_none());
    }

    #[test]
    fn a_bad_pin_is_refused_before_any_request() {
        let pinned = Server {
            origin: "https://example.invalid".to_owned(),
            pin: Some("not hex".to_owned()),
        };
        assert!(matches!(connect(&pinned), Err(DriveError::Refused(_))));
    }

    #[test]
    fn errors_name_no_collection() {
        let error = account_error(AccountError::NoSuchCollection("Tax 2026".to_owned()));
        assert_eq!(error, DriveError::NotFound);
        let error = account_error(AccountError::NameTaken("Tax 2026".to_owned()));
        assert!(!error.to_string().contains("Tax"), "{error}");
        let error = store_error(&SecretError::Store("/home/me/.keystore".to_owned()));
        assert!(!error.to_string().contains("home"), "{error}");
    }
}
