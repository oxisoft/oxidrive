//! Signing in (server API §2) and keeping a token: renewed before it expires, and once when
//! the server says it is no longer valid. Callers needing a token at the same moment share
//! one sign-in.

use std::future::Future;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use oxisoft_drive_crypto::sign::{SignContext, SigningKey};
use oxisoft_drive_proto::api::{ErrorCode, SessionRequest, WipeAnswer, WipeRequest};
use oxisoft_drive_proto::{DeviceId, auth_message};
use tokio::sync::Mutex;

use super::{Api, ApiError};

/// Renew a token this long before it expires.
const RENEW_BEFORE_MS: u64 = 5 * 60_000;

#[derive(Debug, Clone)]
struct Token {
    value: String,
    expires_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// What a session may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Everything the device may do, signed in with its identity key.
    Full,
    /// Only the photo inbox's write routes, signed in with the device's inbox key (a locked
    /// device, `docs/photo-inbox.md`).
    Inbox,
}

/// A device's session with one server.
pub struct Session {
    api: Api,
    key: Arc<SigningKey>,
    device: DeviceId,
    scope: Scope,
    token: Mutex<Option<Token>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("origin", &self.api.origin())
            .field("device", &self.device)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The session of the device whose signing key is `key`; it signs in when first needed.
    /// The key is shared (`Arc`) with the device's sync engines, never copied.
    #[must_use]
    pub fn new(api: Api, key: impl Into<Arc<SigningKey>>) -> Arc<Self> {
        let key = key.into();
        let device = DeviceId::from_key(&key.verifying_key());
        Arc::new(Self {
            api,
            key,
            device,
            scope: Scope::Full,
            token: Mutex::new(None),
        })
    }

    /// The inbox session of `device`, signing in with its inbox key `inbox_key`: it reaches
    /// the inbox write routes only.
    #[must_use]
    pub fn inbox(api: Api, device: DeviceId, inbox_key: SigningKey) -> Arc<Self> {
        Arc::new(Self {
            api,
            key: Arc::new(inbox_key),
            device,
            scope: Scope::Inbox,
            token: Mutex::new(None),
        })
    }

    /// What the session may do.
    #[must_use]
    pub const fn scope(&self) -> Scope {
        self.scope
    }

    /// The API.
    #[must_use]
    pub const fn api(&self) -> &Api {
        &self.api
    }

    /// The signed-in device.
    #[must_use]
    pub const fn device(&self) -> DeviceId {
        self.device
    }

    /// A valid token, signing in if there is none or it expires soon.
    ///
    /// # Errors
    ///
    /// [`ApiError`] if signing in fails.
    pub async fn token(&self) -> Result<String, ApiError> {
        let mut held = self.token.lock().await;
        if let Some(token) = held.as_ref()
            && now_ms().saturating_add(RENEW_BEFORE_MS) < token.expires_ms
        {
            return Ok(token.value.clone());
        }
        let challenge = self.api.challenge(self.device).await?;
        let message = auth_message(self.api.origin(), &challenge.nonce, self.device);
        let context = match self.scope {
            Scope::Full => SignContext::AuthChallenge,
            Scope::Inbox => SignContext::InboxAuth,
        };
        let request = SessionRequest {
            device: self.device,
            nonce: challenge.nonce,
            signature: self.key.sign(context, &message),
        };
        let session = match self.scope {
            Scope::Full => self.api.session(&request).await?,
            Scope::Inbox => self.api.inbox_session(&request).await?,
        };
        let value = session.token.clone();
        *held = Some(Token {
            value: session.token,
            expires_ms: session.expires_ms,
        });
        Ok(value)
    }

    /// What the server holds for this device once it can no longer sign in: its wipe, or the
    /// list that revoked it (`docs/device-revoke.md` §2). Answers a fresh sign-in challenge
    /// with the device's identity key; no session is created and the token is untouched.
    ///
    /// The answer is NOT verified here: the caller checks it against the pinned account key
    /// ([`DeviceWipe::verify`](oxisoft_drive_proto::DeviceWipe::verify), or the list's
    /// signature and that it revokes this device) before acting on it, since a server must
    /// not be able to make a device erase itself.
    ///
    /// # Errors
    ///
    /// [`ApiError`]: `Unauthorized` while the account still trusts the device, too. An inbox
    /// session can't ask (its key only reaches the inbox routes): [`ApiError::Decode`].
    pub async fn wipe_status(&self) -> Result<WipeAnswer, ApiError> {
        if self.scope != Scope::Full {
            return Err(ApiError::Decode(
                "only the device identity key may ask for its wipe".into(),
            ));
        }
        let challenge = self.api.challenge(self.device).await?;
        let message = auth_message(self.api.origin(), &challenge.nonce, self.device);
        let request = WipeRequest {
            nonce: challenge.nonce,
            signature: self.key.sign(SignContext::AuthChallenge, &message),
        };
        self.api.fetch_wipe(self.device, &request).await
    }

    /// Forgets the token, so the next call signs in again.
    pub async fn forget_token(&self) {
        *self.token.lock().await = None;
    }

    /// Runs `call` with a token; if the server no longer accepts it, signs in again and
    /// retries once.
    ///
    /// # Errors
    ///
    /// The call's or the sign-in's [`ApiError`].
    pub async fn with_token<T, F, Fut>(&self, call: F) -> Result<T, ApiError>
    where
        F: Fn(String) -> Fut,
        Fut: Future<Output = Result<T, ApiError>>,
    {
        let first = call(self.token().await?).await;
        match first {
            Err(error) if error.code() == Some(ErrorCode::Unauthorized) => {
                self.forget_token().await;
                call(self.token().await?).await
            }
            other => other,
        }
    }
}
