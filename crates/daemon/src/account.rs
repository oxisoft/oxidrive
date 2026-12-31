//! Account setup against a server (docs/client.md, "Commands"): `oxidrive signup`, `oxidrive
//! pair` on a new device and `oxidrive approve` on a signed-in one.
//!
//! The account itself is built by core ([`new_account`], sans-I/O); this module carries
//! its request to the server and keeps this device's secrets in the [`SecretStore`].
//!
//! Order matters: the device secrets are saved *before* the server is asked, so an
//! account the server accepted always has its device key on this device. If the server
//! refuses (bad invite, offline) the saved secrets are cleared again and nothing is left.

use oxisoft_drive_client::http::{Api, ApiError, Session};
use std::collections::BTreeMap;
use std::sync::Arc;

use oxisoft_drive_core::{
    AccountTrust, ApproveInput, CollectionError, CollectionKeys, DeviceListError, DevicesInput,
    KeysError, PairingError, SignupError, SignupInput, accept_approval, approve, create_collection,
    new_account, open_collection, open_device_keys, pairing_code, pairing_request, verify_devices,
};
use oxisoft_drive_crypto::keys::DeviceIdentity;
use oxisoft_drive_crypto::pairing::PairingSecret;
use oxisoft_drive_crypto::sign::{SigningKey, VerifyingKey};
use oxisoft_drive_crypto::{CryptoError, CryptoRng};
use oxisoft_drive_proto::api::PairingState;
use oxisoft_drive_proto::{AccountId, CollectionConfig, CollectionId, DeviceId, PairingCode};
use zeroize::Zeroizing;

use crate::secrets::{DeviceSecrets, SecretError, SecretStore};

/// A new account, created on the server.
pub struct SignedUp {
    /// The account's ID.
    pub account: AccountId,
    /// The recovery key's words: shown to the user once, never stored.
    pub recovery_words: Zeroizing<String>,
}

impl std::fmt::Debug for SignedUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedUp")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// Why the account was not set up.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    /// This device already holds an account's secrets.
    #[error("this device is already signed in")]
    AlreadySignedIn,
    /// Core could not build the account (never with valid keys).
    #[error("can't build the account: {0}")]
    Build(#[from] SignupError),
    /// The recovery words could not be written (never for 32 bytes of entropy).
    #[error("can't write the recovery words: {0}")]
    Words(CryptoError),
    /// The server refused or could not be reached.
    #[error("the server: {0}")]
    Server(#[from] ApiError),
    /// The server confirmed a different account than the one sent.
    #[error("the server confirmed a different account")]
    Mismatch,
    /// The secret store failed.
    #[error(transparent)]
    Store(#[from] SecretError),
    /// This device holds no account's secrets.
    #[error("this device is not signed in")]
    NotSignedIn,
    /// The pairing code is for another server.
    #[error("the pairing code is for another server")]
    WrongServer,
    /// The pairing expired, is unknown, or was already approved.
    #[error("the pairing expired or was already approved")]
    Expired,
    /// A pairing check failed.
    #[error("pairing: {0}")]
    Pairing(#[from] PairingError),
    /// This device's keys from the server don't open.
    #[error("account keys: {0}")]
    Keys(#[from] KeysError),
    /// The server's device list was refused.
    #[error(transparent)]
    Devices(#[from] DeviceListError),
    /// A collection could not be built or opened.
    #[error("collection: {0}")]
    Collection(#[from] CollectionError),
    /// No collection of the account opens with that name.
    #[error("no collection is named {0:?}")]
    NoSuchCollection(String),
    /// More than one collection has that name.
    #[error("more than one collection is named {0:?}")]
    AmbiguousCollection(String),
    /// A new collection would take a name another collection has.
    #[error("a collection named {0:?} exists already: join it by name instead")]
    NameTaken(String),
    /// The folder's collection is no longer listed for the account (deleted, or this device
    /// lost access).
    #[error("the folder's collection is gone from the server")]
    CollectionGone,
}

/// What [`signup`] needs besides the server and the store.
#[derive(Debug, Clone, Copy)]
pub struct SignupRequest<'a> {
    /// The admin's one-time invite code.
    pub invite: &'a str,
    /// This device's display name (sealed in its certificate).
    pub device_name: &'a str,
    /// Now, milliseconds since the Unix epoch.
    pub now_ms: u64,
}

/// Creates a new account on `api`'s server around a new identity for this device and
/// keeps the identity in `store`.
///
/// `store` calls may block (the OS keyring); the daemon runs this on its own task.
///
/// # Errors
///
/// [`AccountError::AlreadySignedIn`] if `store` already holds secrets; else the step that
/// failed. On any error after the secrets were saved they are cleared again.
pub async fn signup<R: CryptoRng>(
    rng: &mut R,
    api: &Api,
    store: &dyn SecretStore,
    request: SignupRequest<'_>,
) -> Result<SignedUp, AccountError> {
    if store.load()?.is_some() {
        return Err(AccountError::AlreadySignedIn);
    }
    let device = DeviceIdentity::generate(rng);
    let new = new_account(
        rng,
        &SignupInput {
            invite: request.invite,
            device: &device,
            device_name: request.device_name,
            now_ms: request.now_ms,
        },
    )?;
    let recovery_words = new.recovery.to_words().map_err(AccountError::Words)?;
    let account = new.request.account;
    store.save(&DeviceSecrets {
        account,
        identity: device,
    })?;
    let confirmed = match api.create_account(&new.request).await {
        Ok(created) if created.account == account => Ok(()),
        Ok(_) => Err(AccountError::Mismatch),
        Err(error) => Err(AccountError::Server(error)),
    };
    if let Err(failure) = confirmed {
        if let Err(clear) = store.clear() {
            tracing::error!(error = %clear, "can't clear the secrets of a refused signup");
        }
        return Err(failure);
    }
    tracing::info!("signed up: new account created");
    Ok(SignedUp {
        account,
        recovery_words,
    })
}

/// A pairing this device asked for (`oxidrive pair`): its new identity, the secret and the
/// code to show on a signed-in device. Kept in memory only, until [`finish_pairing`].
pub struct PendingPairing {
    identity: DeviceIdentity,
    secret: PairingSecret,
    code: PairingCode,
}

impl std::fmt::Debug for PendingPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPairing")
            .field("pairing", &self.code.pairing)
            .finish_non_exhaustive()
    }
}

impl PendingPairing {
    /// The code the user carries to a signed-in device.
    #[must_use]
    pub const fn code(&self) -> &PairingCode {
        &self.code
    }
}

/// Asks `api`'s server to pair a new identity for this device into an account.
///
/// # Errors
///
/// [`AccountError::AlreadySignedIn`] if `store` already holds secrets, else the server's
/// refusal.
pub async fn request_pairing<R: CryptoRng>(
    rng: &mut R,
    api: &Api,
    store: &dyn SecretStore,
) -> Result<PendingPairing, AccountError> {
    if store.load()?.is_some() {
        return Err(AccountError::AlreadySignedIn);
    }
    let identity = DeviceIdentity::generate(rng);
    let secret = PairingSecret::generate(rng);
    let created = api.create_pairing(&pairing_request(&identity)).await?;
    let code = pairing_code(api.origin(), &created, &identity, &secret);
    Ok(PendingPairing {
        identity,
        secret,
        code,
    })
}

/// Waits up to `wait_s` seconds for the approval of `pending`; once it is approved and
/// checked, keeps the identity in `store`.
///
/// Returns `Ok(Err(pending))` while the pairing is still waiting, so the caller can ask again.
///
/// # Errors
///
/// [`AccountError::Expired`], a refused approval ([`AccountError::Pairing`]), the server, or
/// the store.
pub async fn finish_pairing(
    api: &Api,
    store: &dyn SecretStore,
    pending: PendingPairing,
    wait_s: u64,
) -> Result<Result<AccountId, PendingPairing>, AccountError> {
    let approval = match api.pairing(pending.code.pairing, wait_s).await? {
        PairingState::Pending(_) => return Ok(Err(pending)),
        PairingState::Approved(approval) => approval,
        PairingState::Expired => return Err(AccountError::Expired),
    };
    let joined = accept_approval(&pending.identity, &pending.secret, &approval)?;
    if store.load()?.is_some() {
        return Err(AccountError::AlreadySignedIn);
    }
    store.save(&DeviceSecrets {
        account: joined.account,
        identity: pending.identity,
    })?;
    tracing::info!("paired: this device joined the account");
    Ok(Ok(joined.account))
}

/// What [`approve_pairing`] needs besides the server and the store.
#[derive(Debug, Clone, Copy)]
pub struct ApproveRequest<'a> {
    /// The code shown on the new device.
    pub code: &'a PairingCode,
    /// The name the user gives the new device.
    pub device_name: &'a str,
    /// Now, milliseconds since the Unix epoch.
    pub now_ms: u64,
}

/// Approves a pending pairing from this signed-in device: checks the server's pending keys
/// against the code, puts the next device list, then sends the approval.
///
/// # Errors
///
/// [`AccountError::NotSignedIn`], [`AccountError::WrongServer`] for a code of another
/// server, [`AccountError::Expired`], a refused key, list or pairing check, or the server.
pub async fn approve_pairing<R: CryptoRng>(
    rng: &mut R,
    api: &Api,
    store: &dyn SecretStore,
    request: ApproveRequest<'_>,
) -> Result<DeviceId, AccountError> {
    let code = request.code;
    if code.server != api.origin() {
        return Err(AccountError::WrongServer);
    }
    let secrets = store.load()?.ok_or(AccountError::NotSignedIn)?;
    let account = secrets.account;
    let device = DeviceId::from_key(&secrets.identity.verifying_key());
    let (signing, kem) = secrets.identity.into_parts();
    let session = Session::new(api.clone(), signing);
    let token = session.token().await?;
    let keys = open_device_keys(&kem, device, account, &api.keys(&token).await?)?;
    let served = api.devices(&token).await?;
    let verified = verify_devices(DevicesInput {
        account,
        account_key: &keys.signing_key.verifying_key(),
        fetched: &served,
        remembered: None,
    })?;
    let pending = match api.pairing(code.pairing, 0).await? {
        PairingState::Pending(pending) => pending,
        PairingState::Approved(_) | PairingState::Expired => return Err(AccountError::Expired),
    };
    let approved = approve(
        rng,
        &ApproveInput {
            code,
            request: &pending,
            account,
            signing_key: &keys.signing_key,
            account_keys: &keys.account_keys,
            list: &verified.list,
            device_name: request.device_name,
            now_ms: request.now_ms,
        },
    )?;
    api.put_devices(Some(&token), &approved.put).await?;
    api.approve_pairing(&token, code.pairing, &approved.approval)
        .await?;
    tracing::info!("approved a new device");
    Ok(approved.device)
}

/// Which collection a folder syncs: an existing one joined by name, or a new one.
#[derive(Debug, Clone, Copy)]
pub enum Collection<'a> {
    /// Join the collection with this name.
    Join(&'a str),
    /// Create a collection with this name.
    Create(&'a str),
}

/// Finds or creates the collection a new folder syncs, on this signed-in device.
///
/// Names are only sealed inside each collection's config, so every listed collection is
/// opened to read its name; one that doesn't open is skipped with a warning. A new
/// collection is refused when another one already has its name, so a later join by name
/// stays unambiguous.
///
/// # Errors
///
/// [`AccountError::NotSignedIn`], [`AccountError::NoSuchCollection`],
/// [`AccountError::AmbiguousCollection`], [`AccountError::NameTaken`], a refused key check,
/// or the server.
pub async fn folder_collection<R: CryptoRng>(
    rng: &mut R,
    api: &Api,
    store: &dyn SecretStore,
    wanted: Collection<'_>,
) -> Result<CollectionId, AccountError> {
    let secrets = store.load()?.ok_or(AccountError::NotSignedIn)?;
    let account = secrets.account;
    let device = DeviceId::from_key(&secrets.identity.verifying_key());
    let (signing, kem) = secrets.identity.into_parts();
    let token = Session::new(api.clone(), signing).token().await?;
    let keys = open_device_keys(&kem, device, account, &api.keys(&token).await?)?;
    let name = match wanted {
        Collection::Join(name) | Collection::Create(name) => name,
    };
    let mut named = Vec::new();
    for info in api.collections(&token).await? {
        match open_collection(&info, account, &keys.account_keys) {
            Ok(opened) if opened.config.name == name => named.push(opened.id),
            Ok(_) => {}
            Err(failure) => {
                tracing::warn!(error = %failure, "a collection of the account doesn't open");
            }
        }
    }
    match (wanted, named.as_slice()) {
        (Collection::Join(_), [id]) => Ok(*id),
        (Collection::Join(_), []) => Err(AccountError::NoSuchCollection(name.to_owned())),
        (Collection::Join(_), _) => Err(AccountError::AmbiguousCollection(name.to_owned())),
        (Collection::Create(_), []) => {
            let new = create_collection(
                rng,
                account,
                &keys.account_keys,
                &CollectionConfig::new(name),
            )?;
            api.create_collection(&token, &new.request).await?;
            tracing::info!("created a collection");
            Ok(new.request.id)
        }
        (Collection::Create(_), _) => Err(AccountError::NameTaken(name.to_owned())),
    }
}

/// Everything the engine of one folder needs from the account, opened on this device.
pub struct FolderKeys {
    /// The session of this device, shared by the folder's server API.
    pub session: Arc<Session>,
    /// This device's signing key (its commits), the same one the session signs in with.
    pub signing_key: Arc<SigningKey>,
    /// The collection's keys, every epoch the server holds.
    pub keys: CollectionKeys,
    /// The collection's sealed config (name, chunking parameters).
    pub config: CollectionConfig,
    /// The devices the verified device list trusts now.
    pub trusted: BTreeMap<DeviceId, VerifyingKey>,
    /// The account whose device list the engine keeps following.
    pub account: AccountTrust,
}

impl std::fmt::Debug for FolderKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FolderKeys")
            .field("config", &self.config)
            .field("trusted", &self.trusted.len())
            .field("account", &self.account.account)
            .finish_non_exhaustive()
    }
}

/// Opens the keys of the folder that syncs `collection`, on this signed-in device: signs
/// in, opens the account keys, verifies the device list with the account key and opens the
/// collection's keys and config.
///
/// # Errors
///
/// [`AccountError::NotSignedIn`], [`AccountError::CollectionGone`], a refused key, list or
/// collection check, or the server.
pub async fn open_folder(
    api: &Api,
    store: &dyn SecretStore,
    collection: CollectionId,
) -> Result<FolderKeys, AccountError> {
    let secrets = store.load()?.ok_or(AccountError::NotSignedIn)?;
    let account = secrets.account;
    let device = DeviceId::from_key(&secrets.identity.verifying_key());
    let (signing, kem) = secrets.identity.into_parts();
    let signing_key = Arc::new(signing);
    let session = Session::new(api.clone(), Arc::clone(&signing_key));
    let token = session.token().await?;
    let keys = open_device_keys(&kem, device, account, &api.keys(&token).await?)?;
    let trust = AccountTrust {
        account,
        key: keys.signing_key.verifying_key(),
    };
    let verified = verify_devices(DevicesInput {
        account,
        account_key: &trust.key,
        fetched: &api.devices(&token).await?,
        remembered: None,
    })?;
    let info = api
        .collections(&token)
        .await?
        .into_iter()
        .find(|info| info.id == collection)
        .ok_or(AccountError::CollectionGone)?;
    let opened = open_collection(&info, account, &keys.account_keys)?;
    Ok(FolderKeys {
        session,
        signing_key,
        keys: opened.keys,
        config: opened.config,
        trusted: verified.trusted,
        account: trust,
    })
}

#[cfg(test)]
mod tests {
    use oxisoft_drive_client::http::{Session, Trust};
    use oxisoft_drive_proto::api::ErrorCode;
    use oxisoft_drive_server::Settings;
    use oxisoft_drive_testkit::ServiceServer;
    use oxisoft_drive_testkit::http_server::{prepare, start, stop};
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    use super::*;
    use crate::secrets::MemoryStore;

    const DAY_MS: u64 = 24 * 60 * 60 * 1000;

    fn request(invite: &str) -> SignupRequest<'_> {
        SignupRequest {
            invite,
            device_name: "laptop",
            now_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn signup_creates_the_account_and_keeps_a_device_that_signs_in() {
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
            let server = start(&prepared).await;
            let api = Api::new(&prepared.origin, Trust::System).unwrap();
            let store = MemoryStore::new();
            let mut rng = ChaCha20Rng::seed_from_u64(113);

            let done = signup(&mut rng, &api, &store, request(&invite))
                .await
                .unwrap();
            assert_eq!(done.recovery_words.split(' ').count(), 24);
            let kept = store.load().unwrap().expect("secrets kept");
            assert_eq!(kept.account, done.account);

            // The kept identity signs in; the account lists exactly this device.
            let (signing, _) = kept.identity.into_parts();
            let session = Session::new(api.clone(), signing);
            let token = session.token().await.unwrap();
            let devices = api.devices(&token).await.unwrap();
            assert_eq!(devices.certificates.len(), 1);

            // A second signup on this device is refused before the server is asked.
            assert!(matches!(
                signup(&mut rng, &api, &store, request(&invite)).await,
                Err(AccountError::AlreadySignedIn)
            ));
            stop(server).await;
        });
    }

    fn approve_as(code: &PairingCode) -> ApproveRequest<'_> {
        ApproveRequest {
            code,
            device_name: "phone",
            now_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn a_new_device_pairs_through_an_approving_one() {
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
            let server = start(&prepared).await;
            let api = Api::new(&prepared.origin, Trust::System).unwrap();
            let laptop = MemoryStore::new();
            let phone = MemoryStore::new();
            let mut rng = ChaCha20Rng::seed_from_u64(117);
            let account = signup(&mut rng, &api, &laptop, request(&invite))
                .await
                .unwrap()
                .account;

            // Approving needs a signed-in device and a code of this server.
            let pending = request_pairing(&mut rng, &api, &phone).await.unwrap();
            assert!(format!("{pending:?}").contains("PendingPairing"));
            assert!(matches!(
                approve_pairing(&mut rng, &api, &phone, approve_as(pending.code())).await,
                Err(AccountError::NotSignedIn)
            ));
            let mut foreign = pending.code().clone();
            foreign.server = "https://elsewhere.example".into();
            assert!(matches!(
                approve_pairing(&mut rng, &api, &laptop, approve_as(&foreign)).await,
                Err(AccountError::WrongServer)
            ));

            // Not approved yet: the pending pairing comes back.
            let pending = finish_pairing(&api, &phone, pending, 0)
                .await
                .unwrap()
                .unwrap_err();
            assert!(phone.load().unwrap().is_none());

            let code = pending.code().clone();
            let joined = approve_pairing(&mut rng, &api, &laptop, approve_as(&code))
                .await
                .unwrap();
            assert_eq!(
                finish_pairing(&api, &phone, pending, 0)
                    .await
                    .unwrap()
                    .unwrap(),
                account
            );
            let kept = phone.load().unwrap().expect("phone keeps its identity");
            assert_eq!(kept.account, account);
            assert_eq!(DeviceId::from_key(&kept.identity.verifying_key()), joined);

            // The phone signs in, opens the account keys, and the list has both devices.
            let device = DeviceId::from_key(&kept.identity.verifying_key());
            let (signing, kem) = kept.identity.into_parts();
            let token = Session::new(api.clone(), signing).token().await.unwrap();
            let keys =
                open_device_keys(&kem, device, account, &api.keys(&token).await.unwrap()).unwrap();
            assert_eq!(keys.account_keys.len(), 1);
            assert_eq!(api.devices(&token).await.unwrap().certificates.len(), 2);

            // The code can't be approved twice.
            assert!(matches!(
                approve_pairing(&mut rng, &api, &laptop, approve_as(&code)).await,
                Err(AccountError::Expired)
            ));
            // A signed-in device can't ask to pair.
            assert!(matches!(
                request_pairing(&mut rng, &api, &laptop).await,
                Err(AccountError::AlreadySignedIn)
            ));
            stop(server).await;
        });
    }

    #[test]
    fn folders_create_and_join_collections_by_name() {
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
            let server = start(&prepared).await;
            let api = Api::new(&prepared.origin, Trust::System).unwrap();
            let laptop = MemoryStore::new();
            let phone = MemoryStore::new();
            let mut rng = ChaCha20Rng::seed_from_u64(120);

            // Only a signed-in device has collections.
            assert!(matches!(
                folder_collection(&mut rng, &api, &laptop, Collection::Create("Docs")).await,
                Err(AccountError::NotSignedIn)
            ));
            signup(&mut rng, &api, &laptop, request(&invite))
                .await
                .unwrap();
            assert!(matches!(
                folder_collection(&mut rng, &api, &laptop, Collection::Join("Docs")).await,
                Err(AccountError::NoSuchCollection(name)) if name == "Docs"
            ));
            let docs = folder_collection(&mut rng, &api, &laptop, Collection::Create("Docs"))
                .await
                .unwrap();
            let photos = folder_collection(&mut rng, &api, &laptop, Collection::Create("Photos"))
                .await
                .unwrap();
            assert_ne!(docs, photos);
            assert!(matches!(
                folder_collection(&mut rng, &api, &laptop, Collection::Create("Docs")).await,
                Err(AccountError::NameTaken(name)) if name == "Docs"
            ));

            // A paired device joins the same collection by its name.
            let pending = request_pairing(&mut rng, &api, &phone).await.unwrap();
            let code = pending.code().clone();
            approve_pairing(&mut rng, &api, &laptop, approve_as(&code))
                .await
                .unwrap();
            finish_pairing(&api, &phone, pending, 0)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                folder_collection(&mut rng, &api, &phone, Collection::Join("Docs"))
                    .await
                    .unwrap(),
                docs
            );
            assert_eq!(
                folder_collection(&mut rng, &api, &laptop, Collection::Join("Photos"))
                    .await
                    .unwrap(),
                photos
            );

            // Both devices open the folder's keys and trust the same two devices.
            let on_laptop = open_folder(&api, &laptop, docs).await.unwrap();
            let on_phone = open_folder(&api, &phone, docs).await.unwrap();
            assert_eq!(on_laptop.config.name, "Docs");
            assert_eq!(on_laptop.config, on_phone.config);
            assert_eq!(on_laptop.keys.current().epoch(), 0);
            assert_eq!(on_phone.keys.current().epoch(), 0);
            assert_eq!(on_laptop.trusted.len(), 2);
            assert_eq!(on_laptop.trusted, on_phone.trusted);
            assert_eq!(on_laptop.account, on_phone.account);
            let phone_id = DeviceId::from_key(&on_phone.signing_key.verifying_key());
            assert!(on_laptop.trusted.contains_key(&phone_id));
            assert!(matches!(
                open_folder(&api, &laptop, CollectionId::from_bytes([9; 16])).await,
                Err(AccountError::CollectionGone)
            ));
            assert!(matches!(
                open_folder(&api, &MemoryStore::new(), docs).await,
                Err(AccountError::NotSignedIn)
            ));
            stop(server).await;
        });
    }

    #[test]
    fn a_refused_signup_leaves_no_secrets() {
        let prepared = prepare(1, None, "");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let server = start(&prepared).await;
            let api = Api::new(&prepared.origin, Trust::System).unwrap();
            let store = MemoryStore::new();
            let mut rng = ChaCha20Rng::seed_from_u64(114);
            let refused = signup(&mut rng, &api, &store, request("no-such-invite")).await;
            let Err(AccountError::Server(error)) = refused else {
                panic!("expected a server refusal, got {refused:?}");
            };
            assert_eq!(error.code(), Some(ErrorCode::Forbidden));
            assert!(store.load().unwrap().is_none(), "secrets cleared again");
            stop(server).await;
        });
    }
}
