//! The real server's rules and stores behind core's [`ServerApi`] (server storage §5), so
//! engine tests and the simulator run against SQLite or PostgreSQL as well as [`MemServer`].
//!
//! [`MemServer`]: crate::MemServer

use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use oxisoft_drive_core::{
    DevicesApi, HeadAttestApi, InboxClaimApi, InboxUploadApi, ServerApi, ServerError,
};
use oxisoft_drive_crypto::keys::{AccountKey, AccountSigningKey, DeviceIdentity};
use oxisoft_drive_crypto::sign::{SignContext, SigningKey};
use oxisoft_drive_proto::api::{
    AppendResult, Commits, CreateCollection, Devices, Head, InboxItems, InboxListing, Missing,
    PutKeys,
};
use oxisoft_drive_proto::{
    AccountId, CertificateHash, ChunkId, CollectionId, Commit, DEVICE_FORMAT, DeviceCertificate,
    DeviceEntry, DeviceId, DeviceList, Envelope, EnvelopeKind, HeadAttestation, InboxItem,
    InboxItemId, LeaseId, Seq, Signed, auth_message,
};
use oxisoft_drive_server::{
    Caller, FsBlobStore, InboxCaller, Service, ServiceError, Settings, SystemClock,
};
use oxisoft_drive_server_postgres::PostgresStore;
use oxisoft_drive_server_sqlite::SqliteStore;
use oxisoft_drive_server_store::MetaStore;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use sqlx::Connection;

use crate::world::{COLLECTION, World};

/// The service type behind a [`ServiceServer`].
type RealService<M> = Service<M, FsBlobStore, SystemClock, ChaCha20Rng>;

/// Core's [`ServerApi`] on the real service, for one account that trusts devices
/// `0..=trusted` of a [`World`] and owns its collection.
#[derive(Debug)]
pub struct ServiceServer<M> {
    service: RealService<M>,
    runtime: tokio::runtime::Runtime,
    account: AccountId,
    /// The temporary data directory, removed with the server, if it made one.
    temporary: Option<tempfile::TempDir>,
}

/// The account every [`ServiceServer`] sets up.
pub const ACCOUNT: AccountId = AccountId::from_bytes([5; 16]);

/// Why a real server couldn't be set up.
#[derive(Debug, thiserror::Error)]
#[error("setting up the server: {0}")]
pub struct SetupError(String);

fn setup(error: impl std::fmt::Display) -> SetupError {
    SetupError(error.to_string())
}

impl ServiceServer<SqliteStore> {
    /// A server on a new SQLite database in a temporary directory.
    ///
    /// # Errors
    ///
    /// If the database or the account can't be set up.
    pub fn sqlite(trusted: usize) -> Result<Self, SetupError> {
        let dir = tempfile::tempdir().map_err(setup)?;
        let mut server = Self::sqlite_at(dir.path(), Some(trusted), Settings::default())?;
        server.temporary = Some(dir);
        Ok(server)
    }

    /// A server in `data_dir` laid out as the server binary lays it out (`meta.sqlite`,
    /// `objects/`): new with `trusted` devices, or `None` for an existing one, such as a
    /// restored server.
    ///
    /// # Errors
    ///
    /// If the database or the account can't be set up.
    pub fn sqlite_at(
        data_dir: &Path,
        trusted: Option<usize>,
        settings: Settings,
    ) -> Result<Self, SetupError> {
        std::fs::create_dir_all(data_dir).map_err(setup)?;
        let runtime = runtime()?;
        let store = runtime
            .block_on(SqliteStore::open(&data_dir.join("meta.sqlite")))
            .map_err(setup)?;
        Self::new(store, runtime, data_dir, trusted, settings)
    }
}

/// Creates a new database on the PostgreSQL server at `base_url` (whose user may create
/// databases) and returns its URL.
///
/// # Errors
///
/// If the database can't be created.
pub async fn new_postgres_database(base_url: &str) -> Result<String, SetupError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let name = format!(
        "sim{}_{}_{}",
        std::process::id(),
        stamp,
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let (prefix, _) = base_url
        .rsplit_once('/')
        .ok_or_else(|| setup("a PostgreSQL URL ends in /database"))?;
    let mut admin = sqlx::PgConnection::connect(base_url).await.map_err(setup)?;
    // The name is made of letters, digits and underscores only.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .map_err(setup)?;
    Ok(format!("{prefix}/{name}"))
}

impl ServiceServer<PostgresStore> {
    /// A server on a new database of the PostgreSQL server at `base_url` (whose user may
    /// create databases).
    ///
    /// # Errors
    ///
    /// If the database or the account can't be set up.
    pub fn postgres(base_url: &str, trusted: usize) -> Result<Self, SetupError> {
        let dir = tempfile::tempdir().map_err(setup)?;
        let url = runtime()?.block_on(new_postgres_database(base_url))?;
        let mut server = Self::postgres_at(&url, dir.path(), Some(trusted), Settings::default())?;
        server.temporary = Some(dir);
        Ok(server)
    }

    /// A server on the PostgreSQL database at `url` with its objects in `data_dir/objects`:
    /// new with `trusted` devices, or `None` for an existing one, such as a restored server.
    ///
    /// # Errors
    ///
    /// If the database or the account can't be set up.
    pub fn postgres_at(
        url: &str,
        data_dir: &Path,
        trusted: Option<usize>,
        settings: Settings,
    ) -> Result<Self, SetupError> {
        let runtime = runtime()?;
        let store = runtime.block_on(PostgresStore::open(url)).map_err(setup)?;
        Self::new(store, runtime, data_dir, trusted, settings)
    }
}

/// The seed of the random stream that sets up a new server's account; its first draw is the
/// account signing key.
const ACCOUNT_SEED: u64 = 1;

/// The account signing key of every server set up with trusted devices (the same in every
/// world), for tests that act as the account: signing a device list that revokes a device.
#[must_use]
pub fn account_signing_key() -> AccountSigningKey {
    AccountSigningKey::generate(&mut ChaCha20Rng::seed_from_u64(ACCOUNT_SEED))
}

fn runtime() -> Result<tokio::runtime::Runtime, SetupError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(setup)
}

impl<M: MetaStore> ServiceServer<M> {
    fn new(
        store: M,
        runtime: tokio::runtime::Runtime,
        data_dir: &Path,
        trusted: Option<usize>,
        settings: Settings,
    ) -> Result<Self, SetupError> {
        // Each server its own random stream, as real ones draw from the operating system: a
        // restored server must not repeat the lease IDs its snapshot holds.
        static SERVERS: AtomicU64 = AtomicU64::new(0);
        let blobs = FsBlobStore::new(&data_dir.join("objects")).map_err(setup)?;
        let service = Service::new(
            store,
            blobs,
            SystemClock,
            ChaCha20Rng::seed_from_u64(SERVERS.fetch_add(1, Ordering::Relaxed)),
            settings,
        );
        let account = ACCOUNT;
        let Some(trusted) = trusted else {
            return Ok(Self {
                service,
                runtime,
                account,
                temporary: None,
            });
        };
        let mut rng = ChaCha20Rng::seed_from_u64(ACCOUNT_SEED);
        let signing = AccountSigningKey::generate(&mut rng);
        let meta = AccountKey::generate(&mut rng, 0).meta();
        let certificates: Vec<Signed<DeviceCertificate>> = (0..=trusted)
            .map(|number| {
                let key = World::<crate::MemServer>::signing_key(number).verifying_key();
                let kem = DeviceIdentity::generate(&mut rng).kem_public_key();
                DeviceCertificate::new(account, (key, kem), "device", &meta, &mut rng, 0)
                    .map(|certificate| Signed::sign(signing.signing_key(), &certificate))
                    .map_err(setup)
            })
            .collect::<Result<_, _>>()?;
        let list = DeviceList {
            format: DEVICE_FORMAT,
            account,
            version: 1,
            devices: certificates
                .iter()
                .map(|signed| {
                    let device: DeviceId = signed.decode_unverified().map_err(setup)?.device;
                    Ok(DeviceEntry {
                        device,
                        certificate: CertificateHash(signed.hash()),
                    })
                })
                .collect::<Result<_, SetupError>>()?,
            revoked: Vec::new(),
        };
        let list = Signed::sign(signing.signing_key(), &list);
        runtime
            .block_on(async {
                service
                    .create_account(account, &signing.verifying_key(), u64::MAX / 2)
                    .await?;
                service
                    .put_device_list(account, None, &list, &certificates)
                    .await?;
                // With its key envelope of epoch 0, so the account has a key epoch to rotate
                // from and the server's epoch gate (DR-124) is armed for this collection.
                service
                    .create_collection_with_key(
                        account,
                        &CreateCollection {
                            id: COLLECTION,
                            key: placeholder_envelope(EnvelopeKind::CollectionKey, 0, None),
                            config: Vec::new(),
                        },
                    )
                    .await
            })
            .map_err(setup)?;
        Ok(Self {
            service,
            runtime,
            account,
            temporary: None,
        })
    }

    /// Records a collection key rotation to `epoch` the way a device's `PUT /v1/keys` does
    /// (DR-124): the account key for every device the current list trusts, recovery, the link
    /// to the older key, and the collection's new key. From then on the server refuses
    /// commits under an older epoch (`KeyEpochMoved`). The wrapped bytes are placeholders:
    /// the server never opens envelopes.
    ///
    /// # Errors
    ///
    /// If the service refuses the batch, e.g. `epoch` doesn't follow the newest.
    pub fn rotate_keys(&self, epoch: u32) -> Result<(), SetupError> {
        self.runtime.block_on(async {
            let devices = self.service.devices(self.account).await.map_err(setup)?;
            let list = devices.list.decode_unverified().map_err(setup)?;
            let caller = Caller {
                account: self.account,
                device: list
                    .devices
                    .first()
                    .ok_or_else(|| setup("no trusted device"))?
                    .device,
            };
            let mut envelopes: Vec<Envelope> = list
                .devices
                .iter()
                .map(|entry| {
                    placeholder_envelope(
                        EnvelopeKind::AccountKeyToDevice,
                        epoch,
                        Some(entry.device),
                    )
                })
                .collect();
            envelopes.push(placeholder_envelope(
                EnvelopeKind::AccountKeyToRecovery,
                epoch,
                None,
            ));
            envelopes.push(placeholder_envelope(
                EnvelopeKind::OlderAccountKey,
                epoch,
                None,
            ));
            envelopes.push(placeholder_envelope(
                EnvelopeKind::CollectionKey,
                epoch,
                None,
            ));
            self.service
                .put_keys(caller, &PutKeys { epoch, envelopes })
                .await
                .map(|_| ())
                .map_err(setup)
        })
    }

    /// Revokes `device` as the account does (DR-124): a new device list, signed with the
    /// account key ([`account_signing_key`]), one version up, that no longer lists the device
    /// and names it revoked. From then on the server refuses its commits (`Untrusted`). The
    /// key rotation that goes with a revoke is a separate [`ServiceServer::rotate_keys`].
    ///
    /// # Errors
    ///
    /// If the device isn't trusted or the service refuses the list.
    pub fn revoke(&self, device: DeviceId) -> Result<(), SetupError> {
        self.runtime.block_on(async {
            let devices = self.service.devices(self.account).await.map_err(setup)?;
            let mut list = devices.list.decode_unverified().map_err(setup)?;
            if !list.is_trusted(&device) {
                return Err(setup("revoking a device the list doesn't trust"));
            }
            let expected = list.version;
            list.version += 1;
            list.devices.retain(|entry| entry.device != device);
            list.revoked.push(device);
            let signed = Signed::sign(account_signing_key().signing_key(), &list);
            self.service
                .put_device_list(self.account, Some(expected), &signed, &[])
                .await
                .map_err(setup)
        })
    }

    /// The service, for checks such as fsck.
    #[must_use]
    pub const fn service(&self) -> &RealService<M> {
        &self.service
    }

    /// Runs a service call to completion on this server's runtime.
    pub fn run<T>(&self, future: impl Future<Output = T>) -> T {
        self.runtime.block_on(future)
    }
}

/// An envelope the server stores but never opens: the collection key ones are for
/// [`COLLECTION`].
fn placeholder_envelope(kind: EnvelopeKind, epoch: u32, device: Option<DeviceId>) -> Envelope {
    Envelope {
        kind,
        epoch,
        device,
        collection: (kind == EnvelopeKind::CollectionKey).then_some(COLLECTION),
        wrapped: vec![7; 40],
    }
}

fn server_error(error: ServiceError) -> ServerError {
    match error {
        ServiceError::NotFound => ServerError::NotFound,
        ServiceError::KeyEpochMoved(_) => ServerError::KeyEpochMoved,
        ServiceError::QuotaExceeded => ServerError::QuotaExceeded,
        ServiceError::StorageFull => ServerError::StorageFull,
        ServiceError::Store(error) => ServerError::Unavailable(error.to_string()),
        ServiceError::Blob(error) => ServerError::Unavailable(error.to_string()),
        other => ServerError::Rejected(other.to_string()),
    }
}

impl<M: MetaStore> ServerApi for ServiceServer<M> {
    fn head(
        &self,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Option<Head>, ServerError>> + Send {
        let result = self.run(self.service.head(self.account, collection));
        std::future::ready(result.map_err(server_error))
    }

    fn commits_after(
        &self,
        collection: CollectionId,
        after: Seq,
        limit: u32,
    ) -> impl Future<Output = Result<Commits, ServerError>> + Send {
        let result = self.run(
            self.service
                .commits_after(self.account, collection, after, limit),
        );
        std::future::ready(result.map_err(server_error))
    }

    fn append(
        &self,
        collection: CollectionId,
        expected: Option<Head>,
        commit: Commit,
    ) -> impl Future<Output = Result<AppendResult, ServerError>> + Send {
        let result =
            match self.run(
                self.service
                    .append(self.account, collection, expected, &commit),
            ) {
                Ok(head) => Ok(AppendResult::Appended(head)),
                Err(ServiceError::Conflict(current)) => Ok(AppendResult::Conflict(current)),
                Err(error) => Err(server_error(error)),
            };
        std::future::ready(result)
    }

    fn missing(
        &self,
        collection: CollectionId,
        ids: Vec<ChunkId>,
    ) -> impl Future<Output = Result<Missing, ServerError>> + Send {
        let result = self.run(self.service.missing(self.account, collection, &ids));
        std::future::ready(result.map_err(server_error))
    }

    fn put_chunk(
        &self,
        collection: CollectionId,
        lease: LeaseId,
        id: ChunkId,
        object: Vec<u8>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        let result = self.run(
            self.service
                .put_chunk(self.account, collection, lease, id, &object),
        );
        std::future::ready(result.map_err(server_error))
    }

    fn get_chunk(
        &self,
        collection: CollectionId,
        id: ChunkId,
    ) -> impl Future<Output = Result<Vec<u8>, ServerError>> + Send {
        let result = self.run(self.service.get_chunk(self.account, collection, id));
        std::future::ready(result.map_err(server_error))
    }
}

impl<M: MetaStore> ServiceServer<M> {
    /// A full-session caller of this account. The inbox claim calls check only the account,
    /// so the device is a placeholder.
    fn caller(&self) -> Caller {
        Caller {
            account: self.account,
            device: DeviceId::from_bytes([0; 16]),
        }
    }
}

/// Decodes a stored `Signed<..>`, as the HTTP handler does.
fn decode<T: for<'b> minicbor::Decode<'b, ()>>(bytes: &[u8]) -> Result<T, ServerError> {
    minicbor::decode(bytes).map_err(|error| ServerError::Rejected(error.to_string()))
}

impl<M: MetaStore> DevicesApi for ServiceServer<M> {
    fn devices(&self) -> impl Future<Output = Result<Devices, ServerError>> + Send {
        let result = self.run(self.service.devices(self.account));
        std::future::ready(result.map_err(server_error))
    }
}

impl<M: MetaStore> HeadAttestApi for ServiceServer<M> {
    /// Signed in as the device the attestation names: one server serves every device here,
    /// and the service checks the signature against that device's certificate.
    fn attest(
        &self,
        collection: CollectionId,
        attestation: &Signed<HeadAttestation>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        let result = attestation
            .decode_unverified()
            .map_err(|error| ServerError::Rejected(error.to_string()))
            .and_then(|stated| {
                let caller = Caller {
                    account: self.account,
                    device: stated.device,
                };
                self.run(
                    self.service
                        .put_attestation(caller, collection, attestation),
                )
                .map_err(server_error)
            });
        std::future::ready(result)
    }

    fn attestations(
        &self,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Vec<Signed<HeadAttestation>>, ServerError>> + Send {
        let result = self.run(self.service.attestations(self.account, collection));
        std::future::ready(result.map_err(server_error))
    }
}

impl<M: MetaStore> InboxClaimApi for ServiceServer<M> {
    fn inbox_items(
        &self,
        collection: CollectionId,
        after: Option<(u64, InboxItemId)>,
        limit: u32,
    ) -> impl Future<Output = Result<InboxItems, ServerError>> + Send {
        let result = self
            .run(
                self.service
                    .inbox_items(self.caller(), collection, after, limit),
            )
            .map_err(server_error)
            .and_then(|listed| {
                listed
                    .into_iter()
                    .map(|listed| {
                        Ok(InboxListing {
                            created_ms: listed.item.created_ms,
                            item: decode(&listed.item.signed)?,
                            grant: decode(&listed.grant)?,
                        })
                    })
                    .collect::<Result<_, _>>()
                    .map(|items| InboxItems { items })
            });
        std::future::ready(result)
    }

    fn delete_inbox_item(
        &self,
        collection: CollectionId,
        item: InboxItemId,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        let result = self.run(
            self.service
                .delete_inbox_item(self.caller(), collection, item),
        );
        std::future::ready(result.map_err(server_error))
    }
}

impl<M: MetaStore> ServiceServer<M> {
    /// The inbox of a device signed in with its inbox key `inbox_key` (inbox scope, as a
    /// locked phone signs in): core's [`InboxUploadApi`] on the real service.
    ///
    /// # Errors
    ///
    /// If the service refuses the sign-in (no active grant for that key, say).
    pub fn inbox_session(
        &self,
        device: DeviceId,
        inbox_key: &SigningKey,
    ) -> Result<ServiceInbox<'_, M>, ServerError> {
        let origin = "https://drive.example.com";
        let challenge = self
            .run(self.service.challenge(device))
            .map_err(server_error)?;
        let answer = inbox_key.sign(
            SignContext::InboxAuth,
            &auth_message(origin, &challenge.nonce, device),
        );
        let session = self
            .run(
                self.service
                    .inbox_sign_in(device, &challenge.nonce, &answer, origin),
            )
            .map_err(server_error)?;
        let caller = self
            .run(self.service.authenticate_inbox(&session.token))
            .map_err(server_error)?;
        Ok(ServiceInbox {
            server: self,
            caller,
        })
    }
}

/// A locked device's inbox session on a [`ServiceServer`] ([`ServiceServer::inbox_session`]).
#[derive(Debug)]
pub struct ServiceInbox<'a, M> {
    server: &'a ServiceServer<M>,
    caller: InboxCaller,
}

impl<M> ServiceInbox<'_, M> {
    /// Who the server sees.
    #[must_use]
    pub const fn caller(&self) -> InboxCaller {
        self.caller
    }
}

impl<M: MetaStore> InboxUploadApi for ServiceInbox<'_, M> {
    fn create_inbox_item(
        &self,
        item: &Signed<InboxItem>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        let result = self
            .server
            .run(self.server.service.create_inbox_item(self.caller, item));
        std::future::ready(result.map(|_| ()).map_err(server_error))
    }

    fn put_inbox_chunk(
        &self,
        item: InboxItemId,
        chunk: ChunkId,
        object: Vec<u8>,
    ) -> impl Future<Output = Result<bool, ServerError>> + Send {
        let result = self.server.run(self.server.service.put_inbox_chunk(
            self.caller,
            item,
            chunk,
            &object,
        ));
        std::future::ready(result.map_err(server_error))
    }

    fn inbox_quota(&self) -> impl Future<Output = Result<u64, ServerError>> + Send {
        let result = self
            .server
            .run(self.server.service.inbox_quota(self.caller));
        std::future::ready(result.map_err(server_error))
    }
}
