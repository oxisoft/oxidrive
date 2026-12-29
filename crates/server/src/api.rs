//! The HTTP API (server HTTP, `server-api.md`): an axum router over the [`Service`].
//! Handlers decode CBOR, authenticate, rate-limit, call the service and encode; the rules
//! stay in the service.

mod events;
mod handlers;
mod limits;
mod storage_watch;
mod wire;

use std::marker::PhantomData;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post, put};
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_server_store::MetaStore;
use tower_http::timeout::TimeoutLayer;

use crate::blob::BlobStore;
use crate::service::{Clock, Service};

pub use limits::RateLimits;

/// Largest body of requests other than commits and chunk objects.
const SMALL_BODY: usize = 1024 * 1024;
/// Room for the CBOR framing around a commit.
const COMMIT_FRAMING: usize = 64 * 1024;
/// Upper bound of one declared chunk in an encoded `Signed<InboxItem>`: its ID in the header
/// (34 bytes of CBOR) and its `ChunkRef` in the sealed payload (at most 42, plus Padmé's at
/// most 12 %), rounded up generously.
const INBOX_BYTES_PER_CHUNK: usize = 128;
/// Room for everything else in an inbox item: the KEM ciphertext, name, times, signature.
const INBOX_ITEM_FRAMING: usize = 64 * 1024;

/// Body limit of `POST /v1/inbox/items`: an item declaring `max_batch` chunks (the most the
/// service takes) always fits, so a long video is refused by the service with a clear
/// `TooLarge` past the batch limit and never by the body size below it.
const fn inbox_item_body(max_batch: u32) -> usize {
    (max_batch as usize)
        .saturating_mul(INBOX_BYTES_PER_CHUNK)
        .saturating_add(INBOX_ITEM_FRAMING)
}

/// How long any request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// The types a server runs on, bundled so handlers carry one type parameter.
pub trait Deps: Send + Sync + 'static {
    /// The metadata store.
    type Meta: MetaStore + 'static;
    /// The blob store.
    type Blobs: BlobStore + 'static;
    /// The clock.
    type Clock: Clock + 'static;
    /// The random number generator.
    type Rng: CryptoRng + Send + 'static;
}

/// A type that names four types without holding them.
type Names<M, B, C, R> = fn() -> (M, B, C, R);

/// [`Deps`] for these four types.
#[derive(Debug)]
pub struct With<M, B, C, R>(PhantomData<Names<M, B, C, R>>);

impl<M, B, C, R> Deps for With<M, B, C, R>
where
    M: MetaStore + 'static,
    B: BlobStore + 'static,
    C: Clock + 'static,
    R: CryptoRng + Send + 'static,
{
    type Meta = M;
    type Blobs = B;
    type Clock = C;
    type Rng = R;
}

/// The service of a [`Deps`].
pub type ServiceOf<D> =
    Service<<D as Deps>::Meta, <D as Deps>::Blobs, <D as Deps>::Clock, <D as Deps>::Rng>;

/// How the API faces the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiConfig {
    /// The public URL devices use and sign into their sign-in answers (server API §2),
    /// e.g. `https://drive.example.com`.
    pub origin: String,
    /// Reverse proxies whose `X-Forwarded-For` names the client (S6).
    pub trusted_proxies: Vec<IpAddr>,
    /// Rate limits.
    pub limits: RateLimits,
}

/// The API: the service, the rate limiters and the event channels.
pub struct Api<D: Deps> {
    service: ServiceOf<D>,
    config: ApiConfig,
    limiters: limits::Limiters,
    events: events::Events,
    storage: storage_watch::StorageWatch,
}

impl<D: Deps> std::fmt::Debug for Api<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<D: Deps> Api<D> {
    /// The API over `service`.
    #[must_use]
    pub fn new(service: ServiceOf<D>, config: ApiConfig) -> Arc<Self> {
        let limiters = limits::Limiters::new(&config.limits);
        Arc::new(Self {
            service,
            config,
            limiters,
            events: events::Events::default(),
            storage: storage_watch::StorageWatch::default(),
        })
    }

    /// The service, for maintenance and administration.
    #[must_use]
    pub const fn service(&self) -> &ServiceOf<D> {
        &self.service
    }

    /// Checks the storage thresholds (DR-134, `docs/storage-usage.md` §3-§4): the server's
    /// volume, and `account` if given, else every account with an open event socket. A
    /// crossing of 80/90/95/100 is logged once (server) and sent as `Event::Storage` (server
    /// crossings to every socket, account crossings to that account's). Failures are logged:
    /// a missed check is caught by the next one.
    pub async fn check_storage(&self, account: Option<oxisoft_drive_proto::AccountId>) {
        let server = match self.service.server_storage().await {
            Ok(server) => server.map(|server| server.percent),
            Err(error) => {
                tracing::warn!(%error, "measuring server storage");
                return;
            }
        };
        let server_crossed = self.storage.server(server);
        if let Some(crossing) = server_crossed {
            storage_watch::log_server_crossing(crossing, server);
        }
        let accounts = if server_crossed.is_some() || account.is_none() {
            let mut accounts = self.events.accounts();
            if let Some(account) = account.filter(|account| !accounts.contains(account)) {
                accounts.push(account);
            }
            accounts
        } else {
            account.into_iter().collect()
        };
        for account in accounts {
            let usage = match self.service.storage_usage(account).await {
                Ok(usage) => usage,
                Err(error) => {
                    tracing::debug!(%error, "storage usage of an account");
                    continue;
                }
            };
            let account_percent = usage.account_percent();
            let account_crossed = self.storage.account(account, account_percent).is_some();
            if account_crossed || server_crossed.is_some() {
                self.events.publish(
                    account,
                    oxisoft_drive_proto::api::Event::Storage {
                        account_percent,
                        server_percent: usage.server_percent,
                    },
                );
            }
        }
    }

    /// The `Event::Storage` a newly opened socket gets at once when the account or the
    /// server is at 80% or more (§3), so a client that was offline still learns it.
    async fn storage_greeting(
        &self,
        account: oxisoft_drive_proto::AccountId,
    ) -> Option<oxisoft_drive_proto::api::Event> {
        let usage = self.service.storage_usage(account).await.ok()?;
        let (percent, _) = usage.level()?;
        (percent >= storage_watch::THRESHOLDS[0]).then(|| {
            oxisoft_drive_proto::api::Event::Storage {
                account_percent: usage.account_percent(),
                server_percent: usage.server_percent,
            }
        })
    }

    /// Forgets rate-limit state of clients that have been quiet (call now and then).
    pub fn forget_idle_clients(&self) {
        self.limiters.forget_idle();
    }

    /// The routes of `/v1`.
    pub fn router(self: &Arc<Self>) -> Router {
        let limits = self.service.settings().limits;
        let commit_body = limits.max_commit as usize + COMMIT_FRAMING;
        let object_body = limits.max_object as usize;
        Router::new()
            .route("/v1/info", get(handlers::info::<D>))
            .route("/v1/auth/challenge", post(handlers::challenge::<D>))
            .route("/v1/auth/session", post(handlers::session::<D>))
            .route("/v1/accounts", post(handlers::create_account::<D>))
            .route(
                "/v1/accounts/{account}/recovery",
                get(handlers::recovery::<D>),
            )
            .route(
                "/v1/devices",
                get(handlers::devices::<D>).put(handlers::put_devices::<D>),
            )
            .route(
                "/v1/devices/{device}/wipe",
                put(handlers::put_wipe::<D>).post(handlers::fetch_wipe::<D>),
            )
            .route(
                "/v1/keys",
                get(handlers::keys::<D>).put(handlers::put_keys::<D>),
            )
            .route("/v1/pairings", post(handlers::create_pairing::<D>))
            .route("/v1/pairings/{pairing}", get(handlers::pairing::<D>))
            .route(
                "/v1/pairings/{pairing}/approve",
                post(handlers::approve_pairing::<D>),
            )
            .route(
                "/v1/collections",
                get(handlers::collections::<D>).post(handlers::create_collection::<D>),
            )
            .route(
                "/v1/collections/{collection}",
                axum::routing::patch(handlers::patch_collection::<D>)
                    .delete(handlers::delete_collection::<D>),
            )
            .route(
                "/v1/collections/{collection}/head",
                get(handlers::head::<D>),
            )
            .route(
                "/v1/collections/{collection}/commits",
                get(handlers::commits::<D>)
                    .post(handlers::append::<D>)
                    .layer(DefaultBodyLimit::max(commit_body)),
            )
            .route(
                "/v1/collections/{collection}/chunks/missing",
                post(handlers::missing::<D>),
            )
            .route(
                "/v1/collections/{collection}/chunks/{chunk}",
                put(handlers::put_chunk::<D>)
                    .get(handlers::get_chunk::<D>)
                    .layer(DefaultBodyLimit::max(object_body)),
            )
            .route(
                "/v1/collections/{collection}/heads",
                get(handlers::attestations::<D>).post(handlers::attest::<D>),
            )
            .route("/v1/inbox/grant", put(handlers::put_inbox_grant::<D>))
            .route("/v1/inbox/session", post(handlers::inbox_session::<D>))
            .route(
                "/v1/inbox/items",
                post(handlers::create_inbox_item::<D>)
                    .layer(DefaultBodyLimit::max(inbox_item_body(limits.max_batch))),
            )
            .route(
                "/v1/inbox/items/{item}/chunks/{chunk}",
                put(handlers::put_inbox_chunk::<D>).layer(DefaultBodyLimit::max(object_body)),
            )
            .route("/v1/inbox/quota", get(handlers::inbox_quota::<D>))
            .route("/v1/storage", get(handlers::storage::<D>))
            .route(
                "/v1/collections/{collection}/inbox",
                get(handlers::inbox_items::<D>),
            )
            .route(
                "/v1/collections/{collection}/inbox/{item}",
                axum::routing::delete(handlers::delete_inbox_item::<D>),
            )
            .route("/v1/events", get(handlers::events::<D>))
            .layer(DefaultBodyLimit::max(SMALL_BODY))
            .layer(TimeoutLayer::with_status_code(
                axum::http::StatusCode::REQUEST_TIMEOUT,
                REQUEST_TIMEOUT,
            ))
            .with_state(Arc::clone(self))
    }
}

#[cfg(test)]
mod inbox_body_tests {
    use oxisoft_drive_crypto::keys::{AccountKemKey, FileKey};
    use oxisoft_drive_crypto::sign::SigningKey;
    use oxisoft_drive_proto::{
        AccountId, ChunkId, ChunkRef, CollectionId, DeviceId, InboxItem, InboxKind, InboxPayload,
        InboxTarget, Name, Signed,
    };
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    use super::inbox_item_body;

    /// The encoded size of a real item declaring `chunks` chunks, with a long name.
    fn encoded_item(chunks: u32) -> usize {
        let mut rng = ChaCha20Rng::from_seed([0x51; 32]);
        let kem = AccountKemKey::generate(&mut rng);
        let file_key = FileKey::generate(&mut rng);
        let name = Name::new(&"\u{1F4F7}".repeat(60)).unwrap();
        let mut payload = InboxPayload::new(&file_key, name, InboxKind::Video, u64::MAX, i64::MAX);
        payload.taken_ms = Some(i64::MAX);
        for n in 0..chunks {
            let mut id = [0xff; 32];
            id[..4].copy_from_slice(&n.to_le_bytes());
            payload.chunks.push(ChunkRef {
                id: ChunkId(oxisoft_drive_crypto::hash::Digest::from_bytes(id)),
                len: u32::MAX,
            });
        }
        let target = InboxTarget {
            account: AccountId::from_bytes([1; 16]),
            collection: CollectionId::from_bytes([2; 16]),
            device: DeviceId::from_bytes([3; 16]),
            kem_epoch: u32::MAX,
            chunk_epoch: u32::MAX,
        };
        let item =
            InboxItem::seal(&target, &kem.public_key(), &payload, &mut rng, u64::MAX).unwrap();
        let signed = Signed::sign(&SigningKey::generate(&mut rng), &item);
        minicbor::to_vec(&signed).unwrap().len()
    }

    #[test]
    fn an_item_at_the_batch_limit_fits_the_body_limit() {
        for max_batch in [1, 1000, 10_000, 40_000] {
            let size = encoded_item(max_batch);
            assert!(
                size <= inbox_item_body(max_batch),
                "{max_batch} chunks: {size} bytes over {}",
                inbox_item_body(max_batch)
            );
        }
        // Without the route's own limit, a long video would hit the 1 MiB small-body limit.
        assert!(encoded_item(14_000) > super::SMALL_BODY);
    }
}
