//! The HTTP API end to end (server HTTP §8): every endpoint and error code in process, on
//! SQLite and PostgreSQL, and the whole flow over a real socket, with events and the pairing
//! long poll.

#![cfg(test)]
#![expect(
    clippy::too_many_lines,
    reason = "each test is one end-to-end scenario"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use oxisoft_drive_chunking::{ChunkKeys, seal_chunk};
use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::keys::{
    AccountKemKey, AccountKey, AccountSigningKey, CollectionKey, DeviceIdentity,
};
use oxisoft_drive_crypto::sign::SignContext;
use oxisoft_drive_proto::api::{
    AccountCreated, AppendCommit, AppendResult, Challenge, ChallengeRequest, CollectionInfo,
    CreateAccount, CreateCollection, Devices, ErrorBody, ErrorCode, Event, Head, Keys, MacBytes,
    Missing, MissingRequest, PairingApproval, PairingCreated, PairingRequest, PairingState,
    PatchCollection, PutDevices, PutKeys, Recovery, ServerBytes, ServerInfo, Session,
    SessionRequest, StorageUsage,
};
use oxisoft_drive_proto::{
    AccountId, CertificateHash, ChunkId, ChunkRef, CollectionId, Commit, CommitDraft, ContentHash,
    DEVICE_FORMAT, DeviceCertificate, DeviceEntry, DeviceId, DeviceList, Envelope, EnvelopeKind,
    FileInfo, HeadAttestation, KemKeyPublication, NODE_FORMAT, Name, NodeId, NodeKind, NodePayload,
    NodeRecord, RecordContext, Signed, Version, auth_message,
};
use oxisoft_drive_server::{
    Api, ApiConfig, Clock, MemBlobStore, RateLimits, Service, ServiceError, Settings, Space, With,
};
use oxisoft_drive_server_store::MetaStore;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use tower::ServiceExt as _;

const ORIGIN: &str = "https://drive.example.test";
const DAY_MS: u64 = 86_400_000;

#[derive(Debug, Clone)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The API as these tests run it.
type TestApi<M> = Arc<Api<With<M, Arc<MemBlobStore>, TestClock, ChaCha20Rng>>>;

fn cbor<T: minicbor::Encode<()>>(value: &T) -> Vec<u8> {
    minicbor::to_vec(value).unwrap()
}

fn uncbor<T: for<'b> minicbor::Decode<'b, ()>>(bytes: &[u8]) -> T {
    minicbor::decode(bytes).unwrap()
}

/// What a device keeps: its keys, and its session once signed in.
struct Device {
    identity: DeviceIdentity,
    token: Option<String>,
}

impl Device {
    fn id(&self) -> DeviceId {
        DeviceId::from_key(&self.identity.verifying_key())
    }
}

/// An account as its devices know it.
struct Account {
    id: AccountId,
    key: AccountKey,
    signing: AccountSigningKey,
    kem: AccountKemKey,
    certificates: Vec<Signed<DeviceCertificate>>,
}

impl Account {
    fn certificate(&mut self, device: &Device, rng: &mut ChaCha20Rng) -> Signed<DeviceCertificate> {
        let certificate = DeviceCertificate::new(
            self.id,
            (
                device.identity.verifying_key(),
                device.identity.kem_public_key(),
            ),
            "device",
            &self.key.meta(),
            rng,
            1,
        )
        .unwrap();
        let signed = Signed::sign(self.signing.signing_key(), &certificate);
        self.certificates.push(signed.clone());
        signed
    }

    fn list(&self, version: u64, trusted: &[DeviceId], revoked: &[DeviceId]) -> Signed<DeviceList> {
        let devices = trusted
            .iter()
            .map(|device| {
                let signed = self
                    .certificates
                    .iter()
                    .find(|signed| signed.decode_unverified().unwrap().device == *device)
                    .unwrap();
                DeviceEntry {
                    device: *device,
                    certificate: CertificateHash(signed.hash()),
                }
            })
            .collect();
        Signed::sign(
            self.signing.signing_key(),
            &DeviceList {
                format: DEVICE_FORMAT,
                account: self.id,
                version,
                devices,
                revoked: revoked.to_vec(),
            },
        )
    }
}

/// An envelope with placeholder contents: the server never opens envelopes.
fn envelope(
    kind: EnvelopeKind,
    epoch: u32,
    device: Option<DeviceId>,
    collection: Option<CollectionId>,
) -> Envelope {
    Envelope {
        kind,
        epoch,
        device,
        collection,
        wrapped: vec![7; 40],
    }
}

/// A server in process, reached through its router.
struct Fixture<M: MetaStore + 'static> {
    api: TestApi<M>,
    blobs: Arc<MemBlobStore>,
    clock: TestClock,
    rng: ChaCha20Rng,
    _guard: Box<dyn std::any::Any + Send>,
}

struct Reply {
    status: StatusCode,
    retry_after: Option<String>,
    body: Vec<u8>,
}

impl Reply {
    fn ok<T: for<'b> minicbor::Decode<'b, ()>>(&self) -> T {
        assert!(
            self.status.is_success(),
            "{} {:?}",
            self.status,
            self.error()
        );
        uncbor(&self.body)
    }

    fn error(&self) -> Option<ErrorBody> {
        minicbor::decode(&self.body).ok()
    }

    fn code(&self) -> ErrorCode {
        self.error()
            .unwrap_or_else(|| panic!("no error body with {}", self.status))
            .code
    }
}

impl<M: MetaStore + 'static> Fixture<M> {
    fn new(
        store: M,
        guard: Box<dyn std::any::Any + Send>,
        limits: RateLimits,
        settings: Settings,
    ) -> Self {
        let clock = TestClock(Arc::new(AtomicU64::new(10 * DAY_MS)));
        let blobs = Arc::new(MemBlobStore::new());
        let service = Service::new(
            store,
            Arc::clone(&blobs),
            clock.clone(),
            ChaCha20Rng::seed_from_u64(1),
            settings,
        );
        let api = Api::new(
            service,
            ApiConfig {
                origin: ORIGIN.to_owned(),
                trusted_proxies: Vec::new(),
                limits,
            },
        );
        Self {
            api,
            blobs,
            clock,
            rng: ChaCha20Rng::seed_from_u64(2),
            _guard: guard,
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        content_type: &str,
        body: Vec<u8>,
    ) -> Reply {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        if !body.is_empty() {
            request = request.header("content-type", content_type);
        }
        let response = self
            .api
            .router()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let retry_after = response
            .headers()
            .get("retry-after")
            .map(|value| value.to_str().unwrap().to_owned());
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        Reply {
            status,
            retry_after,
            body,
        }
    }

    async fn call<T: minicbor::Encode<()>>(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&T>,
    ) -> Reply {
        self.send(
            method,
            path,
            token,
            "application/cbor",
            body.map_or_default(cbor),
        )
        .await
    }

    async fn get(&self, path: &str, token: Option<&str>) -> Reply {
        self.call::<()>(Method::GET, path, token, None).await
    }

    fn new_device(&mut self) -> Device {
        Device {
            identity: DeviceIdentity::generate(&mut self.rng),
            token: None,
        }
    }

    /// Creates an account with an invite; `device` is its first device.
    async fn create_account(&mut self, device: &Device) -> Account {
        let invite = self.api.service().create_invite(DAY_MS, "").await.unwrap();
        let mut account = Account {
            id: AccountId::random(&mut self.rng),
            key: AccountKey::generate(&mut self.rng, 0),
            signing: AccountSigningKey::generate(&mut self.rng),
            kem: AccountKemKey::generate(&mut self.rng),
            certificates: Vec::new(),
        };
        let request = self.account_request(&mut account, device, invite);
        let reply = self
            .call(Method::POST, "/v1/accounts", None, Some(&request))
            .await;
        assert_eq!(reply.ok::<AccountCreated>().account, account.id);
        account
    }

    fn account_request(
        &mut self,
        account: &mut Account,
        device: &Device,
        invite: String,
    ) -> CreateAccount {
        let first_device = account.certificate(device, &mut self.rng);
        CreateAccount {
            invite,
            account: account.id,
            signing_key: account.signing.verifying_key(),
            kem_key: Signed::sign(
                account.signing.signing_key(),
                &KemKeyPublication {
                    format: DEVICE_FORMAT,
                    account: account.id,
                    kem_key: account.kem.public_key(),
                },
            ),
            first_device,
            list: account.list(1, &[device.id()], &[]),
            envelopes: vec![
                envelope(EnvelopeKind::AccountKeyToDevice, 0, Some(device.id()), None),
                envelope(EnvelopeKind::AccountKeyToRecovery, 0, None, None),
                envelope(EnvelopeKind::AccountSigningKey, 0, None, None),
                envelope(EnvelopeKind::AccountKemKey, 0, None, None),
            ],
        }
    }

    async fn sign_in(&self, device: &mut Device) {
        let challenge: Challenge = self
            .call(
                Method::POST,
                "/v1/auth/challenge",
                None,
                Some(&ChallengeRequest {
                    device: device.id(),
                }),
            )
            .await
            .ok();
        let signature = device.identity.signing_key().sign(
            SignContext::AuthChallenge,
            &auth_message(ORIGIN, &challenge.nonce, device.id()),
        );
        let session: Session = self
            .call(
                Method::POST,
                "/v1/auth/session",
                None,
                Some(&SessionRequest {
                    device: device.id(),
                    nonce: challenge.nonce,
                    signature,
                }),
            )
            .await
            .ok();
        device.token = Some(session.token);
    }

    fn advance(&self, ms: u64) {
        self.clock.0.fetch_add(ms, Ordering::SeqCst);
    }
}

/// A commit by `device` of one record per node referencing `chunks`.
fn commit(
    device: &Device,
    key: &CollectionKey,
    collection: CollectionId,
    previous: Option<Head>,
    nodes: &[(u8, Vec<ChunkId>)],
    rng: &mut ChaCha20Rng,
) -> Commit {
    let seq = previous.map_or(1, |head| head.seq + 1);
    let context = RecordContext {
        collection,
        seq,
        epoch: 0,
    };
    let records: Vec<NodeRecord> = nodes
        .iter()
        .map(|(node, chunks)| {
            let payload = NodePayload {
                format: NODE_FORMAT,
                parent: None,
                name: Name::new(&format!("f{node}")).unwrap(),
                kind: NodeKind::File(FileInfo {
                    sealed: None,
                    size: 1,
                    mtime_ms: 1,
                    executable: false,
                    content_hash: ContentHash(hash::hash(&[*node])),
                    chunks: chunks
                        .iter()
                        .map(|id| ChunkRef { id: *id, len: 1 })
                        .collect(),
                }),
                version: Version {
                    device: device.id(),
                    counter: seq,
                },
                base: None,
                key: Some(oxisoft_drive_proto::RecordKey::new_file(rng)),
                key_gen: 0,
            };
            NodeRecord::seal(
                NodeId::from_bytes([*node; 16]),
                &payload,
                &key.meta(),
                &key.root(),
                rng,
                &context,
            )
            .unwrap()
        })
        .collect();
    Commit::create(
        device.identity.signing_key(),
        &CommitDraft {
            collection,
            seq,
            prev: previous.map(|head| head.hash),
            epoch: 0,
            time_ms: 1,
        },
        &records,
    )
}

// ── scenarios, run on every backend ─────────────────────────────────────────────────

async fn info_and_wire_errors<M: MetaStore + 'static>(f: Fixture<M>) {
    let info: ServerInfo = f.get("/v1/info", None).await.ok();
    assert_eq!(info.protocols, [oxisoft_drive_proto::api::PROTOCOL_VERSION]);
    assert_eq!(info.limits, Settings::default().limits);
    // Wrong content type, undecodable body, malformed ID, missing session.
    let wrong = f
        .send(
            Method::POST,
            "/v1/auth/challenge",
            None,
            "application/json",
            b"{}".to_vec(),
        )
        .await;
    assert_eq!(
        (wrong.status, wrong.code()),
        (StatusCode::UNSUPPORTED_MEDIA_TYPE, ErrorCode::Unsupported)
    );
    let garbage = f
        .send(
            Method::POST,
            "/v1/auth/challenge",
            None,
            "application/cbor",
            vec![0xff, 0x00],
        )
        .await;
    assert_eq!(garbage.code(), ErrorCode::BadRequest);
    assert_eq!(
        f.get("/v1/accounts/zz/recovery", None).await.code(),
        ErrorCode::BadRequest
    );
    let unsigned = f.get("/v1/devices", None).await;
    assert_eq!(
        (unsigned.status, unsigned.code()),
        (StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized)
    );
    assert_eq!(
        f.get("/v1/devices", Some("nonsense")).await.code(),
        ErrorCode::Unauthorized
    );
}

async fn accounts_and_sign_in<M: MetaStore + 'static>(mut f: Fixture<M>) {
    let mut first = f.new_device();
    let mut account = Account {
        id: AccountId::random(&mut f.rng),
        key: AccountKey::generate(&mut f.rng, 0),
        signing: AccountSigningKey::generate(&mut f.rng),
        kem: AccountKemKey::generate(&mut f.rng),
        certificates: Vec::new(),
    };
    // An unknown invite.
    let request = f.account_request(&mut account, &first, "no such invite".into());
    let refused = f
        .call(Method::POST, "/v1/accounts", None, Some(&request))
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (StatusCode::FORBIDDEN, ErrorCode::Forbidden)
    );
    // A list that trusts no device.
    let invite = f.api.service().create_invite(DAY_MS, "").await.unwrap();
    let mut bad = CreateAccount {
        invite: invite.clone(),
        ..request.clone()
    };
    bad.list = account.list(1, &[], &[]);
    assert_eq!(
        f.call(Method::POST, "/v1/accounts", None, Some(&bad))
            .await
            .code(),
        ErrorCode::BadRequest
    );
    // Each first-list rule on its own (DR-73): a list naming another account, and a list
    // that is not version 1, both trusting exactly the first device.
    let first_list = account
        .list(1, &[first.id()], &[])
        .decode_unverified()
        .unwrap();
    for list in [
        DeviceList {
            account: AccountId::random(&mut f.rng),
            ..first_list.clone()
        },
        DeviceList {
            version: 2,
            ..first_list.clone()
        },
    ] {
        let mut bad = CreateAccount {
            invite: invite.clone(),
            ..request.clone()
        };
        bad.list = Signed::sign(account.signing.signing_key(), &list);
        // Straight to the service: the HTTP limit of 5 new accounts a minute is not under test.
        let refused = f.api.service().create_account_by_invite(&bad).await;
        assert!(
            matches!(refused, Err(ServiceError::Invalid(_))),
            "{refused:?}"
        );
    }
    // Each envelope rule on its own (DR-73): a kind a new account can't have, an epoch
    // other than 0, an envelope for a collection.
    for extra in [
        envelope(EnvelopeKind::OlderAccountKey, 0, None, None),
        envelope(EnvelopeKind::AccountKeyToRecovery, 1, None, None),
        envelope(
            EnvelopeKind::AccountKeyToRecovery,
            0,
            None,
            Some(CollectionId::random(&mut f.rng)),
        ),
    ] {
        let mut bad = CreateAccount {
            invite: invite.clone(),
            ..request.clone()
        };
        bad.envelopes.push(extra);
        // Straight to the service: the HTTP limit of 5 new accounts a minute is not under test.
        let refused = f.api.service().create_account_by_invite(&bad).await;
        assert!(
            matches!(refused, Err(ServiceError::Invalid(_))),
            "{refused:?}"
        );
    }
    let good = CreateAccount {
        invite: invite.clone(),
        ..request
    };
    assert_eq!(
        f.call(Method::POST, "/v1/accounts", None, Some(&good))
            .await
            .ok::<AccountCreated>()
            .account,
        account.id
    );
    // The invite is used up.
    assert_eq!(
        f.call(Method::POST, "/v1/accounts", None, Some(&good))
            .await
            .code(),
        ErrorCode::Forbidden
    );

    // A wrong signature, an unknown device, a reused nonce: all refused.
    let challenge: Challenge = f
        .call(
            Method::POST,
            "/v1/auth/challenge",
            None,
            Some(&ChallengeRequest { device: first.id() }),
        )
        .await
        .ok();
    let stranger = f.new_device();
    let forged = stranger.identity.signing_key().sign(
        SignContext::AuthChallenge,
        &auth_message(ORIGIN, &challenge.nonce, first.id()),
    );
    let session = |nonce, signature| SessionRequest {
        device: first.id(),
        nonce,
        signature,
    };
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/auth/session",
            None,
            Some(&session(challenge.nonce, forged))
        )
        .await
        .code(),
        ErrorCode::Unauthorized
    );
    // The failed attempt used the challenge up.
    let genuine = first.identity.signing_key().sign(
        SignContext::AuthChallenge,
        &auth_message(ORIGIN, &challenge.nonce, first.id()),
    );
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/auth/session",
            None,
            Some(&session(challenge.nonce, genuine))
        )
        .await
        .code(),
        ErrorCode::Unauthorized
    );
    // Signed for another server.
    let challenge: Challenge = f
        .call(
            Method::POST,
            "/v1/auth/challenge",
            None,
            Some(&ChallengeRequest { device: first.id() }),
        )
        .await
        .ok();
    let elsewhere = first.identity.signing_key().sign(
        SignContext::AuthChallenge,
        &auth_message("https://evil.example", &challenge.nonce, first.id()),
    );
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/auth/session",
            None,
            Some(&session(challenge.nonce, elsewhere))
        )
        .await
        .code(),
        ErrorCode::Unauthorized
    );
    // A nonce the server never handed out, even when properly signed (DR-73).
    let _: Challenge = f
        .call(
            Method::POST,
            "/v1/auth/challenge",
            None,
            Some(&ChallengeRequest { device: first.id() }),
        )
        .await
        .ok();
    let made_up = [7; 32];
    let signed = first.identity.signing_key().sign(
        SignContext::AuthChallenge,
        &auth_message(ORIGIN, &made_up, first.id()),
    );
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/auth/session",
            None,
            Some(&session(made_up, signed))
        )
        .await
        .code(),
        ErrorCode::Unauthorized
    );
    // A challenge answered at the very millisecond it expires (DR-73).
    let late: Challenge = f
        .call(
            Method::POST,
            "/v1/auth/challenge",
            None,
            Some(&ChallengeRequest { device: first.id() }),
        )
        .await
        .ok();
    f.advance(Settings::default().challenge_ms);
    let signed = first.identity.signing_key().sign(
        SignContext::AuthChallenge,
        &auth_message(ORIGIN, &late.nonce, first.id()),
    );
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/auth/session",
            None,
            Some(&session(late.nonce, signed))
        )
        .await
        .code(),
        ErrorCode::Unauthorized
    );
    // Unknown devices get a challenge they can't use.
    let unknown: Challenge = f
        .call(
            Method::POST,
            "/v1/auth/challenge",
            None,
            Some(&ChallengeRequest {
                device: stranger.id(),
            }),
        )
        .await
        .ok();
    let answer = stranger.identity.signing_key().sign(
        SignContext::AuthChallenge,
        &auth_message(ORIGIN, &unknown.nonce, stranger.id()),
    );
    let request = SessionRequest {
        device: stranger.id(),
        nonce: unknown.nonce,
        signature: answer,
    };
    assert_eq!(
        f.call(Method::POST, "/v1/auth/session", None, Some(&request))
            .await
            .code(),
        ErrorCode::Unauthorized
    );

    f.sign_in(&mut first).await;
    let devices: Devices = f.get("/v1/devices", first.token.as_deref()).await.ok();
    assert_eq!(devices.certificates.len(), 1);
    // Sessions expire.
    f.advance(Settings::default().session_ms);
    assert_eq!(
        f.get("/v1/devices", first.token.as_deref()).await.code(),
        ErrorCode::Unauthorized
    );
}

async fn devices_keys_pairing_and_recovery<M: MetaStore + 'static>(mut f: Fixture<M>) {
    let mut first = f.new_device();
    let mut account = f.create_account(&first).await;
    f.sign_in(&mut first).await;
    let token = first.token.clone();

    // A new device asks to pair; the first device checks its keys and approves.
    let mut second = f.new_device();
    let request = PairingRequest {
        verifying_key: second.identity.verifying_key(),
        kem_key: second.identity.kem_public_key(),
    };
    let created: PairingCreated = f
        .call(Method::POST, "/v1/pairings", None, Some(&request))
        .await
        .ok();
    let path = format!("/v1/pairings/{}", hex(created.pairing.as_bytes()));
    // Without `wait` (or with `wait=0`) a pending pairing answers at once, no long poll.
    let started = std::time::Instant::now();
    let pending: PairingState = f.get(&format!("{path}?wait=0"), None).await.ok();
    assert_eq!(pending, PairingState::Pending(Box::new(request.clone())));
    let pending: PairingState = f.get(&path, None).await.ok();
    assert_eq!(pending, PairingState::Pending(Box::new(request.clone())));
    assert!(started.elapsed() < std::time::Duration::from_millis(900));
    let certificate = account.certificate(&second, &mut f.rng);
    let approval = PairingApproval {
        account: account.id,
        signing_key: account.signing.verifying_key(),
        certificate: certificate.clone(),
        envelopes: vec![envelope(
            EnvelopeKind::AccountKeyToDevice,
            0,
            Some(second.id()),
            None,
        )],
        mac: MacBytes([1; 32]),
    };
    // Not before the device is in the list.
    assert_eq!(
        f.call(
            Method::POST,
            &format!("{path}/approve"),
            token.as_deref(),
            Some(&approval)
        )
        .await
        .code(),
        ErrorCode::BadRequest
    );
    let put = PutDevices {
        list: account.list(2, &[first.id(), second.id()], &[]),
        new_certificates: vec![certificate],
        envelopes: vec![envelope(
            EnvelopeKind::AccountKeyToDevice,
            0,
            Some(second.id()),
            None,
        )],
    };
    // Only account keys, not for a collection (DR-73): each rule on its own.
    for stray in [
        envelope(
            EnvelopeKind::AccountKeyToRecovery,
            0,
            Some(second.id()),
            None,
        ),
        envelope(
            EnvelopeKind::AccountKeyToDevice,
            0,
            Some(second.id()),
            Some(CollectionId::random(&mut f.rng)),
        ),
    ] {
        let bad = PutDevices {
            envelopes: vec![stray],
            ..put.clone()
        };
        assert_eq!(
            f.call(Method::PUT, "/v1/devices", token.as_deref(), Some(&bad))
                .await
                .code(),
            ErrorCode::BadRequest
        );
    }
    let devices: Devices = f
        .call(Method::PUT, "/v1/devices", token.as_deref(), Some(&put))
        .await
        .ok();
    assert_eq!(devices.certificates.len(), 2);
    // The same version again is stale: fetch and retry.
    assert_eq!(
        f.call(Method::PUT, "/v1/devices", token.as_deref(), Some(&put))
            .await
            .code(),
        ErrorCode::Conflict
    );
    // An approval naming another account, with this account's signing key (DR-73).
    let elsewhere = PairingApproval {
        account: AccountId::random(&mut f.rng),
        ..approval.clone()
    };
    assert_eq!(
        f.call(
            Method::POST,
            &format!("{path}/approve"),
            token.as_deref(),
            Some(&elsewhere)
        )
        .await
        .code(),
        ErrorCode::Forbidden
    );
    // A certificate for the right verifying key but another KEM key (DR-73).
    let other_kem = DeviceCertificate::new(
        account.id,
        (
            second.identity.verifying_key(),
            f.new_device().identity.kem_public_key(),
        ),
        "device",
        &account.key.meta(),
        &mut f.rng,
        1,
    )
    .unwrap();
    let swapped = PairingApproval {
        certificate: Signed::sign(account.signing.signing_key(), &other_kem),
        ..approval.clone()
    };
    assert_eq!(
        f.call(
            Method::POST,
            &format!("{path}/approve"),
            token.as_deref(),
            Some(&swapped)
        )
        .await
        .code(),
        ErrorCode::BadRequest
    );
    assert_eq!(
        f.call(
            Method::POST,
            &format!("{path}/approve"),
            token.as_deref(),
            Some(&approval)
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    let approved: PairingState = f.get(&path, None).await.ok();
    assert_eq!(approved, PairingState::Approved(Box::new(approval.clone())));
    assert_eq!(
        f.call(
            Method::POST,
            &format!("{path}/approve"),
            token.as_deref(),
            Some(&approval)
        )
        .await
        .code(),
        ErrorCode::NotFound
    );

    // The new device signs in and sees its own keys only.
    f.sign_in(&mut second).await;
    let keys: Keys = f.get("/v1/keys", second.token.as_deref()).await.ok();
    assert!(keys.envelopes.iter().any(|e| e.device == Some(second.id())));
    assert!(!keys.envelopes.iter().any(|e| e.device == Some(first.id())));
    assert!(
        !keys
            .envelopes
            .iter()
            .any(|e| e.kind == EnvelopeKind::AccountKeyToRecovery)
    );

    // A new epoch needs every trusted device, recovery and the older key.
    let partial = PutKeys {
        epoch: 1,
        envelopes: vec![envelope(
            EnvelopeKind::AccountKeyToDevice,
            1,
            Some(first.id()),
            None,
        )],
    };
    assert_eq!(
        f.call(Method::PUT, "/v1/keys", token.as_deref(), Some(&partial))
            .await
            .code(),
        ErrorCode::BadRequest
    );
    // Each part on its own (DR-73): the second device's key, the recovery envelope, the
    // older key.
    for missing in [
        (EnvelopeKind::AccountKeyToDevice, Some(second.id())),
        (EnvelopeKind::AccountKeyToRecovery, None),
        (EnvelopeKind::OlderAccountKey, None),
    ] {
        let envelopes = [
            envelope(EnvelopeKind::AccountKeyToDevice, 1, Some(first.id()), None),
            envelope(EnvelopeKind::AccountKeyToDevice, 1, Some(second.id()), None),
            envelope(EnvelopeKind::AccountKeyToRecovery, 1, None, None),
            envelope(EnvelopeKind::OlderAccountKey, 1, None, None),
        ]
        .into_iter()
        .filter(|e| (e.kind, e.device) != missing)
        .collect();
        assert_eq!(
            f.call(
                Method::PUT,
                "/v1/keys",
                token.as_deref(),
                Some(&PutKeys {
                    epoch: 1,
                    envelopes
                })
            )
            .await
            .code(),
            ErrorCode::BadRequest,
            "{missing:?}"
        );
    }
    let full = PutKeys {
        epoch: 1,
        envelopes: vec![
            envelope(EnvelopeKind::AccountKeyToDevice, 1, Some(first.id()), None),
            envelope(EnvelopeKind::AccountKeyToDevice, 1, Some(second.id()), None),
            envelope(EnvelopeKind::AccountKeyToRecovery, 1, None, None),
            envelope(EnvelopeKind::OlderAccountKey, 1, None, None),
        ],
    };
    let keys: Keys = f
        .call(Method::PUT, "/v1/keys", token.as_deref(), Some(&full))
        .await
        .ok();
    assert!(keys.envelopes.iter().any(|e| e.epoch == 1));
    assert_eq!(
        f.call(Method::PUT, "/v1/keys", token.as_deref(), Some(&full))
            .await
            .code(),
        ErrorCode::Conflict
    );

    // Revoking the second device ends its session at once.
    let revoke = PutDevices {
        list: account.list(3, &[first.id()], &[second.id()]),
        new_certificates: Vec::new(),
        envelopes: Vec::new(),
    };
    let _: Devices = f
        .call(Method::PUT, "/v1/devices", token.as_deref(), Some(&revoke))
        .await
        .ok();
    assert_eq!(
        f.get("/v1/keys", second.token.as_deref()).await.code(),
        ErrorCode::Unauthorized
    );

    // Recovery: the envelopes needed to restore, then a list put with no session.
    let recovery: Recovery = f
        .get(
            &format!("/v1/accounts/{}/recovery", hex(account.id.as_bytes())),
            None,
        )
        .await
        .ok();
    assert_eq!(recovery.account_key.epoch, 1);
    // The right kinds, not just the newest envelopes (DR-73).
    assert_eq!(
        recovery.account_key.kind,
        EnvelopeKind::AccountKeyToRecovery
    );
    assert_eq!(recovery.signing_key.kind, EnvelopeKind::AccountSigningKey);
    assert_eq!(recovery.signing_public, account.signing.verifying_key());
    assert_eq!(
        f.get(&format!("/v1/accounts/{}/recovery", hex(&[3; 16])), None)
            .await
            .code(),
        ErrorCode::NotFound
    );
    let restored = f.new_device();
    let certificate = account.certificate(&restored, &mut f.rng);
    let by_recovery = PutDevices {
        list: account.list(4, &[first.id(), restored.id()], &[second.id()]),
        new_certificates: vec![certificate],
        envelopes: vec![envelope(
            EnvelopeKind::AccountKeyToDevice,
            1,
            Some(restored.id()),
            None,
        )],
    };
    let devices: Devices = f
        .call(Method::PUT, "/v1/devices", None, Some(&by_recovery))
        .await
        .ok();
    // The two trusted devices plus the revoked one: clients keep its key (DR-137).
    assert_eq!(devices.certificates.len(), 3);
    assert!(
        devices
            .certificates
            .iter()
            .any(|signed| { signed.decode_unverified().unwrap().device == second.id() })
    );
    // A list signed by anyone else gets nowhere.
    let stranger = AccountSigningKey::generate(&mut f.rng);
    let forged = PutDevices {
        list: Signed::sign(
            stranger.signing_key(),
            &account
                .list(5, &[first.id()], &[second.id()])
                .decode_unverified()
                .unwrap(),
        ),
        new_certificates: Vec::new(),
        envelopes: Vec::new(),
    };
    assert_eq!(
        f.call(Method::PUT, "/v1/devices", None, Some(&forged))
            .await
            .code(),
        ErrorCode::BadRequest
    );
    // A pending pairing approved at the very millisecond it expires is gone (DR-73);
    // the approval is for other keys, so only the expiry check answers NotFound.
    let third = f.new_device();
    let late: PairingCreated = f
        .call(
            Method::POST,
            "/v1/pairings",
            None,
            Some(&PairingRequest {
                verifying_key: third.identity.verifying_key(),
                kem_key: third.identity.kem_public_key(),
            }),
        )
        .await
        .ok();
    let late_path = format!("/v1/pairings/{}", hex(late.pairing.as_bytes()));
    // Unknown and expired pairings.
    f.advance(Settings::default().pairing_ms);
    assert_eq!(
        f.get(&path, None).await.ok::<PairingState>(),
        PairingState::Expired
    );
    assert_eq!(
        f.call(
            Method::POST,
            &format!("{late_path}/approve"),
            token.as_deref(),
            Some(&approval)
        )
        .await
        .code(),
        ErrorCode::NotFound
    );
}

async fn collections_commits_and_chunks<M: MetaStore + 'static>(mut f: Fixture<M>) {
    let mut device = f.new_device();
    let _account = f.create_account(&device).await;
    f.sign_in(&mut device).await;
    let token = device.token.clone();
    let key = CollectionKey::generate(&mut f.rng, 0);
    let collection = CollectionId::random(&mut f.rng);
    let base = format!("/v1/collections/{}", hex(collection.as_bytes()));

    // A key that isn't this collection's is refused.
    let wrong = CreateCollection {
        id: collection,
        key: envelope(
            EnvelopeKind::CollectionKey,
            0,
            None,
            Some(CollectionId::from_bytes([1; 16])),
        ),
        config: vec![1],
    };
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/collections",
            token.as_deref(),
            Some(&wrong)
        )
        .await
        .code(),
        ErrorCode::BadRequest
    );
    let create = CreateCollection {
        id: collection,
        key: envelope(EnvelopeKind::CollectionKey, 0, None, Some(collection)),
        config: vec![1],
    };
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/collections",
            token.as_deref(),
            Some(&create)
        )
        .await
        .status,
        StatusCode::CREATED
    );
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/collections",
            token.as_deref(),
            Some(&create)
        )
        .await
        .code(),
        ErrorCode::Conflict
    );

    // Chunks: which are missing, then uploads under the lease.
    let file = oxisoft_drive_crypto::keys::FileKey::generate(&mut f.rng);
    let sealed = seal_chunk(
        &ChunkKeys::new(&file, key.epoch()),
        &mut f.rng,
        collection.as_bytes(),
        b"hello",
    )
    .unwrap();
    let chunk = ChunkId(sealed.id);
    let missing: Missing = f
        .call(
            Method::POST,
            &format!("{base}/chunks/missing"),
            token.as_deref(),
            Some(&MissingRequest { ids: vec![chunk] }),
        )
        .await
        .ok();
    assert_eq!(missing.ids, [chunk]);
    let chunk_path = format!("{base}/chunks/{}", hex(chunk.0.as_bytes()));
    let no_lease = f
        .send(
            Method::PUT,
            &chunk_path,
            token.as_deref(),
            "application/octet-stream",
            sealed.object.clone(),
        )
        .await;
    assert_eq!(no_lease.code(), ErrorCode::BadRequest);
    let upload = format!("{chunk_path}?lease={}", hex(missing.lease.as_bytes()));
    assert_eq!(
        f.send(
            Method::PUT,
            &upload,
            token.as_deref(),
            "application/cbor",
            sealed.object.clone()
        )
        .await
        .code(),
        ErrorCode::Unsupported
    );
    assert_eq!(
        f.send(
            Method::PUT,
            &upload,
            token.as_deref(),
            "application/octet-stream",
            sealed.object.clone()
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    let object = f.get(&chunk_path, token.as_deref()).await;
    assert_eq!(
        (object.status, object.body),
        (StatusCode::OK, sealed.object.clone())
    );

    // Commits: append, conflict with the head in the body, list.
    let first = commit(
        &device,
        &key,
        collection,
        None,
        &[(1, vec![chunk])],
        &mut f.rng,
    );
    let appended: AppendResult = f
        .call(
            Method::POST,
            &format!("{base}/commits"),
            token.as_deref(),
            Some(&AppendCommit {
                expected: None,
                commit: first.clone(),
            }),
        )
        .await
        .ok();
    let AppendResult::Appended(head) = appended else {
        panic!("not appended: {appended:?}");
    };
    let stale = commit(
        &device,
        &key,
        collection,
        None,
        &[(2, Vec::new())],
        &mut f.rng,
    );
    let conflict = f
        .call(
            Method::POST,
            &format!("{base}/commits"),
            token.as_deref(),
            Some(&AppendCommit {
                expected: None,
                commit: stale,
            }),
        )
        .await;
    assert_eq!(
        (conflict.status, conflict.error().unwrap().head),
        (StatusCode::CONFLICT, Some(head))
    );
    assert_eq!(
        f.get(&format!("{base}/head"), token.as_deref())
            .await
            .ok::<Option<Head>>(),
        Some(head)
    );
    let listed: oxisoft_drive_proto::api::Commits = f
        .get(
            &format!("{base}/commits?after=0&limit=10"),
            token.as_deref(),
        )
        .await
        .ok();
    assert_eq!(listed.commits, [first]);
    assert_eq!(
        f.get(&format!("{base}/commits?after=x"), token.as_deref())
            .await
            .code(),
        ErrorCode::BadRequest
    );

    // Attestations.
    let attestation = Signed::sign(
        device.identity.signing_key(),
        &HeadAttestation {
            format: DEVICE_FORMAT,
            collection,
            seq: head.seq,
            hash: head.hash,
            device: device.id(),
            time_ms: 5,
        },
    );
    assert_eq!(
        f.call(
            Method::POST,
            &format!("{base}/heads"),
            token.as_deref(),
            Some(&attestation)
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    let attested: Vec<Signed<HeadAttestation>> =
        f.get(&format!("{base}/heads"), token.as_deref()).await.ok();
    assert_eq!(attested, std::slice::from_ref(&attestation));
    // DR-73: signed by the caller, but stating another collection or another device: each
    // mismatch alone is refused, and nothing is stored.
    let stranger = DeviceId::from_key(&DeviceIdentity::generate(&mut f.rng).verifying_key());
    for (stated_collection, stated_device) in [
        (CollectionId::from_bytes([1; 16]), device.id()),
        (collection, stranger),
    ] {
        let forged = Signed::sign(
            device.identity.signing_key(),
            &HeadAttestation {
                format: DEVICE_FORMAT,
                collection: stated_collection,
                seq: head.seq,
                hash: head.hash,
                device: stated_device,
                time_ms: 6,
            },
        );
        assert_eq!(
            f.call(
                Method::POST,
                &format!("{base}/heads"),
                token.as_deref(),
                Some(&forged)
            )
            .await
            .code(),
            ErrorCode::BadRequest
        );
    }
    let attested: Vec<Signed<HeadAttestation>> =
        f.get(&format!("{base}/heads"), token.as_deref()).await.ok();
    assert_eq!(attested, [attestation]);

    // Listing, changing, trashing.
    let listed: Vec<CollectionInfo> = f.get("/v1/collections", token.as_deref()).await.ok();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (listed[0].keys.len(), listed[0].head, listed[0].usage),
        (1, Some(head), sealed.object.len() as u64)
    );
    // DR-73: with a second collection, each lists only its own key.
    let other = CollectionId::random(&mut f.rng);
    let create_other = CreateCollection {
        id: other,
        key: envelope(EnvelopeKind::CollectionKey, 0, None, Some(other)),
        config: vec![2],
    };
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/collections",
            token.as_deref(),
            Some(&create_other)
        )
        .await
        .status,
        StatusCode::CREATED
    );
    let listed: Vec<CollectionInfo> = f.get("/v1/collections", token.as_deref()).await.ok();
    assert_eq!(listed.len(), 2);
    for info in &listed {
        let owners: Vec<_> = info.keys.iter().map(|key| key.collection).collect();
        assert_eq!(owners, [Some(info.id)]);
    }
    let other_path = format!("/v1/collections/{}", hex(other.as_bytes()));
    assert_eq!(
        f.call::<()>(Method::DELETE, &other_path, token.as_deref(), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let patch = PatchCollection {
        retention_days: Some(2),
        config: None,
    };
    assert_eq!(
        f.call(Method::PATCH, &base, token.as_deref(), Some(&patch))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.get("/v1/collections", token.as_deref())
            .await
            .ok::<Vec<CollectionInfo>>()[0]
            .retention_days,
        2
    );
    assert_eq!(
        f.call::<()>(Method::DELETE, &base, token.as_deref(), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.get(&format!("{base}/head"), token.as_deref())
            .await
            .code(),
        ErrorCode::NotFound
    );
    assert_eq!(
        f.get("/v1/collections", token.as_deref())
            .await
            .ok::<Vec<CollectionInfo>>(),
        [] as [CollectionInfo; 0]
    );
    // After the retention the trash is emptied, its chunk is marked, and it is collected a
    // grace period later.
    f.advance(3 * DAY_MS);
    let report = f.api.service().collect_garbage().await.unwrap();
    assert_eq!(
        (report.collections, report.marked, report.chunks),
        (1, 1, 0)
    );
    f.advance(Settings::default().garbage_grace_ms);
    let report = f.api.service().collect_garbage().await.unwrap();
    assert_eq!((report.collections, report.chunks), (0, 1));
}

/// `Retry-After` of a limited request: never earlier than the limiter allows. `interval_s` is
/// the quota's replenish interval, `since` was taken before the first counted request, so the
/// real wait is at least `interval_s` minus the time passed since then.
fn assert_retry_after(reply: &Reply, interval_s: u64, since: std::time::Instant) {
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited)
    );
    let seconds: u64 = reply.retry_after.as_deref().unwrap().parse().unwrap();
    assert!(seconds <= interval_s + 1, "{seconds} s");
    // Rounded up: whole seconds below the real wait would send the client back too early.
    #[expect(clippy::cast_precision_loss, reason = "small numbers")]
    let earliest = interval_s as f64 - since.elapsed().as_secs_f64();
    #[expect(clippy::cast_precision_loss, reason = "small numbers")]
    let told = seconds as f64;
    assert!(told >= earliest, "{seconds} s < {earliest} s");
}

async fn limits<M: MetaStore + 'static>(mut f: Fixture<M>) {
    let api = format!("{:?}", f.api);
    assert!(api.starts_with("Api {") && api.contains(ORIGIN), "{api}");
    // Two requests a minute for `info` (see the fixture's limits): one every 30 s.
    let since = std::time::Instant::now();
    assert_eq!(f.get("/v1/info", None).await.status, StatusCode::OK);
    assert_eq!(f.get("/v1/info", None).await.status, StatusCode::OK);
    assert_retry_after(&f.get("/v1/info", None).await, 30, since);
    // Small bodies (1 MiB) on the other endpoints: 3 KiB of garbage reaches the decoder, a
    // body past 1 MiB is refused by the limit.
    let garbage = |len| vec![0xff_u8; len];
    let reply = f
        .send(
            Method::POST,
            "/v1/auth/challenge",
            None,
            "application/cbor",
            garbage(3 * 1024),
        )
        .await;
    assert_eq!(reply.code(), ErrorCode::BadRequest);
    let reply = f
        .send(
            Method::POST,
            "/v1/auth/challenge",
            None,
            "application/cbor",
            garbage(1024 * 1024 + 1),
        )
        .await;
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::TooLarge)
    );
    // Four requests a minute per signed-in device: one every 15 s.
    let since = std::time::Instant::now();
    let mut device = f.new_device();
    let _account = f.create_account(&device).await;
    f.sign_in(&mut device).await;
    // Commits may carry the commit limit (100 000 bytes here) plus 64 KiB of framing: a body of
    // exactly that size reaches the decoder, one byte more is refused by the limit.
    let commits = format!("/v1/collections/{}/commits", hex(&[1; 16]));
    let reply = f
        .send(
            Method::POST,
            &commits,
            device.token.as_deref(),
            "application/cbor",
            garbage(100_000 + 64 * 1024),
        )
        .await;
    assert_eq!(reply.code(), ErrorCode::BadRequest);
    let reply = f
        .send(
            Method::POST,
            &commits,
            device.token.as_deref(),
            "application/cbor",
            garbage(100_000 + 64 * 1024 + 1),
        )
        .await;
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::TooLarge)
    );
    let path = format!(
        "/v1/collections/{}/chunks/{}?lease={}",
        hex(&[1; 16]),
        hex(&[2; 32]),
        hex(&[3; 16])
    );
    let big = f
        .send(
            Method::PUT,
            &path,
            device.token.as_deref(),
            "application/octet-stream",
            vec![0; 2048],
        )
        .await;
    assert_eq!(
        (big.status, big.code()),
        (StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::TooLarge)
    );
    // The device has used up its four requests by now, give or take one.
    let mut limited = None;
    for _ in 0..3 {
        let reply = f.get("/v1/collections", device.token.as_deref()).await;
        if reply.status == StatusCode::TOO_MANY_REQUESTS {
            limited = Some(reply);
            break;
        }
        assert_eq!(reply.status, StatusCode::OK);
    }
    assert_retry_after(&limited.expect("the device limit holds"), 15, since);
    f.api.forget_idle_clients();
}

/// A fresh sign-in challenge for `device`.
async fn challenge<M: MetaStore + 'static>(f: &Fixture<M>, device: DeviceId) -> [u8; 32] {
    let request = ChallengeRequest { device };
    f.call(Method::POST, "/v1/auth/challenge", None, Some(&request))
        .await
        .ok::<Challenge>()
        .nonce
}

/// Remote wipe over HTTP (DR-124): the keeper revokes the lost device and stores a wipe; the
/// lost device, which can no longer sign in, fetches it with a signed challenge and verifies
/// it; a trusted or unknown device and a bad answer get the same 401.
async fn remote_wipe<M: MetaStore + 'static>(mut f: Fixture<M>) {
    use oxisoft_drive_proto::DeviceWipe;
    use oxisoft_drive_proto::api::{PutWipe, WipeAnswer, WipeRequest};
    let mut keeper = f.new_device();
    let mut account = f.create_account(&keeper).await;
    f.sign_in(&mut keeper).await;
    let mut lost = f.new_device();
    let certificate = account.certificate(&lost, &mut f.rng);
    let put = PutDevices {
        list: account.list(2, &[keeper.id(), lost.id()], &[]),
        new_certificates: vec![certificate],
        envelopes: vec![],
    };
    let _: Devices = f
        .call(
            Method::PUT,
            "/v1/devices",
            keeper.token.as_deref(),
            Some(&put),
        )
        .await
        .ok();
    f.sign_in(&mut lost).await;
    let path = format!("/v1/devices/{}/wipe", hex(lost.id().as_bytes()));
    let ask = |device: &Device, nonce: [u8; 32], signer: &Device| WipeRequest {
        nonce,
        signature: signer.identity.signing_key().sign(
            SignContext::AuthChallenge,
            &auth_message(ORIGIN, &nonce, device.id()),
        ),
    };
    // Still trusted: the same 401 as a failed sign-in.
    let nonce = challenge(&f, lost.id()).await;
    assert_eq!(
        f.call(Method::POST, &path, None, Some(&ask(&lost, nonce, &lost)))
            .await
            .code(),
        ErrorCode::Unauthorized
    );

    // Revoke: the lost device's session ends at once.
    let revoking = account.list(3, &[keeper.id()], &[lost.id()]);
    let put = PutDevices {
        list: revoking.clone(),
        new_certificates: vec![],
        envelopes: vec![],
    };
    let _: Devices = f
        .call(
            Method::PUT,
            "/v1/devices",
            keeper.token.as_deref(),
            Some(&put),
        )
        .await
        .ok();
    assert_eq!(
        f.get("/v1/keys", lost.token.as_deref()).await.code(),
        ErrorCode::Unauthorized
    );
    let nonce = challenge(&f, lost.id()).await;
    let revoked: WipeAnswer = f
        .call(Method::POST, &path, None, Some(&ask(&lost, nonce, &lost)))
        .await
        .ok();
    assert_eq!(revoked, WipeAnswer::Revoked(Box::new(revoking.clone())));

    let wipe = DeviceWipe::new(
        &revoking.decode_unverified().unwrap(),
        lost.id(),
        keeper.id(),
        true,
        &mut f.rng,
        1,
    )
    .unwrap();
    let body = PutWipe {
        wipe: Signed::sign(keeper.identity.signing_key(), &wipe),
    };
    // No session: refused. Signed by the lost device's own key: refused.
    assert_eq!(
        f.call(Method::PUT, &path, None, Some(&body)).await.code(),
        ErrorCode::Unauthorized
    );
    let forged = PutWipe {
        wipe: Signed::sign(lost.identity.signing_key(), &wipe),
    };
    assert_eq!(
        f.call(Method::PUT, &path, keeper.token.as_deref(), Some(&forged))
            .await
            .code(),
        ErrorCode::BadRequest
    );
    assert_eq!(
        f.call(Method::PUT, &path, keeper.token.as_deref(), Some(&body))
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    let nonce = challenge(&f, lost.id()).await;
    let answer: WipeAnswer = f
        .call(Method::POST, &path, None, Some(&ask(&lost, nonce, &lost)))
        .await
        .ok();
    let WipeAnswer::Wipe(order) = answer else {
        panic!("expected the wipe");
    };
    let verified = DeviceWipe::verify(
        &order.wipe,
        account.id,
        &account.signing.verifying_key(),
        &order.issuer,
        &order.list,
    )
    .unwrap();
    assert_eq!(verified, wipe);
    // The same answer again (replayed challenge), another key, the trusted keeper and an
    // unknown device: all the same 401, no oracle.
    assert_eq!(
        f.call(Method::POST, &path, None, Some(&ask(&lost, nonce, &lost)))
            .await
            .code(),
        ErrorCode::Unauthorized
    );
    let nonce = challenge(&f, lost.id()).await;
    assert_eq!(
        f.call(Method::POST, &path, None, Some(&ask(&lost, nonce, &keeper)))
            .await
            .code(),
        ErrorCode::Unauthorized
    );
    let keeper_path = format!("/v1/devices/{}/wipe", hex(keeper.id().as_bytes()));
    let nonce = challenge(&f, keeper.id()).await;
    assert_eq!(
        f.call(
            Method::POST,
            &keeper_path,
            None,
            Some(&ask(&keeper, nonce, &keeper))
        )
        .await
        .code(),
        ErrorCode::Unauthorized
    );
    let stranger = f.new_device();
    let stranger_path = format!("/v1/devices/{}/wipe", hex(stranger.id().as_bytes()));
    let nonce = challenge(&f, stranger.id()).await;
    assert_eq!(
        f.call(
            Method::POST,
            &stranger_path,
            None,
            Some(&ask(&stranger, nonce, &stranger))
        )
        .await
        .code(),
        ErrorCode::Unauthorized
    );
    assert_eq!(
        f.call(
            Method::POST,
            "/v1/devices/zz/wipe",
            None,
            Some(&ask(&lost, nonce, &lost))
        )
        .await
        .code(),
        ErrorCode::BadRequest
    );
}

/// The photo inbox over HTTP (DR-123): a device hands in its inbox grant, signs in with the
/// inbox key, opens an item and uploads exactly its declared chunks. The inbox token reaches
/// the inbox write routes only, a full token never reaches them; a full session lists the
/// complete item with its grant and deletes it.
async fn photo_inbox<M: MetaStore + 'static>(mut f: Fixture<M>) {
    use oxisoft_drive_crypto::keys::FileKey;
    use oxisoft_drive_crypto::sign::SigningKey;
    use oxisoft_drive_proto::api::{InboxChunkStored, InboxItems, InboxQuota};
    use oxisoft_drive_proto::{
        INBOX_FORMAT, InboxGrant, InboxItem, InboxKind, InboxPayload, InboxTarget,
    };
    let mut device = f.new_device();
    let account = f.create_account(&device).await;
    f.sign_in(&mut device).await;
    let full = device.token.clone();
    let key = CollectionKey::generate(&mut f.rng, 0);
    let collection = CollectionId::random(&mut f.rng);
    let create = CreateCollection {
        id: collection,
        key: envelope(EnvelopeKind::CollectionKey, 0, None, Some(collection)),
        config: vec![1],
    };
    let reply = f
        .call(
            Method::POST,
            "/v1/collections",
            full.as_deref(),
            Some(&create),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let base = format!("/v1/collections/{}", hex(collection.as_bytes()));

    // The grant: signed by the device identity, handed in by that device's full session.
    let inbox_key = SigningKey::generate(&mut f.rng);
    let grant = Signed::sign(
        device.identity.signing_key(),
        &InboxGrant {
            format: INBOX_FORMAT,
            account: account.id,
            device: device.id(),
            inbox_key: inbox_key.verifying_key(),
            collection,
            issued_ms: 1,
        },
    );
    let reply = f
        .call(Method::PUT, "/v1/inbox/grant", None, Some(&grant))
        .await;
    assert_eq!(reply.code(), ErrorCode::Unauthorized);
    let reply = f
        .call(
            Method::PUT,
            "/v1/inbox/grant",
            full.as_deref(),
            Some(&grant),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);

    // Inbox sign-in: the device key over the challenge is refused, the inbox key works.
    let inbox_session = |signer: &SigningKey, nonce: [u8; 32]| SessionRequest {
        device: device.id(),
        nonce,
        signature: signer.sign(
            SignContext::InboxAuth,
            &auth_message(ORIGIN, &nonce, device.id()),
        ),
    };
    let nonce = challenge(&f, device.id()).await;
    let wrong = inbox_session(device.identity.signing_key(), nonce);
    let reply = f
        .call(Method::POST, "/v1/inbox/session", None, Some(&wrong))
        .await;
    assert_eq!(reply.code(), ErrorCode::Unauthorized);
    let nonce = challenge(&f, device.id()).await;
    let request = inbox_session(&inbox_key, nonce);
    // The inbox answer is no full sign-in.
    let reply = f
        .call(Method::POST, "/v1/auth/session", None, Some(&request))
        .await;
    assert_eq!(reply.code(), ErrorCode::Unauthorized);
    let nonce = challenge(&f, device.id()).await;
    let request = inbox_session(&inbox_key, nonce);
    let session: Session = f
        .call(Method::POST, "/v1/inbox/session", None, Some(&request))
        .await
        .ok();
    let inbox = Some(session.token.as_str());

    // The inbox token reaches no full route, the full token no inbox write route.
    for path in [
        "/v1/devices".to_owned(),
        "/v1/keys".to_owned(),
        "/v1/collections".to_owned(),
        format!("{base}/head"),
        format!("{base}/commits"),
        format!("{base}/inbox"),
    ] {
        assert_eq!(
            f.get(&path, inbox).await.code(),
            ErrorCode::Unauthorized,
            "{path}"
        );
    }
    assert_eq!(
        f.get("/v1/inbox/quota", full.as_deref()).await.code(),
        ErrorCode::Unauthorized
    );
    let quota: InboxQuota = f.get("/v1/inbox/quota", inbox).await.ok();
    assert!(quota.bytes_left > 0);

    // An item of two chunks, sealed to the account KEM key.
    let file = FileKey::generate(&mut f.rng);
    let keys = ChunkKeys::new(&file, key.epoch());
    let mut seal = |plain: &[u8]| {
        let sealed = seal_chunk(&keys, &mut f.rng, collection.as_bytes(), plain).unwrap();
        (ChunkId(sealed.id), sealed.object)
    };
    let (a, a_object) = seal(b"photo part a");
    let (b, b_object) = seal(b"photo part b");
    let (stray, stray_object) = seal(b"not declared");
    let mut payload = InboxPayload::new(
        &file,
        Name::new("IMG_0001.HEIC").unwrap(),
        InboxKind::Photo,
        24,
        1,
    );
    payload.chunks = vec![ChunkRef { id: a, len: 12 }, ChunkRef { id: b, len: 12 }];
    let target = InboxTarget {
        account: account.id,
        collection,
        device: device.id(),
        kem_epoch: 0,
        chunk_epoch: 0,
    };
    let item =
        InboxItem::seal(&target, &account.kem.public_key(), &payload, &mut f.rng, 1).unwrap();
    let signed_item = Signed::sign(&inbox_key, &item);
    let reply = f
        .call(
            Method::POST,
            "/v1/inbox/items",
            full.as_deref(),
            Some(&signed_item),
        )
        .await;
    assert_eq!(reply.code(), ErrorCode::Unauthorized);
    let forged = Signed::sign(device.identity.signing_key(), &item);
    let reply = f
        .call(Method::POST, "/v1/inbox/items", inbox, Some(&forged))
        .await;
    assert_eq!(reply.code(), ErrorCode::BadRequest);
    let reply = f
        .call(Method::POST, "/v1/inbox/items", inbox, Some(&signed_item))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let reply = f
        .call(Method::POST, "/v1/inbox/items", inbox, Some(&signed_item))
        .await;
    assert_eq!(reply.code(), ErrorCode::Conflict);

    let item_path = format!("/v1/inbox/items/{}", hex(item.item.as_bytes()));
    let chunk_path = |chunk: ChunkId| format!("{item_path}/chunks/{}", hex(chunk.0.as_bytes()));
    let put = |path: String, token: Option<&str>, object: Vec<u8>| {
        let f = &f;
        let token = token.map(str::to_owned);
        async move {
            f.send(
                Method::PUT,
                &path,
                token.as_deref(),
                "application/octet-stream",
                object,
            )
            .await
        }
    };
    assert_eq!(
        put(chunk_path(stray), inbox, stray_object).await.code(),
        ErrorCode::BadRequest
    );
    assert_eq!(
        put(chunk_path(a), full.as_deref(), a_object.clone())
            .await
            .code(),
        ErrorCode::Unauthorized
    );
    let stored: InboxChunkStored = put(chunk_path(a), inbox, a_object.clone()).await.ok();
    assert!(!stored.complete);
    let listed: InboxItems = f.get(&format!("{base}/inbox"), full.as_deref()).await.ok();
    assert_eq!(listed.items, []);
    let stored: InboxChunkStored = put(chunk_path(b), inbox, b_object).await.ok();
    assert!(stored.complete);
    // A complete item takes no more uploads.
    assert_eq!(
        put(chunk_path(a), inbox, a_object).await.code(),
        ErrorCode::NotFound
    );

    // The full session lists it with its grant, pages past it, and deletes it.
    let listed: InboxItems = f.get(&format!("{base}/inbox"), full.as_deref()).await.ok();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].item.hash(), signed_item.hash());
    assert_eq!(listed.items[0].grant.hash(), grant.hash());
    let after = format!(
        "{base}/inbox?after_ms={}&after_item={}",
        listed.items[0].created_ms,
        hex(item.item.as_bytes())
    );
    let page: InboxItems = f.get(&after, full.as_deref()).await.ok();
    assert_eq!(page.items, []);
    assert_eq!(
        f.get(&format!("{base}/inbox?after_ms=1"), full.as_deref())
            .await
            .code(),
        ErrorCode::BadRequest
    );
    let delete = format!("{base}/inbox/{}", hex(item.item.as_bytes()));
    let reply = f.call::<()>(Method::DELETE, &delete, inbox, None).await;
    assert_eq!(reply.code(), ErrorCode::Unauthorized);
    let reply = f
        .call::<()>(Method::DELETE, &delete, full.as_deref(), None)
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let reply = f
        .call::<()>(Method::DELETE, &delete, full.as_deref(), None)
        .await;
    assert_eq!(reply.code(), ErrorCode::NotFound);
}

/// `GET /v1/storage` (DR-134): a device session only, the server percentage for everyone,
/// its bytes for admin accounts.
async fn storage_usage<M: MetaStore + 'static>(mut f: Fixture<M>) {
    let mut device = f.new_device();
    let account = f.create_account(&device).await;
    assert_eq!(
        f.get("/v1/storage", None).await.code(),
        ErrorCode::Unauthorized
    );
    f.sign_in(&mut device).await;
    let token = device.token.clone();
    // No volume to measure: the account's numbers only.
    let usage: StorageUsage = f.get("/v1/storage", token.as_deref()).await.ok();
    assert_eq!(
        usage,
        StorageUsage {
            account_used: 0,
            account_quota: u64::MAX,
            server_percent: None,
            server_bytes: None,
        }
    );
    // 10 GiB volume, 2% reserve (1 GiB minimum wins): 5.3 of 9 usable GiB used = 59%.
    let gib = 1_u64 << 30;
    f.blobs.set_space(Some(Space {
        total: 10 * gib,
        available: 10 * gib - 5 * gib - gib / 3,
    }));
    f.advance(10_000);
    let usage: StorageUsage = f.get("/v1/storage", token.as_deref()).await.ok();
    assert_eq!((usage.server_percent, usage.server_bytes), (Some(59), None));
    f.api.service().set_admin(account.id, true).await.unwrap();
    let usage: StorageUsage = f.get("/v1/storage", token.as_deref()).await.ok();
    assert_eq!(
        usage.server_bytes,
        Some(ServerBytes {
            used: 5 * gib + gib / 3,
            usable: 9 * gib,
            total: 10 * gib,
        })
    );
    // A failed measurement is a server error, not a made-up number.
    f.blobs.fail_next(oxisoft_drive_server::BlobOp::Space);
    f.advance(10_000);
    assert_eq!(
        f.get("/v1/storage", token.as_deref()).await.code(),
        ErrorCode::Internal
    );
}

fn tight_limits() -> (RateLimits, Settings) {
    let limits = RateLimits {
        info_per_minute: 2,
        device_per_minute: 4,
        ..RateLimits::default()
    };
    let mut settings = Settings::default();
    settings.limits.max_object = 1024;
    settings.limits.max_commit = 100_000;
    (limits, settings)
}

macro_rules! scenarios {
    ($fixture:ident) => {
        #[tokio::test]
        async fn info_and_wire_errors() {
            super::info_and_wire_errors($fixture(Default::default(), Default::default()).await)
                .await;
        }
        #[tokio::test]
        async fn accounts_and_sign_in() {
            super::accounts_and_sign_in($fixture(Default::default(), Default::default()).await)
                .await;
        }
        #[tokio::test]
        async fn devices_keys_pairing_and_recovery() {
            super::devices_keys_pairing_and_recovery(
                $fixture(Default::default(), Default::default()).await,
            )
            .await;
        }
        #[tokio::test]
        async fn collections_commits_and_chunks() {
            super::collections_commits_and_chunks(
                $fixture(Default::default(), Default::default()).await,
            )
            .await;
        }
        #[tokio::test]
        async fn photo_inbox() {
            super::photo_inbox($fixture(Default::default(), Default::default()).await).await;
        }
        #[tokio::test]
        async fn storage_usage() {
            super::storage_usage($fixture(Default::default(), Default::default()).await).await;
        }
        #[tokio::test]
        async fn remote_wipe() {
            super::remote_wipe($fixture(Default::default(), Default::default()).await).await;
        }
        #[tokio::test]
        async fn limits() {
            let (limits, settings) = super::tight_limits();
            super::limits($fixture(limits, settings).await).await;
        }
    };
}

mod sqlite {
    use super::*;
    use oxisoft_drive_server_sqlite::SqliteStore;

    async fn fixture(limits: RateLimits, settings: Settings) -> Fixture<SqliteStore> {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("meta.db"))
            .await
            .unwrap();
        Fixture::new(store, Box::new(dir), limits, settings)
    }

    scenarios!(fixture);
}

mod postgres {
    use super::*;
    use oxisoft_drive_server_postgres::PostgresStore;
    use sqlx::Connection;

    /// A new database on `OXIDRIVE_TEST_POSTGRES_URL` (fails without it; server crate G3).
    async fn fixture(limits: RateLimits, settings: Settings) -> Fixture<PostgresStore> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = std::env::var("OXIDRIVE_TEST_POSTGRES_URL")
            .expect("OXIDRIVE_TEST_POSTGRES_URL must point at a PostgreSQL server for these tests");
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!(
            "api{}_{stamp}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let mut admin = sqlx::PgConnection::connect(&base).await.unwrap();
        // The name is made of letters, digits and underscores only.
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut admin)
            .await
            .unwrap();
        let (prefix, _) = base.rsplit_once('/').unwrap();
        let store = PostgresStore::open(&format!("{prefix}/{name}"))
            .await
            .unwrap();
        Fixture::new(store, Box::new(()), limits, settings)
    }

    scenarios!(fixture);
}

// ── over a real socket ──────────────────────────────────────────────────────────────

/// DR-134: a socket opened while the server is at 80%+ gets `Event::Storage` at once, and
/// later threshold crossings (either way) arrive once each.
#[tokio::test]
async fn storage_events_over_a_real_socket() {
    use futures_util::StreamExt as _;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

    let dir = tempfile::tempdir().unwrap();
    let store = oxisoft_drive_server_sqlite::SqliteStore::open(&dir.path().join("meta.db"))
        .await
        .unwrap();
    let mut f = Fixture::new(
        store,
        Box::new(()),
        RateLimits::default(),
        Settings::default(),
    );
    let mut device = f.new_device();
    f.create_account(&device).await;
    f.sign_in(&mut device).await;
    let token = device.token.clone().unwrap();
    // 100 GiB volume, 2 GiB reserve: 98 GiB usable.
    let gib = 1_u64 << 30;
    let used = |used: u64| Space {
        total: 100 * gib,
        available: 100 * gib - used,
    };
    f.blobs.set_space(Some(used(84 * gib)));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = f.api.router();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let mut request = format!("ws://{address}/v1/events")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let mut next = async || {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Binary(bytes) = frame else {
            panic!("not a binary frame: {frame:?}");
        };
        uncbor::<Event>(&bytes)
    };
    let storage = |server: u8| Event::Storage {
        account_percent: None,
        server_percent: Some(server),
    };
    // 84 of 98 GiB = 85%: the greeting.
    assert_eq!(next().await, storage(85));
    // The first check records 80 (a fresh server counts from 0, so it is sent too).
    f.api.check_storage(None).await;
    assert_eq!(next().await, storage(85));
    // Same band: nothing; then 97%: one event.
    f.blobs.set_space(Some(used(86 * gib)));
    f.advance(10_000);
    f.api.check_storage(None).await;
    f.blobs.set_space(Some(used(95 * gib)));
    f.advance(10_000);
    f.api.check_storage(None).await;
    f.api.check_storage(None).await;
    assert_eq!(next().await, storage(96));
    // Space freed: back under 80, one event.
    f.blobs.set_space(Some(used(10 * gib)));
    f.advance(10_000);
    f.api.check_storage(None).await;
    f.api.check_storage(None).await;
    assert_eq!(next().await, storage(10));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), socket.next())
            .await
            .is_err(),
        "no event without a crossing"
    );
}

/// DR-134: a server crossing found by one account's request reaches every open socket, and
/// the caller's own socket gets it once (not once as the caller and again as a listener).
#[tokio::test]
async fn a_crossing_found_by_a_request_reaches_every_socket_once() {
    use futures_util::StreamExt as _;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

    let dir = tempfile::tempdir().unwrap();
    let store = oxisoft_drive_server_sqlite::SqliteStore::open(&dir.path().join("meta.db"))
        .await
        .unwrap();
    let mut f = Fixture::new(
        store,
        Box::new(()),
        RateLimits::default(),
        Settings::default(),
    );
    let mut listening = f.new_device();
    let listener_account = f.create_account(&listening).await;
    f.sign_in(&mut listening).await;
    let other = f.new_device();
    let other_account = f.create_account(&other).await;
    let token = listening.token.clone().unwrap();
    // 100 GiB volume, 2 GiB reserve: 98 GiB usable.
    let gib = 1_u64 << 30;
    let used = |used: u64| Space {
        total: 100 * gib,
        available: 100 * gib - used,
    };
    f.blobs.set_space(Some(used(10 * gib)));

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let router = f.api.router();
    tokio::spawn(async move {
        axum::serve(
            tcp,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let mut request = format!("ws://{address}/v1/events")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let storage = |server: u8| Event::Storage {
        account_percent: None,
        server_percent: Some(server),
    };
    let quiet = std::time::Duration::from_millis(300);
    // Under 80%: no greeting, and a check finds no crossing.
    f.api.check_storage(Some(listener_account.id)).await;
    assert!(
        tokio::time::timeout(quiet, socket.next()).await.is_err(),
        "no event under 80%"
    );
    let mut next = async || {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Binary(bytes) = frame else {
            panic!("not a binary frame: {frame:?}");
        };
        uncbor::<Event>(&bytes)
    };
    // The other account's upload finds 85%: the listening socket hears it too.
    f.blobs.set_space(Some(used(84 * gib)));
    f.advance(10_000);
    f.api.check_storage(Some(other_account.id)).await;
    assert_eq!(next().await, storage(85));
    // The listener's own upload finds 96%: one event, not two.
    f.blobs.set_space(Some(used(95 * gib)));
    f.advance(10_000);
    f.api.check_storage(Some(listener_account.id)).await;
    assert_eq!(next().await, storage(96));
    assert!(
        tokio::time::timeout(quiet, socket.next()).await.is_err(),
        "the caller's socket got the crossing twice"
    );
}

/// Sign-in, an append, its event over the WebSocket, and a long poll answered by an
/// approval, through `reqwest` and `tokio-tungstenite` against a listening server.
#[tokio::test]
async fn over_a_real_socket() {
    use futures_util::StreamExt as _;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

    let dir = tempfile::tempdir().unwrap();
    let store = oxisoft_drive_server_sqlite::SqliteStore::open(&dir.path().join("meta.db"))
        .await
        .unwrap();
    let mut f = Fixture::new(
        store,
        Box::new(()),
        RateLimits::default(),
        Settings::default(),
    );
    let mut device = f.new_device();
    let mut account = f.create_account(&device).await;
    f.sign_in(&mut device).await;
    let token = device.token.clone().unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = f.api.router();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    // reqwest's TLS (used by the serve tests) needs a crypto provider, even for plain HTTP.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let http = reqwest::Client::new();
    let url = |path: &str| format!("http://{address}{path}");

    let info = http.get(url("/v1/info")).send().await.unwrap();
    assert_eq!(info.status(), StatusCode::OK);
    let _: ServerInfo = uncbor(&info.bytes().await.unwrap());

    // Events: subscribe, then append and receive the new head.
    let mut request = format!("ws://{address}/v1/events")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let key = CollectionKey::generate(&mut f.rng, 0);
    let collection = CollectionId::random(&mut f.rng);
    let create = CreateCollection {
        id: collection,
        key: envelope(EnvelopeKind::CollectionKey, 0, None, Some(collection)),
        config: Vec::new(),
    };
    let created = http
        .post(url("/v1/collections"))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .body(cbor(&create))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let first = commit(
        &device,
        &key,
        collection,
        None,
        &[(1, Vec::new())],
        &mut f.rng,
    );
    let appended = http
        .post(url(&format!(
            "/v1/collections/{}/commits",
            hex(collection.as_bytes())
        )))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .body(cbor(&AppendCommit {
            expected: None,
            commit: first,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(appended.status(), StatusCode::OK);
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Binary(bytes) = frame else {
        panic!("not a binary frame: {frame:?}");
    };
    assert_eq!(uncbor::<Event>(&bytes), Event::Head { collection, seq: 1 });

    // A long poll that an approval ends early.
    let mut second = f.new_device();
    let request = PairingRequest {
        verifying_key: second.identity.verifying_key(),
        kem_key: second.identity.kem_public_key(),
    };
    let created: PairingCreated = uncbor(
        &http
            .post(url("/v1/pairings"))
            .header("content-type", "application/cbor")
            .body(cbor(&request))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    );
    let path = format!("/v1/pairings/{}", hex(created.pairing.as_bytes()));
    let poll = tokio::spawn({
        let (http, poll_url) = (http.clone(), url(&format!("{path}?wait=20")));
        async move {
            let started = std::time::Instant::now();
            let bytes = http
                .get(poll_url)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();
            (uncbor::<PairingState>(&bytes), started.elapsed())
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let certificate = account.certificate(&second, &mut f.rng);
    let put = PutDevices {
        list: account.list(2, &[device.id(), second.id()], &[]),
        new_certificates: vec![certificate.clone()],
        envelopes: Vec::new(),
    };
    let _: Devices = f
        .call(Method::PUT, "/v1/devices", Some(&token), Some(&put))
        .await
        .ok();
    let approval = PairingApproval {
        account: account.id,
        signing_key: account.signing.verifying_key(),
        certificate,
        envelopes: Vec::new(),
        mac: MacBytes([2; 32]),
    };
    let approved = http
        .post(url(&format!("{path}/approve")))
        .bearer_auth(&token)
        .header("content-type", "application/cbor")
        .body(cbor(&approval))
        .send()
        .await
        .unwrap();
    assert_eq!(approved.status(), StatusCode::NO_CONTENT);
    let (state, waited) = poll.await.unwrap();
    assert_eq!(state, PairingState::Approved(Box::new(approval)));
    assert!(
        waited < std::time::Duration::from_secs(10),
        "the approval didn't end the wait"
    );
    // The devices event reached the socket too.
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Binary(bytes) = frame else {
        panic!("not a binary frame: {frame:?}");
    };
    assert_eq!(
        uncbor::<Event>(&bytes),
        Event::Devices {
            version: 2,
            by_recovery: false
        }
    );
    f.sign_in(&mut second).await;
    drop(dir);
}
