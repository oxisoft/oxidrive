//! The HTTP client against the real server in process (client foundation §5): every call,
//! sign-in and renewal, TLS with and without a pin, rate limits and error mapping.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use oxisoft_drive_client::http::{
    Api, ApiError, Events, HttpServer, Notice, Session, Trust, key_pin,
};
use oxisoft_drive_core::{DevicesApi, HeadAttestApi, ServerApi, ServerError};
use oxisoft_drive_crypto::hash::Digest;
use oxisoft_drive_crypto::keys::DeviceIdentity;
use oxisoft_drive_proto::api::{
    CreateAccount, CreateCollection, ErrorCode, MacBytes, PairingApproval, PairingRequest,
    PairingState, PatchCollection, PutDevices, PutKeys,
};
use oxisoft_drive_proto::{
    AccountId, ChunkId, CollectionId, CommitHash, DEVICE_FORMAT, Envelope, EnvelopeKind,
    HeadAttestation, KemKeyPublication, LeaseId, PairingId, Signed,
};
use oxisoft_drive_testkit::http_server::{Prepared, certificate, device_key, prepare, start, stop};
use oxisoft_drive_testkit::{ACCOUNT, COLLECTION};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().unwrap()
}

fn session(prepared: &Prepared, number: usize) -> Arc<Session> {
    let api = Api::new(&prepared.origin, Trust::System).unwrap();
    Session::new(api, device_key(number))
}

fn code<T: std::fmt::Debug>(result: Result<T, ApiError>) -> ErrorCode {
    match result {
        Err(error) => error
            .code()
            .unwrap_or_else(|| panic!("no server answer: {error}")),
        Ok(value) => panic!("expected an error, got {value:?}"),
    }
}

#[test]
#[expect(clippy::too_many_lines, reason = "one walk through every call")]
fn every_call_reaches_the_server() {
    let prepared = prepare(1, None, "");
    runtime().block_on(async {
        let server = start(&prepared).await;
        let session = session(&prepared, 0);
        let api = session.api().clone();
        assert_eq!(api.origin(), prepared.origin);
        assert_eq!(api.trust(), Trust::System);
        let info = api.info().await.unwrap();
        assert!(info.limits.max_object > 0);

        // Signed in, the account's calls work.
        let token = session.token().await.unwrap();
        assert_eq!(session.token().await.unwrap(), token, "kept, not renewed");
        assert_eq!(
            session.device(),
            oxisoft_drive_proto::DeviceId::from_key(&device_key(0).verifying_key())
        );
        let devices = api.devices(&token).await.unwrap();
        assert_eq!(devices.certificates.len(), 2);
        api.keys(&token).await.unwrap();
        let collections = api.collections(&token).await.unwrap();
        assert_eq!(collections.len(), 1);
        assert_eq!(collections[0].id, COLLECTION);
        let usage = api.storage(&token).await.unwrap();
        assert_eq!(usage.account_quota, u64::MAX);
        assert_eq!(usage.server_bytes, None, "not an admin account");
        assert_eq!(api.head(&token, COLLECTION).await.unwrap(), None);
        assert_eq!(
            api.commits(&token, COLLECTION, 0, 10)
                .await
                .unwrap()
                .commits,
            [] as [oxisoft_drive_proto::Commit; 0]
        );
        let chunk = ChunkId(Digest::from_bytes([1; 32]));
        let missing = api.missing(&token, COLLECTION, vec![chunk]).await.unwrap();
        assert_eq!(missing.ids, [chunk]);
        assert_eq!(
            api.attestations(&token, COLLECTION).await.unwrap(),
            [] as [Signed<HeadAttestation>; 0]
        );
        api.patch_collection(
            &token,
            COLLECTION,
            &PatchCollection {
                retention_days: Some(7),
                config: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(api.collections(&token).await.unwrap()[0].retention_days, 7);

        // And the server's refusals come back as codes.
        assert_eq!(
            code(
                api.put_chunk(&token, COLLECTION, missing.lease, chunk, vec![1, 2, 3])
                    .await
            ),
            ErrorCode::BadRequest
        );
        assert_eq!(
            code(
                api.put_chunk(
                    &token,
                    COLLECTION,
                    LeaseId::from_bytes([9; 16]),
                    chunk,
                    vec![1]
                )
                .await
            ),
            ErrorCode::BadRequest
        );
        assert_eq!(
            code(api.get_chunk(&token, COLLECTION, chunk).await),
            ErrorCode::NotFound
        );
        let other = CollectionId::from_bytes([8; 16]);
        assert_eq!(code(api.head(&token, other).await), ErrorCode::NotFound);
        assert_eq!(
            code(api.recovery(AccountId::from_bytes([7; 16])).await),
            ErrorCode::NotFound
        );
        let unsigned = api.devices("not-a-token").await;
        assert_eq!(code(unsigned), ErrorCode::Unauthorized);
        assert_eq!(
            code(api.collections("not-a-token").await),
            ErrorCode::Unauthorized
        );

        // Pairing, unauthenticated: created, pending, not approvable with nonsense.
        let identity = DeviceIdentity::generate(&mut ChaCha20Rng::seed_from_u64(5));
        let request = PairingRequest {
            verifying_key: identity.verifying_key(),
            kem_key: identity.kem_public_key(),
        };
        let created = api.create_pairing(&request).await.unwrap();
        assert_eq!(
            api.pairing(created.pairing, 0).await.unwrap(),
            PairingState::Pending(Box::new(request.clone()))
        );
        // An unknown pairing looks expired: the server doesn't say which exist.
        assert_eq!(
            api.pairing(PairingId::from_bytes([1; 16]), 0).await,
            Ok(PairingState::Expired)
        );

        // A head attestation, signed by the device.
        let attestation = Signed::sign(
            &device_key(0),
            &HeadAttestation {
                format: DEVICE_FORMAT,
                collection: COLLECTION,
                seq: 0,
                hash: CommitHash(Digest::from_bytes([0; 32])),
                device: session.device(),
                time_ms: 1,
            },
        );
        api.attest(&token, COLLECTION, &attestation).await.unwrap();
        assert_eq!(api.attestations(&token, COLLECTION).await.unwrap().len(), 1);

        // A collection created, then moved to the trash.
        let fresh = CollectionId::from_bytes([6; 16]);
        let envelope = Envelope {
            kind: EnvelopeKind::CollectionKey,
            epoch: 0,
            device: None,
            collection: Some(fresh),
            wrapped: vec![0; 72],
        };
        api.create_collection(
            &token,
            &CreateCollection {
                id: fresh,
                key: envelope,
                config: vec![1],
            },
        )
        .await
        .unwrap();
        assert_eq!(api.collections(&token).await.unwrap().len(), 2);
        api.delete_collection(&token, fresh).await.unwrap();
        assert_eq!(api.collections(&token).await.unwrap().len(), 1);
        assert_eq!(
            code(api.delete_collection(&token, fresh).await),
            ErrorCode::NotFound
        );
        stop(server).await;
    });
}

#[test]
fn tls_needs_the_pinned_key() {
    let certs = tempfile::tempdir().unwrap();
    let (cert, key, der) = certificate(certs.path());
    let prepared = prepare(0, Some((&cert, &key)), "");
    let pin = key_pin(&der).unwrap();
    let hex = pin.iter().fold(String::new(), |mut text, byte| {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
        text
    });
    assert_eq!(
        Trust::pinned_from_hex(&hex.to_uppercase()),
        Ok(Trust::PinnedKey(pin))
    );
    assert!(Trust::pinned_from_hex("abc").is_err());
    assert!(Trust::pinned_from_hex(&"zz".repeat(32)).is_err());
    runtime().block_on(async {
        let server = start(&prepared).await;
        let pinned = Api::new(&prepared.origin, Trust::PinnedKey(pin)).unwrap();
        pinned.info().await.unwrap();
        // The OS doesn't trust a self-signed certificate; another pin doesn't match.
        let system = Api::new(&prepared.origin, Trust::System).unwrap();
        assert!(matches!(system.info().await, Err(ApiError::Tls(_))));
        let wrong = Api::new(&prepared.origin, Trust::PinnedKey([1; 32])).unwrap();
        assert!(matches!(wrong.info().await, Err(ApiError::Tls(_))));
        // The right key under another name is refused too: the name is still checked.
        let port = prepared.origin.rsplit(':').next().unwrap();
        let by_address =
            Api::new(&format!("https://127.0.0.1:{port}"), Trust::PinnedKey(pin)).unwrap();
        assert!(matches!(by_address.info().await, Err(ApiError::Tls(_))));
        // The whole account works over TLS.
        let session = Session::new(pinned, device_key(0));
        let server_api = HttpServer::new(Arc::clone(&session));
        assert_eq!(server_api.head(COLLECTION).await, Ok(None));
        assert!(Arc::ptr_eq(server_api.session(), &session));
        stop(server).await;
    });
    assert!(key_pin(&rustls_pki_types::CertificateDer::from(vec![1, 2, 3])).is_err());
}

#[test]
fn sessions_renew_and_errors_map_for_the_engine() {
    // Sessions of two seconds; signed-in devices may make five requests a minute.
    let prepared = prepare(
        1,
        None,
        "[limits]\nsession = \"2s\"\n[rates]\ndevice_per_minute = 5\ninfo_per_minute = 1\n",
    );
    runtime().block_on(async {
        let server = start(&prepared).await;
        let session = session(&prepared, 0);
        let first = session.token().await.unwrap();
        // Shorter than the renewal margin: every request renews.
        let second = session.token().await.unwrap();
        assert_ne!(first, second);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        assert_eq!(
            code(session.api().devices(&first).await),
            ErrorCode::Unauthorized
        );
        let devices = session
            .with_token(|token| {
                let session = Arc::clone(&session);
                async move { session.api().devices(&token).await }
            })
            .await
            .unwrap();
        assert_eq!(devices.certificates.len(), 2);

        // Rate limits: the server says when to come back; the engine sees "later".
        session.api().info().await.unwrap();
        match session.api().info().await {
            Err(ApiError::Server {
                code: ErrorCode::RateLimited,
                retry_after,
                ..
            }) => {
                assert!(retry_after.is_some());
            }
            other => panic!("expected a rate limit, got {other:?}"),
        }
        let engine_view = HttpServer::new(Arc::clone(&session));
        let mut results = Vec::new();
        for _ in 0..6 {
            results.push(engine_view.head(COLLECTION).await);
        }
        assert!(
            results
                .iter()
                .any(|result| matches!(result, Err(ServerError::Unavailable(_)))),
            "{results:?}"
        );
        // A collection of another account is "not found".
        let other = HttpServer::new(session_of_unknown(&prepared));
        assert!(matches!(
            other.head(COLLECTION).await,
            Err(ServerError::Rejected(_))
        ));
        stop(server).await;
    });
}

/// A head attestation of `device`'s view of [`COLLECTION`], signed with `key`.
fn head_attestation(
    key: &oxisoft_drive_crypto::sign::SigningKey,
    device: oxisoft_drive_proto::DeviceId,
    seq: u64,
) -> Signed<HeadAttestation> {
    Signed::sign(
        key,
        &HeadAttestation {
            format: DEVICE_FORMAT,
            collection: COLLECTION,
            seq,
            hash: CommitHash(Digest::from_bytes([7; 32])),
            device,
            time_ms: 1_000 + seq,
        },
    )
}

#[test]
fn the_engine_publishes_and_reads_head_attestations() {
    // DR-136: core's HeadAttestApi over HTTP. Each device posts its own attestation, every
    // device reads all of them, a newer one replaces the device's older one, and a device
    // can't post another device's attestation.
    let prepared = prepare(1, None, "");
    runtime().block_on(async {
        let server = start(&prepared).await;
        let first = HttpServer::new(session(&prepared, 0));
        let second = HttpServer::new(session(&prepared, 1));
        let first_id = first.session().device();
        let second_id = second.session().device();
        assert_eq!(first.attestations(COLLECTION).await.unwrap(), Vec::new());

        first
            .attest(COLLECTION, &head_attestation(&device_key(0), first_id, 3))
            .await
            .unwrap();
        let newer = head_attestation(&device_key(1), second_id, 5);
        second
            .attest(COLLECTION, &head_attestation(&device_key(1), second_id, 4))
            .await
            .unwrap();
        second.attest(COLLECTION, &newer).await.unwrap();
        let mut seen: Vec<_> = first
            .attestations(COLLECTION)
            .await
            .unwrap()
            .iter()
            .map(|signed| {
                let stated = signed.decode_unverified().unwrap();
                (stated.device, stated.seq)
            })
            .collect();
        seen.sort();
        let mut expected = vec![(first_id, 3), (second_id, 5)];
        expected.sort();
        assert_eq!(seen, expected);
        assert!(
            second
                .attestations(COLLECTION)
                .await
                .unwrap()
                .contains(&newer)
        );

        // Another device's attestation, even validly signed by it, is refused.
        assert!(matches!(
            first
                .attest(COLLECTION, &head_attestation(&device_key(1), second_id, 9))
                .await,
            Err(ServerError::Rejected(_))
        ));
        // A collection the account doesn't own is refused, not listed.
        let foreign = CollectionId::from_bytes([0x42; 16]);
        assert!(matches!(
            first.attestations(foreign).await,
            Err(ServerError::Rejected(_) | ServerError::NotFound)
        ));
        stop(server).await;
    });
}

#[test]
fn the_engine_reads_the_device_list() {
    // DR-137: core's DevicesApi over HTTP. Every device reads the same signed list, which
    // names both devices, with a certificate for each.
    let prepared = prepare(1, None, "");
    runtime().block_on(async {
        let server = start(&prepared).await;
        let first = HttpServer::new(session(&prepared, 0));
        let second = HttpServer::new(session(&prepared, 1));
        let given = first.devices().await.unwrap();
        assert_eq!(second.devices().await.unwrap(), given);
        let list = given.list.decode_unverified().unwrap();
        let mut listed: Vec<_> = list.devices.iter().map(|entry| entry.device).collect();
        listed.sort();
        let mut expected = vec![first.session().device(), second.session().device()];
        expected.sort();
        assert_eq!(listed, expected);
        assert_eq!(given.certificates.len(), 2);
        stop(server).await;
    });
}

/// A device the account doesn't know: it can't sign in.
fn session_of_unknown(prepared: &Prepared) -> Arc<Session> {
    let api = Api::new(&prepared.origin, Trust::System).unwrap();
    Session::new(api, device_key(9))
}

#[test]
#[expect(clippy::too_many_lines, reason = "one walk through every write call")]
fn account_device_key_and_pairing_writes_reach_the_server() {
    // DR-42: the write calls the walk above leaves out. Requests built from what the
    // server hands out, so each one reaches its handler and the refusal comes back typed.
    let prepared = prepare(1, None, "");
    runtime().block_on(async {
        let server = start(&prepared).await;
        let session = session(&prepared, 0);
        let api = session.api().clone();
        let token = session.token().await.unwrap();
        let devices = api.devices(&token).await.unwrap();
        let keys = api.keys(&token).await.unwrap();
        let certificate = devices.certificates[0].clone();

        // A new account needs a valid invite.
        let identity = DeviceIdentity::generate(&mut ChaCha20Rng::seed_from_u64(7));
        let account = AccountId::from_bytes([3; 16]);
        let create = CreateAccount {
            invite: "no-such-invite".into(),
            account,
            signing_key: device_key(0).verifying_key(),
            kem_key: Signed::sign(
                &device_key(0),
                &KemKeyPublication {
                    format: DEVICE_FORMAT,
                    account,
                    kem_key: identity.kem_public_key(),
                },
            ),
            first_device: certificate.clone(),
            list: devices.list.clone(),
            envelopes: vec![],
        };
        assert!(matches!(
            api.create_account(&create).await,
            Err(ApiError::Server { .. })
        ));

        // The current device list again is not a new version; unsigned it is refused too.
        let put = PutDevices {
            list: devices.list.clone(),
            new_certificates: vec![],
            envelopes: vec![],
        };
        assert!(matches!(
            api.put_devices(Some(&token), &put).await,
            Err(ApiError::Server { .. })
        ));
        assert!(matches!(
            api.put_devices(None, &put).await,
            Err(ApiError::Server { .. })
        ));
        assert_eq!(
            code(api.put_devices(Some("not-a-token"), &put).await),
            ErrorCode::Unauthorized
        );

        // Keys: a token is needed.
        assert_eq!(
            code(
                api.put_keys(
                    "not-a-token",
                    &PutKeys {
                        epoch: 1,
                        envelopes: keys.envelopes.clone(),
                    },
                )
                .await
            ),
            ErrorCode::Unauthorized
        );
        assert!(
            api.put_keys(
                &token,
                &PutKeys {
                    epoch: 0,
                    envelopes: vec![],
                },
            )
            .await
            .is_err(),
            "an empty key set is refused"
        );

        // An approval with a wrong MAC, or of an unknown pairing, is refused.
        let request = PairingRequest {
            verifying_key: identity.verifying_key(),
            kem_key: identity.kem_public_key(),
        };
        let created = api.create_pairing(&request).await.unwrap();
        let approval = PairingApproval {
            account: ACCOUNT,
            signing_key: device_key(0).verifying_key(),
            certificate,
            envelopes: keys.envelopes,
            mac: MacBytes([0; 32]),
        };
        assert!(matches!(
            api.approve_pairing(&token, created.pairing, &approval)
                .await,
            Err(ApiError::Server { .. })
        ));
        assert!(matches!(
            api.approve_pairing(&token, PairingId::from_bytes([2; 16]), &approval)
                .await,
            Err(ApiError::Server { .. })
        ));
        assert_eq!(
            code(
                api.approve_pairing("not-a-token", created.pairing, &approval)
                    .await
            ),
            ErrorCode::Unauthorized
        );
        stop(server).await;
    });
}

#[test]
fn answers_without_an_error_body_and_engine_error_mapping() {
    let prepared = prepare(1, None, "");
    runtime().block_on(async {
        let server = start(&prepared).await;
        // A path the API doesn't have: the answer carries no CBOR error, its status decides.
        let elsewhere =
            Api::new(&format!("{}/elsewhere/", prepared.origin), Trust::System).unwrap();
        assert_eq!(elsewhere.origin(), format!("{}/elsewhere", prepared.origin));
        match elsewhere.info().await {
            Err(ApiError::Server {
                status,
                code: ErrorCode::NotFound,
                ..
            }) => assert_eq!(status, 404),
            other => panic!("expected a 404, got {other:?}"),
        }
        assert_eq!(ApiError::Network("down".into()).code(), None);
        assert_eq!(ApiError::Decode("junk".into()).code(), None);

        let session = session(&prepared, 0);
        let text = format!("{session:?}");
        assert!(
            text.contains("Session") && text.contains(&prepared.origin),
            "{text}"
        );

        // A missing chunk is "not found" for the engine.
        let engine_view = HttpServer::new(Arc::clone(&session));
        let chunk = ChunkId(Digest::from_bytes([4; 32]));
        assert_eq!(
            engine_view.get_chunk(COLLECTION, chunk).await,
            Err(ServerError::NotFound)
        );
        let missing = engine_view.missing(COLLECTION, vec![chunk]).await.unwrap();
        assert_eq!(missing.ids, [chunk]);
        assert!(matches!(
            engine_view
                .put_chunk(COLLECTION, missing.lease, chunk, vec![1, 2, 3])
                .await,
            Err(ServerError::Rejected(_))
        ));
        assert_eq!(
            engine_view
                .commits_after(COLLECTION, 0, 10)
                .await
                .unwrap()
                .commits
                .len(),
            0
        );

        // A call the server refuses as unauthorized signs in again and is retried once.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let first = session.token().await.unwrap();
        let result = session
            .with_token(|token| {
                let attempt = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if attempt == 0 {
                        Err(ApiError::Server {
                            status: 401,
                            code: ErrorCode::Unauthorized,
                            message: "expired".into(),
                            head: None,
                            retry_after: None,
                        })
                    } else {
                        Ok(token)
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_ne!(result, first, "a fresh sign-in after the refusal");
        // Other errors are not retried.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let refused: Result<(), ApiError> = session
            .with_token(|_| {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Err(ApiError::Decode("junk".into())) }
            })
            .await;
        assert_eq!(refused, Err(ApiError::Decode("junk".into())));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        stop(server).await;
    });
}

#[test]
fn a_token_close_to_expiry_is_renewed_early() {
    // Sessions of three minutes: inside the five-minute renewal margin from the start.
    let prepared = prepare(1, None, "[limits]\nsession = \"3m\"\n");
    runtime().block_on(async {
        let server = start(&prepared).await;
        let session = session(&prepared, 0);
        let first = session.token().await.unwrap();
        assert_ne!(session.token().await.unwrap(), first);
        stop(server).await;
    });
}

#[test]
fn dropping_the_event_socket_ends_its_task() {
    let prepared = prepare(0, None, "");
    runtime().block_on(async {
        // Never started: the task waits a second before it tries again.
        let api = Api::new(&prepared.origin, Trust::System).unwrap();
        let session = Session::new(api, device_key(0));
        let mut events = Events::start(Arc::clone(&session));
        assert!(matches!(notice(&mut events).await, Notice::Disconnected(_)));
        assert_eq!(Arc::strong_count(&session), 2);
        drop(events);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            Arc::strong_count(&session),
            1,
            "the task let go of the session"
        );
    });
}

#[test]
fn the_event_socket_follows_tls_and_reports_losing_the_server() {
    let certs = tempfile::tempdir().unwrap();
    let (cert, key, der) = certificate(certs.path());
    let prepared = prepare(1, Some((&cert, &key)), "");
    let pin = key_pin(&der).unwrap();
    runtime().block_on(async {
        let server = start(&prepared).await;
        // A wrong pin never connects: the sign-in fails, the engine sees a refusal and the
        // event socket reports it.
        let wrong = Api::new(&prepared.origin, Trust::PinnedKey([1; 32])).unwrap();
        let engine_view = HttpServer::new(Session::new(wrong.clone(), device_key(0)));
        assert!(matches!(
            engine_view.head(COLLECTION).await,
            Err(ServerError::Rejected(_))
        ));
        let mut refused = Events::start(Session::new(wrong, device_key(0)));
        match notice(&mut refused).await {
            Notice::Disconnected(reason) => assert!(reason.contains("TLS"), "{reason}"),
            other => panic!("expected a disconnect, got {other:?}"),
        }
        drop(refused);

        // The right pin connects over wss.
        let api = Api::new(&prepared.origin, Trust::PinnedKey(pin)).unwrap();
        let mut events = Events::start(Session::new(api, device_key(0)));
        assert_eq!(notice(&mut events).await, Notice::Connected);
        // The server going away is a disconnect, retried in the background.
        stop(server).await;
        assert!(matches!(notice(&mut events).await, Notice::Disconnected(_)));
    });
}

/// The next notice, skipping storage levels: the test server keeps its blobs on the host's
/// disk, so a runner disk over 80% full greets every socket with a Storage event (DR-134).
async fn notice(events: &mut Events) -> Notice {
    loop {
        let notice = tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("a notice within 10 s")
            .expect("the socket task is running");
        if !matches!(
            notice,
            Notice::Event(oxisoft_drive_proto::api::Event::Storage { .. })
        ) {
            return notice;
        }
    }
}

#[test]
fn an_absent_server_is_a_network_error() {
    let prepared = prepare(0, None, "");
    runtime().block_on(async {
        // Never started.
        let api = Api::new(&prepared.origin, Trust::System).unwrap();
        assert!(matches!(api.info().await, Err(ApiError::Network(_))));
        let engine_view = HttpServer::new(Session::new(api, device_key(0)));
        assert!(matches!(
            engine_view.head(COLLECTION).await,
            Err(ServerError::Unavailable(_))
        ));
        assert_eq!(ACCOUNT, AccountId::from_bytes([5; 16]));
    });
}

/// The photo inbox calls (DR-123): a full session hands in the grant, an inbox session signs
/// in with the inbox key, opens an item and uploads its chunks, and gets nothing else; the
/// full session lists and deletes the item.
#[test]
fn inbox_calls_reach_the_server() {
    use oxisoft_drive_chunking::{ChunkKeys, seal_chunk};
    use oxisoft_drive_client::http::Scope;
    use oxisoft_drive_crypto::keys::{AccountKemKey, FileKey};
    use oxisoft_drive_crypto::sign::SigningKey;
    use oxisoft_drive_proto::{
        ChunkRef, INBOX_FORMAT, InboxGrant, InboxItem, InboxKind, InboxPayload, InboxTarget, Name,
    };
    let prepared = prepare(1, None, "");
    runtime().block_on(async {
        let server = start(&prepared).await;
        let full = session(&prepared, 0);
        let api = full.api().clone();
        let token = full.token().await.unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let inbox_key = SigningKey::generate(&mut rng);
        let grant = Signed::sign(
            &device_key(0),
            &InboxGrant {
                format: INBOX_FORMAT,
                account: ACCOUNT,
                device: full.device(),
                inbox_key: inbox_key.verifying_key(),
                collection: COLLECTION,
                issued_ms: 1,
            },
        );
        api.put_inbox_grant(&token, &grant).await.unwrap();

        let file = FileKey::generate(&mut rng);
        let keys = ChunkKeys::new(&file, 0);
        let sealed = seal_chunk(&keys, &mut rng, COLLECTION.as_bytes(), b"photo").unwrap();
        let chunk = ChunkId(sealed.id);
        let mut payload = InboxPayload::new(
            &file,
            Name::new("IMG_0002.JPG").unwrap(),
            InboxKind::Photo,
            5,
            1,
        );
        payload.chunks = vec![ChunkRef { id: chunk, len: 5 }];
        let target = InboxTarget {
            account: ACCOUNT,
            collection: COLLECTION,
            device: full.device(),
            kem_epoch: 0,
            chunk_epoch: 0,
        };
        let kem = AccountKemKey::generate(&mut rng);
        let item = InboxItem::seal(&target, &kem.public_key(), &payload, &mut rng, 1).unwrap();
        let signed = Signed::sign(&inbox_key, &item);

        let inbox = Session::inbox(api.clone(), full.device(), inbox_key);
        assert_eq!((inbox.scope(), full.scope()), (Scope::Inbox, Scope::Full));
        let inbox_token = inbox.token().await.unwrap();
        assert!(api.inbox_quota(&inbox_token).await.unwrap() > 0);
        // Each token reaches its own routes only.
        assert_eq!(
            code(api.devices(&inbox_token).await),
            ErrorCode::Unauthorized
        );
        assert_eq!(
            code(api.inbox_items(&inbox_token, COLLECTION, None, 10).await),
            ErrorCode::Unauthorized
        );
        assert_eq!(code(api.inbox_quota(&token).await), ErrorCode::Unauthorized);

        assert_eq!(
            code(api.create_inbox_item(&token, &signed).await),
            ErrorCode::Unauthorized
        );
        api.create_inbox_item(&inbox_token, &signed).await.unwrap();
        assert!(
            api.put_inbox_chunk(&inbox_token, item.item, chunk, sealed.object.clone())
                .await
                .unwrap()
        );
        assert_eq!(
            code(
                api.put_inbox_chunk(&inbox_token, item.item, chunk, sealed.object)
                    .await
            ),
            ErrorCode::NotFound
        );

        let listed = api.inbox_items(&token, COLLECTION, None, 10).await.unwrap();
        assert_eq!(listed.items.len(), 1);
        assert_eq!(listed.items[0].item.hash(), signed.hash());
        assert_eq!(listed.items[0].grant.hash(), grant.hash());
        let after = Some((listed.items[0].created_ms, item.item));
        let page = api
            .inbox_items(&token, COLLECTION, after, 10)
            .await
            .unwrap();
        assert_eq!(page.items, []);
        api.delete_inbox_item(&token, COLLECTION, item.item)
            .await
            .unwrap();
        assert_eq!(
            code(api.delete_inbox_item(&token, COLLECTION, item.item).await),
            ErrorCode::NotFound
        );
        // The chunk stays readable to the full session until garbage collection decides.
        assert!(api.get_chunk(&token, COLLECTION, chunk).await.is_ok());
        stop(server).await;
    });
}

/// The locked side over HTTP (DR-123): [`InboxHttp`] refuses a full session, and core's
/// uploader sends a photo through an inbox session; the full session lists it and fetches
/// every declared chunk.
#[test]
fn the_uploader_sends_a_photo_over_an_inbox_session() {
    use oxisoft_drive_chunking::ChunkParams;
    use oxisoft_drive_client::http::InboxHttp;
    use oxisoft_drive_core::{InboxUploadApi, InboxUploader, Photo};
    use oxisoft_drive_crypto::keys::AccountKemKey;
    use oxisoft_drive_crypto::sign::SigningKey;
    use oxisoft_drive_proto::{INBOX_FORMAT, InboxGrant, InboxKind, InboxTarget, Name};
    let prepared = prepare(1, None, "");
    runtime().block_on(async {
        let server = start(&prepared).await;
        let full = session(&prepared, 0);
        assert!(
            InboxHttp::new(Arc::clone(&full)).is_none(),
            "full session refused"
        );
        let api = full.api().clone();
        let token = full.token().await.unwrap();
        let key_seed = [0x2c; 32];
        let inbox_key = SigningKey::generate(&mut ChaCha20Rng::from_seed(key_seed));
        let grant = Signed::sign(
            &device_key(0),
            &InboxGrant {
                format: INBOX_FORMAT,
                account: ACCOUNT,
                device: full.device(),
                inbox_key: inbox_key.verifying_key(),
                collection: COLLECTION,
                issued_ms: 1,
            },
        );
        api.put_inbox_grant(&token, &grant).await.unwrap();

        let inbox = InboxHttp::new(Session::inbox(api.clone(), full.device(), inbox_key)).unwrap();
        let quota_before = inbox.inbox_quota().await.unwrap();
        assert!(quota_before > 0);
        let mut rng = ChaCha20Rng::seed_from_u64(12);
        let kem = AccountKemKey::generate(&mut rng);
        let uploader = InboxUploader::new(
            InboxTarget {
                account: ACCOUNT,
                collection: COLLECTION,
                device: full.device(),
                kem_epoch: 0,
                chunk_epoch: 0,
            },
            kem.public_key(),
            SigningKey::generate(&mut ChaCha20Rng::from_seed(key_seed)),
            ChunkParams::new(64, 256, 1024).unwrap(),
        );
        let content: Vec<u8> = (0..3000_u32)
            .map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes()[1])
            .collect();
        let name = Name::new("IMG_0003.JPG").unwrap();
        let sent = uploader
            .upload(
                &inbox,
                &mut rng,
                Photo {
                    name: &name,
                    kind: InboxKind::Photo,
                    mtime_ms: 1,
                    taken_ms: None,
                    content: &content,
                },
                1,
            )
            .await
            .unwrap();
        assert!(sent.chunks_sent > 1, "{sent:?}");

        let listed = api.inbox_items(&token, COLLECTION, None, 10).await.unwrap();
        assert_eq!(listed.items.len(), 1, "complete, so listed");
        let item = listed.items[0].item.decode_unverified().unwrap();
        assert_eq!(item.item, sent.item);
        assert_eq!(item.chunks.len(), sent.chunks_sent);
        for chunk in &item.chunks {
            assert!(api.get_chunk(&token, COLLECTION, *chunk).await.is_ok());
        }
        // The uploaded chunks count: the quota the inbox sees went down.
        assert!(inbox.inbox_quota().await.unwrap() < quota_before);
        // The claiming side deletes the item through its engine view: gone from the list.
        {
            use oxisoft_drive_core::InboxClaimApi;
            let claim = HttpServer::new(Arc::clone(&full));
            claim
                .delete_inbox_item(COLLECTION, sent.item)
                .await
                .unwrap();
            assert!(
                claim
                    .delete_inbox_item(COLLECTION, sent.item)
                    .await
                    .is_err()
            );
        }
        let listed = api.inbox_items(&token, COLLECTION, None, 10).await.unwrap();
        assert_eq!(listed.items.len(), 0, "deleted, so not listed");
        stop(server).await;
    });
}

#[test]
fn a_revoked_device_fetches_its_wipe() {
    // DR-124 (docs/device-revoke.md §2): the keeper revokes the lost device and stores a
    // wipe; the lost device, which can no longer sign in, learns about it by answering a
    // challenge, and the answer verifies against the account key alone.
    use oxisoft_drive_client::http::Scope;
    use oxisoft_drive_proto::api::{PutWipe, WipeAnswer};
    use oxisoft_drive_proto::{DeviceList, DeviceWipe};
    use oxisoft_drive_testkit::account_signing_key;
    let prepared = prepare(1, None, "");
    runtime().block_on(async {
        let server = start(&prepared).await;
        let keeper = session(&prepared, 0);
        let lost = session(&prepared, 1);
        let api = keeper.api().clone();
        let token = keeper.token().await.unwrap();
        lost.token().await.unwrap();

        // Still trusted: the same 401 as a failed sign-in, and so for an unknown device.
        assert_eq!(code(lost.wipe_status().await), ErrorCode::Unauthorized);
        assert_eq!(
            code(session_of_unknown(&prepared).wipe_status().await),
            ErrorCode::Unauthorized
        );
        // An inbox session never asks: its key is not the device identity.
        let inbox = Session::inbox(api.clone(), lost.device(), device_key(1));
        assert_eq!(inbox.scope(), Scope::Inbox);
        assert!(matches!(
            inbox.wipe_status().await,
            Err(ApiError::Decode(_))
        ));

        // The account revokes the lost device.
        let account = account_signing_key();
        let current: DeviceList = api
            .devices(&token)
            .await
            .unwrap()
            .list
            .decode_unverified()
            .unwrap();
        let revoking = DeviceList {
            version: current.version + 1,
            devices: current
                .devices
                .iter()
                .filter(|entry| entry.device == keeper.device())
                .copied()
                .collect(),
            revoked: vec![lost.device()],
            ..current
        };
        let revoking_signed = Signed::sign(account.signing_key(), &revoking);
        let put = PutDevices {
            list: revoking_signed.clone(),
            new_certificates: vec![],
            envelopes: vec![],
        };
        api.put_devices(Some(&token), &put).await.unwrap();
        lost.forget_token().await;
        assert_eq!(code(lost.token().await), ErrorCode::Unauthorized);
        assert_eq!(
            lost.wipe_status().await.unwrap(),
            WipeAnswer::Revoked(Box::new(revoking_signed))
        );

        // The keeper stores a wipe; without a session, or not signed by the caller, refused.
        let wipe = DeviceWipe::new(
            &revoking,
            lost.device(),
            keeper.device(),
            true,
            &mut ChaCha20Rng::seed_from_u64(12),
            1,
        )
        .unwrap();
        let body = PutWipe {
            wipe: Signed::sign(&device_key(0), &wipe),
        };
        assert_eq!(
            code(api.put_wipe("not-a-token", lost.device(), &body).await),
            ErrorCode::Unauthorized
        );
        let forged = PutWipe {
            wipe: Signed::sign(&device_key(1), &wipe),
        };
        assert_eq!(
            code(api.put_wipe(&token, lost.device(), &forged).await),
            ErrorCode::BadRequest
        );
        assert_eq!(
            code(api.put_wipe(&token, keeper.device(), &body).await),
            ErrorCode::BadRequest,
            "path and body must name the same device"
        );
        api.put_wipe(&token, lost.device(), &body).await.unwrap();

        let WipeAnswer::Wipe(order) = lost.wipe_status().await.unwrap() else {
            panic!("expected the wipe");
        };
        let verified = DeviceWipe::verify(
            &order.wipe,
            ACCOUNT,
            &account.verifying_key(),
            &order.issuer,
            &order.list,
        )
        .unwrap();
        assert_eq!(verified, wipe);
        // The keeper, still trusted, gets the same 401 as anyone else.
        assert_eq!(code(keeper.wipe_status().await), ErrorCode::Unauthorized);
        stop(server).await;
    });
}
