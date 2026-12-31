//! Core's sans-I/O pairing against the real service (DR-113): a new device asks to join,
//! the signed-in device of the account reads the pending keys from the service, checks
//! them against the pairing code, puts the next list and approves; the new device reads
//! the approval, accepts it, signs in with its own key, and the list the service then
//! serves trusts both devices. Approving before the new list is put is refused.

use oxisoft_drive_core::{
    ApproveInput, DevicesInput, NewAccount, SignupInput, VerifiedDevices, accept_approval, approve,
    new_account, pairing_code, pairing_request, verify_devices,
};
use oxisoft_drive_crypto::keys::{AccountSigningKey, DeviceIdentity};
use oxisoft_drive_crypto::pairing::PairingSecret;
use oxisoft_drive_crypto::sign::SignContext;
use oxisoft_drive_proto::api::PairingState;
use oxisoft_drive_proto::{AccountId, DeviceId, EnvelopeKind, auth_message};
use oxisoft_drive_server::{Caller, ServiceError};
use oxisoft_drive_server_sqlite::SqliteStore;
use oxisoft_drive_testkit::ServiceServer;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const ORIGIN: &str = "https://drive.example";
const NOW_MS: u64 = 1_700_000_000_000;

/// A fresh account on the real service around one device.
struct World {
    real: ServiceServer<SqliteStore>,
    new: NewAccount,
    first: DeviceIdentity,
    account: AccountId,
}

#[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
fn account(rng: &mut ChaCha20Rng) -> World {
    let real = ServiceServer::sqlite(1).unwrap();
    let service = real.service();
    let first = DeviceIdentity::generate(rng);
    let invite = real.run(service.create_invite(DAY_MS, "")).unwrap();
    let new = new_account(
        rng,
        &SignupInput {
            invite: &invite,
            device: &first,
            device_name: "laptop",
            now_ms: NOW_MS,
        },
    )
    .unwrap();
    let account = real
        .run(service.create_account_by_invite(&new.request))
        .unwrap();
    World {
        real,
        new,
        first,
        account,
    }
}

#[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
fn sign_in(real: &ServiceServer<SqliteStore>, device: &DeviceIdentity) -> Caller {
    let service = real.service();
    let id = DeviceId::from_key(&device.verifying_key());
    let challenge = real.run(service.challenge(id)).unwrap();
    let signature = device.signing_key().sign(
        SignContext::AuthChallenge,
        &auth_message(ORIGIN, &challenge.nonce, id),
    );
    let session = real
        .run(service.sign_in(id, &challenge.nonce, &signature, ORIGIN))
        .unwrap();
    real.run(service.authenticate(&session.token)).unwrap()
}

#[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
fn served_list(a: &World) -> VerifiedDevices {
    let served = a.real.run(a.real.service().devices(a.account)).unwrap();
    verify_devices(DevicesInput {
        account: a.account,
        account_key: &a.new.signing_key.verifying_key(),
        fetched: &served,
        remembered: None,
    })
    .unwrap()
}

#[test]
fn a_core_pairing_round_trips_through_the_service() {
    let mut rng = ChaCha20Rng::seed_from_u64(115);
    let a = account(&mut rng);
    let service = a.real.service();
    let signed_in = sign_in(&a.real, &a.first);

    // New device: ask to join, show the code.
    let joining = DeviceIdentity::generate(&mut rng);
    let secret = PairingSecret::generate(&mut rng);
    let created = a
        .real
        .run(service.create_pairing(&pairing_request(&joining)))
        .unwrap();
    let code = pairing_code(ORIGIN, &created, &joining, &secret);

    // Approver: read the pending keys from the service, approve against the code.
    let PairingState::Pending(request) =
        a.real.run(service.pairing_state(created.pairing)).unwrap()
    else {
        panic!("the pairing should be pending");
    };
    let list = served_list(&a).list;
    let approved = approve(
        &mut rng,
        &ApproveInput {
            code: &code,
            request: &request,
            account: a.account,
            signing_key: &a.new.signing_key,
            account_keys: std::slice::from_ref(&a.new.account_key),
            list: &list,
            device_name: "phone",
            now_ms: NOW_MS,
        },
    )
    .unwrap();
    let joined_id = DeviceId::from_key(&joining.verifying_key());
    assert_eq!(approved.device, joined_id);
    a.real
        .run(service.put_devices(Some(signed_in), &approved.put))
        .unwrap();
    a.real
        .run(service.approve_pairing(signed_in, created.pairing, &approved.approval))
        .unwrap();

    // New device: read the approval, accept it, sign in with its own key.
    let PairingState::Approved(approval) =
        a.real.run(service.pairing_state(created.pairing)).unwrap()
    else {
        panic!("the pairing should be approved");
    };
    let joined = accept_approval(&joining, &secret, &approval).unwrap();
    assert_eq!(joined.account, a.account);
    assert_eq!(joined.certificate.device, joined_id);
    assert_eq!(joined.account_keys.len(), 1);
    assert_eq!(joined.account_keys[0].epoch(), a.new.account_key.epoch());
    let caller = sign_in(&a.real, &joining);
    assert_eq!((caller.account, caller.device), (a.account, joined_id));

    // The received account key is the real one: it opens the account signing key envelope
    // the service hands the new device.
    let keys = a.real.run(service.keys(caller)).unwrap();
    let signing = keys
        .envelopes
        .iter()
        .find(|e| e.kind == EnvelopeKind::AccountSigningKey)
        .unwrap();
    let opened: AccountSigningKey = joined.account_keys[0]
        .unwrap(&signing.aad(a.account), &signing.wrapped)
        .unwrap();
    assert_eq!(opened.verifying_key(), a.new.signing_key.verifying_key());
    // Its own envelope is the one the signed_in wrapped for it.
    assert!(
        keys.envelopes
            .iter()
            .any(|e| { e.kind == EnvelopeKind::AccountKeyToDevice && e.device == Some(joined_id) })
    );

    // The served list now trusts both devices.
    let verified = served_list(&a);
    assert_eq!(verified.list.version, list.version + 1);
    assert_eq!(verified.trusted.len(), 2);
    assert!(verified.trusted.contains_key(&joined_id));
    assert!(verified.trusted.contains_key(&signed_in.device));

    // An approved pairing can't be approved again.
    assert!(matches!(
        a.real
            .run(service.approve_pairing(signed_in, created.pairing, &approved.approval)),
        Err(ServiceError::NotFound)
    ));
}

#[test]
fn approving_before_the_new_list_is_put_is_refused() {
    let mut rng = ChaCha20Rng::seed_from_u64(116);
    let a = account(&mut rng);
    let service = a.real.service();
    let signed_in = sign_in(&a.real, &a.first);
    let joining = DeviceIdentity::generate(&mut rng);
    let secret = PairingSecret::generate(&mut rng);
    let request = pairing_request(&joining);
    let created = a.real.run(service.create_pairing(&request)).unwrap();
    let code = pairing_code(ORIGIN, &created, &joining, &secret);
    let list = served_list(&a).list;
    let approved = approve(
        &mut rng,
        &ApproveInput {
            code: &code,
            request: &request,
            account: a.account,
            signing_key: &a.new.signing_key,
            account_keys: std::slice::from_ref(&a.new.account_key),
            list: &list,
            device_name: "phone",
            now_ms: NOW_MS,
        },
    )
    .unwrap();
    assert!(matches!(
        a.real
            .run(service.approve_pairing(signed_in, created.pairing, &approved.approval)),
        Err(ServiceError::Invalid(_))
    ));
    assert!(matches!(
        a.real.run(service.pairing_state(created.pairing)).unwrap(),
        PairingState::Pending(_)
    ));
}
