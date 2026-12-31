//! Core's sans-I/O signup against the real service (DR-113): the request [`new_account`]
//! builds is accepted by `create_account_by_invite`, the new device signs in with its own
//! key, and the list the service then serves verifies with the new account key and trusts
//! exactly that device. A used invite is refused for a second signup.

use oxisoft_drive_core::{DevicesInput, NewAccount, SignupInput, new_account, verify_devices};
use oxisoft_drive_crypto::keys::DeviceIdentity;
use oxisoft_drive_crypto::sign::SignContext;
use oxisoft_drive_proto::{DeviceId, auth_message};
use oxisoft_drive_server::ServiceError;
use oxisoft_drive_testkit::ServiceServer;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const ORIGIN: &str = "https://drive.example";

#[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
fn signup(rng: &mut ChaCha20Rng, invite: &str, device: &DeviceIdentity) -> NewAccount {
    new_account(
        rng,
        &SignupInput {
            invite,
            device,
            device_name: "laptop",
            now_ms: 1_700_000_000_000,
        },
    )
    .unwrap()
}

#[test]
fn a_core_signup_is_accepted_and_its_device_signs_in() {
    let real = ServiceServer::sqlite(1).unwrap();
    let service = real.service();
    let mut rng = ChaCha20Rng::seed_from_u64(113);
    let device = DeviceIdentity::generate(&mut rng);
    let invite = real.run(service.create_invite(DAY_MS, "")).unwrap();
    let new = signup(&mut rng, &invite, &device);

    let account = real
        .run(service.create_account_by_invite(&new.request))
        .unwrap();
    assert_eq!(account, new.request.account);

    // The new device signs in with nothing but its own key.
    let id = DeviceId::from_key(&device.verifying_key());
    let challenge = real.run(service.challenge(id)).unwrap();
    let signature = device.signing_key().sign(
        SignContext::AuthChallenge,
        &auth_message(ORIGIN, &challenge.nonce, id),
    );
    let session = real
        .run(service.sign_in(id, &challenge.nonce, &signature, ORIGIN))
        .unwrap();
    let caller = real.run(service.authenticate(&session.token)).unwrap();
    assert_eq!((caller.account, caller.device), (account, id));

    // The served list verifies with the new account key and trusts only this device.
    let served = real.run(service.devices(account)).unwrap();
    let verified = verify_devices(DevicesInput {
        account,
        account_key: &new.signing_key.verifying_key(),
        fetched: &served,
        remembered: None,
    })
    .unwrap();
    assert_eq!(verified.trusted.len(), 1);
    assert!(verified.trusted.contains_key(&id));
    assert!(verified.revoked.is_empty());
}

#[test]
fn a_used_invite_is_refused_for_a_second_signup() {
    let real = ServiceServer::sqlite(1).unwrap();
    let service = real.service();
    let mut rng = ChaCha20Rng::seed_from_u64(114);
    let invite = real.run(service.create_invite(DAY_MS, "")).unwrap();
    let device = DeviceIdentity::generate(&mut rng);
    let first = signup(&mut rng, &invite, &device);
    real.run(service.create_account_by_invite(&first.request))
        .unwrap();
    let device = DeviceIdentity::generate(&mut rng);
    let second = signup(&mut rng, &invite, &device);
    assert!(matches!(
        real.run(service.create_account_by_invite(&second.request)),
        Err(ServiceError::Forbidden(_))
    ));
}
