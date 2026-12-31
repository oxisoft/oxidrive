use oxisoft_drive_crypto::kem::unwrap_with;
use oxisoft_drive_proto::DeviceId;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::*;

fn signup(seed: u64) -> (DeviceIdentity, NewAccount) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let device = DeviceIdentity::generate(&mut rng);
    let account = new_account(
        &mut rng,
        &SignupInput {
            invite: "invite-code",
            device: &device,
            device_name: "laptop",
            now_ms: 1_700_000_000_000,
        },
    )
    .unwrap();
    (device, account)
}

fn find(account: &NewAccount, kind: EnvelopeKind) -> &Envelope {
    let mut found = account.request.envelopes.iter().filter(|e| e.kind == kind);
    let envelope = found.next().unwrap();
    assert!(found.next().is_none(), "one {kind:?} envelope");
    envelope
}

#[test]
fn the_request_is_signed_by_the_account_and_lists_only_this_device() {
    let (device, new) = signup(1);
    let request = &new.request;
    assert_eq!(request.invite, "invite-code");
    assert_eq!(request.signing_key, new.signing_key.verifying_key());
    let certificate =
        DeviceCertificate::verify(&request.first_device, request.account, &request.signing_key)
            .unwrap();
    let id = DeviceId::from_key(&device.verifying_key());
    assert_eq!(certificate.device, id);
    assert_eq!(certificate.kem_key, device.kem_public_key());
    assert_eq!(certificate.created_ms, 1_700_000_000_000);
    assert_eq!(certificate.name(&new.account_key.meta()).unwrap(), "laptop");
    let list = request.list.verify(&request.signing_key).unwrap();
    list.check_update(None).unwrap();
    assert_eq!(list.account, request.account);
    assert_eq!(list.version, 1);
    assert_eq!(list.revoked, Vec::<DeviceId>::new());
    assert_eq!(
        list.devices,
        vec![DeviceEntry {
            device: id,
            certificate: CertificateHash(request.first_device.hash()),
        }]
    );
    assert!(list.is_trusted(&id));
    let publication = request.kem_key.verify(&request.signing_key).unwrap();
    assert_eq!(publication.format, DEVICE_FORMAT);
    assert_eq!(publication.account, request.account);
    assert_eq!(publication.kem_key, new.kem_key.public_key());
}

#[test]
fn the_envelopes_are_the_ones_the_server_wants_and_open_for_device_and_recovery() {
    let (device, new) = signup(2);
    let account = new.request.account;
    assert_eq!(new.request.envelopes.len(), 4);
    assert!(
        new.request
            .envelopes
            .iter()
            .all(|e| e.epoch == FIRST_EPOCH && e.collection.is_none() && !e.wrapped.is_empty())
    );
    let to_device = find(&new, EnvelopeKind::AccountKeyToDevice);
    assert_eq!(
        to_device.device,
        Some(DeviceId::from_key(&device.verifying_key()))
    );
    let key: AccountKey = unwrap_with(
        device.kem_secret_key(),
        WrapContext::AccountKeyToDevice,
        &to_device.aad(account),
        &to_device.wrapped,
    )
    .unwrap();
    assert_eq!(key.epoch(), FIRST_EPOCH);
    let recovered = find(&new, EnvelopeKind::AccountKeyToRecovery);
    assert_eq!(recovered.device, None);
    let words = new.recovery.to_words().unwrap();
    let from_words = RecoveryKey::from_words(&words)
        .unwrap()
        .wrap_key()
        .unwrap_account_key(&recovered.aad(account), &recovered.wrapped)
        .unwrap();
    // Both unwrapped keys are the account key: they open the signing and KEM key envelopes.
    for opener in [&key, &from_words, &new.account_key] {
        let signing = find(&new, EnvelopeKind::AccountSigningKey);
        let opened: AccountSigningKey = opener
            .unwrap(&signing.aad(account), &signing.wrapped)
            .unwrap();
        assert_eq!(opened.verifying_key(), new.signing_key.verifying_key());
        let kem = find(&new, EnvelopeKind::AccountKemKey);
        let opened: AccountKemKey = opener.unwrap(&kem.aad(account), &kem.wrapped).unwrap();
        assert_eq!(opened.public_key(), new.kem_key.public_key());
    }
    // Another device's KEM key opens nothing.
    let (stranger, _) = signup(3);
    assert!(
        unwrap_with::<AccountKey>(
            stranger.kem_secret_key(),
            WrapContext::AccountKeyToDevice,
            &to_device.aad(account),
            &to_device.wrapped,
        )
        .is_err()
    );
}

#[test]
fn every_signup_is_a_fresh_account() {
    let (_, one) = signup(4);
    let (_, two) = signup(5);
    assert_ne!(one.request.account, two.request.account);
    assert_ne!(one.request.signing_key, two.request.signing_key);
    let debug = format!("{one:?}");
    assert!(debug.contains("NewAccount") && debug.contains("envelopes: 4"));
}
