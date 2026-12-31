use oxisoft_drive_crypto::keys::AccountSigningKey;
use oxisoft_drive_proto::api::PairingCreated;
use oxisoft_drive_proto::{DeviceList, PairingId};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::*;
use crate::{NewAccount, SignupInput, new_account};

const NOW: u64 = 1_700_000_000_000;

struct World {
    rng: ChaCha20Rng,
    new: NewAccount,
    list: DeviceList,
    joiner: DeviceIdentity,
    secret: PairingSecret,
    code: PairingCode,
}

fn world(seed: u64) -> World {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let first = DeviceIdentity::generate(&mut rng);
    let new = new_account(
        &mut rng,
        &SignupInput {
            invite: "invite",
            device: &first,
            device_name: "laptop",
            now_ms: NOW,
        },
    )
    .unwrap();
    let list = new.request.list.decode_unverified().unwrap();
    let joiner = DeviceIdentity::generate(&mut rng);
    let secret = PairingSecret::generate(&mut rng);
    let created = PairingCreated {
        pairing: PairingId::from_bytes([7; 16]),
        expires_ms: NOW + 600_000,
    };
    let code = pairing_code("https://drive.example", &created, &joiner, &secret);
    World {
        rng,
        new,
        list,
        joiner,
        secret,
        code,
    }
}

fn input<'a>(w: &'a World, request: &'a PairingRequest) -> ApproveInput<'a> {
    ApproveInput {
        code: &w.code,
        request,
        account: w.new.request.account,
        signing_key: &w.new.signing_key,
        account_keys: std::slice::from_ref(&w.new.account_key),
        list: &w.list,
        device_name: "phone",
        now_ms: NOW,
    }
}

#[test]
fn an_approved_device_joins_with_the_account_key_and_the_next_list() {
    let mut w = world(1);
    let request = pairing_request(&w.joiner);
    assert_eq!(request.verifying_key, w.joiner.verifying_key());
    assert_eq!(w.code.server, "https://drive.example");
    let mut rng = w.rng.clone();
    let approved = approve(&mut rng, &input(&w, &request)).unwrap();
    w.rng = rng;
    let account = w.new.request.account;
    let key = w.new.signing_key.verifying_key();

    // The next list: version 2, signed by the account, trusting both devices, and the
    // certificate hash it holds is the one sent.
    let next = approved.put.list.verify(&key).unwrap();
    assert_eq!(next.version, 2);
    assert_eq!(next.devices.len(), 2);
    assert!(next.is_trusted(&approved.device));
    assert!(next.is_trusted(&w.list.devices[0].device));
    assert_eq!(
        next.devices[1].certificate,
        CertificateHash(approved.put.new_certificates[0].hash())
    );
    assert_eq!(approved.put.envelopes, approved.approval.envelopes);
    assert_eq!(
        approved.device,
        DeviceId::from_key(&w.joiner.verifying_key())
    );

    let joined = accept_approval(&w.joiner, &w.secret, &approved.approval).unwrap();
    assert_eq!(joined.account, account);
    assert_eq!(joined.signing_key, key);
    assert_eq!(joined.certificate.device, approved.device);
    assert_eq!(joined.account_keys.len(), 1);
    assert_eq!(joined.account_keys[0].epoch(), FIRST_EPOCH_FOR_TEST);
    // The received account key is the real one: it opens the account signing key envelope.
    let signing = w
        .new
        .request
        .envelopes
        .iter()
        .find(|e| e.kind == EnvelopeKind::AccountSigningKey)
        .unwrap();
    let opened: AccountSigningKey = joined.account_keys[0]
        .unwrap(&signing.aad(account), &signing.wrapped)
        .unwrap();
    assert_eq!(opened.verifying_key(), key);
    // The device name is sealed under the account meta key.
    assert_eq!(
        joined.certificate.name(&w.new.account_key.meta()).unwrap(),
        "phone"
    );
}

const FIRST_EPOCH_FOR_TEST: u32 = crate::FIRST_EPOCH;

#[test]
fn keys_the_server_swapped_are_refused() {
    let mut w = world(2);
    let stranger = DeviceIdentity::generate(&mut w.rng);
    let swapped = pairing_request(&stranger);
    let mut rng = w.rng.clone();
    assert_eq!(
        approve(&mut rng, &input(&w, &swapped)).unwrap_err(),
        PairingError::KeysMismatch
    );
}

#[test]
fn a_listed_device_list_mismatch_or_no_key_is_refused() {
    let w = world(3);
    let request = pairing_request(&w.joiner);
    let mut rng = w.rng.clone();
    let none: [AccountKey; 0] = [];
    let mut no_key = input(&w, &request);
    no_key.account_keys = &none;
    assert_eq!(
        approve(&mut rng, &no_key).unwrap_err(),
        PairingError::NoAccountKey
    );
    let mut other = w.list.clone();
    other.account = AccountId::random(&mut rng);
    let mut wrong = input(&w, &request);
    wrong.list = &other;
    assert_eq!(
        approve(&mut rng, &wrong).unwrap_err(),
        PairingError::WrongList
    );
    // Approving the same device twice: the second time it is already listed.
    let approved = approve(&mut rng, &input(&w, &request)).unwrap();
    let key = w.new.signing_key.verifying_key();
    let listed = approved.put.list.verify(&key).unwrap();
    let mut again = input(&w, &request);
    again.list = &listed;
    assert_eq!(
        approve(&mut rng, &again).unwrap_err(),
        PairingError::AlreadyListed
    );
    let mut revoked = w.list.clone();
    revoked.revoked.push(approved.device);
    let mut gone = input(&w, &request);
    gone.list = &revoked;
    assert_eq!(
        approve(&mut rng, &gone).unwrap_err(),
        PairingError::AlreadyListed
    );
}

#[test]
fn the_new_device_refuses_forged_or_foreign_approvals() {
    let w = world(4);
    let request = pairing_request(&w.joiner);
    let mut rng = w.rng.clone();
    let approved = approve(&mut rng, &input(&w, &request)).unwrap();

    // A server without the secret can't make the MAC.
    let other_secret = PairingSecret::generate(&mut rng);
    assert_eq!(
        accept_approval(&w.joiner, &other_secret, &approved.approval).unwrap_err(),
        PairingError::BadMac
    );
    // Nor swap in its own account key: the MAC covers it.
    let mut forged = approved.approval.clone();
    forged.signing_key = AccountSigningKey::generate(&mut rng).verifying_key();
    assert_eq!(
        accept_approval(&w.joiner, &w.secret, &forged).unwrap_err(),
        PairingError::BadMac
    );
    // An approval for another device (same secret) carries the wrong certificate.
    let stranger = DeviceIdentity::generate(&mut rng);
    assert!(matches!(
        accept_approval(&stranger, &w.secret, &approved.approval).unwrap_err(),
        PairingError::Certificate(_)
    ));
    // Envelopes must be account keys for this device that open.
    let mut empty = approved.approval.clone();
    empty.envelopes.clear();
    assert_eq!(
        accept_approval(&w.joiner, &w.secret, &empty).unwrap_err(),
        PairingError::Envelope
    );
    let mut damaged = approved.approval.clone();
    damaged.envelopes[0].wrapped[40] ^= 1;
    assert_eq!(
        accept_approval(&w.joiner, &w.secret, &damaged).unwrap_err(),
        PairingError::Envelope
    );
    let mut relabelled = approved.approval.clone();
    relabelled.envelopes[0].epoch = 5;
    assert_eq!(
        accept_approval(&w.joiner, &w.secret, &relabelled).unwrap_err(),
        PairingError::Envelope
    );
    let mut wrong_kind = approved.approval.clone();
    wrong_kind.envelopes[0].kind = EnvelopeKind::AccountKeyToRecovery;
    assert_eq!(
        accept_approval(&w.joiner, &w.secret, &wrong_kind).unwrap_err(),
        PairingError::Envelope
    );
    let mut for_other = approved.approval.clone();
    for_other.envelopes[0].device = Some(DeviceId::from_key(&stranger.verifying_key()));
    assert_eq!(
        accept_approval(&w.joiner, &w.secret, &for_other).unwrap_err(),
        PairingError::Envelope
    );
}

/// An approval whose certificate is for `keys`, signed by the account (so only the key check
/// can refuse it).
fn with_certificate(
    w: &World,
    approval: &PairingApproval,
    keys: (VerifyingKey, oxisoft_drive_crypto::kem::KemPublicKey),
) -> PairingApproval {
    let mut rng = w.rng.clone();
    let certificate = DeviceCertificate::new(
        w.new.request.account,
        keys,
        "phone",
        &w.new.account_key.meta(),
        &mut rng,
        NOW,
    )
    .unwrap();
    let mut approval = approval.clone();
    approval.certificate = Signed::sign(w.new.signing_key.signing_key(), &certificate);
    approval
}

#[test]
fn a_certificate_must_carry_both_of_this_devices_keys() {
    // Each key on its own: one matching key is not enough (DR-151 mutant).
    let w = world(6);
    let request = pairing_request(&w.joiner);
    let mut rng = w.rng.clone();
    let approved = approve(&mut rng, &input(&w, &request)).unwrap();
    let stranger = DeviceIdentity::generate(&mut rng);
    let other_kem = with_certificate(
        &w,
        &approved.approval,
        (w.joiner.verifying_key(), stranger.kem_public_key()),
    );
    assert_eq!(
        accept_approval(&w.joiner, &w.secret, &other_kem).unwrap_err(),
        PairingError::Certificate("other keys".into())
    );
    let other_signer = with_certificate(
        &w,
        &approved.approval,
        (stranger.verifying_key(), w.joiner.kem_public_key()),
    );
    assert_eq!(
        accept_approval(&w.joiner, &w.secret, &other_signer).unwrap_err(),
        PairingError::Certificate("other keys".into())
    );
}

#[test]
fn every_envelope_field_is_checked_even_when_it_opens() {
    // The account key re-wrapped to this device under the changed envelope's own AAD, so the
    // unwrap succeeds: each field check must refuse it on its own (DR-151 mutants).
    let w = world(7);
    let request = pairing_request(&w.joiner);
    let mut rng = w.rng.clone();
    let approved = approve(&mut rng, &input(&w, &request)).unwrap();
    let stranger = DeviceIdentity::generate(&mut rng);
    for change in 0..3 {
        let mut approval = approved.approval.clone();
        let envelope = &mut approval.envelopes[0];
        match change {
            0 => envelope.kind = EnvelopeKind::AccountKeyToRecovery,
            1 => envelope.device = Some(DeviceId::from_key(&stranger.verifying_key())),
            _ => {
                envelope.collection = Some(oxisoft_drive_proto::CollectionId::from_bytes([3; 16]));
            }
        }
        envelope.wrapped = wrap_to(
            &mut rng,
            &w.joiner.kem_public_key(),
            WrapContext::AccountKeyToDevice,
            &envelope.aad(approval.account),
            &w.new.account_key,
        )
        .unwrap();
        assert_eq!(
            accept_approval(&w.joiner, &w.secret, &approval).unwrap_err(),
            PairingError::Envelope,
            "change {change}"
        );
    }
}

#[test]
fn older_epochs_are_all_sent_and_the_newest_seals_the_name() {
    let mut w = world(5);
    let newer = AccountKey::generate(&mut w.rng, 1);
    let keys = [newer, AccountKey::generate(&mut w.rng, 0)];
    let request = pairing_request(&w.joiner);
    let mut both = input(&w, &request);
    both.account_keys = &keys;
    let mut rng = w.rng.clone();
    let approved = approve(&mut rng, &both).unwrap();
    let joined = accept_approval(&w.joiner, &w.secret, &approved.approval).unwrap();
    let epochs: Vec<u32> = joined.account_keys.iter().map(AccountKey::epoch).collect();
    assert_eq!(epochs, [0, 1]);
    // The name opens under epoch 1's meta key, not under epoch 0's.
    assert!(joined.certificate.name(&keys[0].meta()).is_ok());
    assert!(joined.certificate.name(&keys[1].meta()).is_err());
}
