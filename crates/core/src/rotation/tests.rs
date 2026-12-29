use oxisoft_drive_crypto::aead;
use oxisoft_drive_crypto::kem::unwrap_with;
use oxisoft_drive_crypto::keys::DeviceIdentity;
use oxisoft_drive_crypto::recovery::RecoveryKey;
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::{DeviceEntry, DeviceId};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::*;

struct Device {
    identity: DeviceIdentity,
    signed: Signed<DeviceCertificate>,
    id: DeviceId,
}

struct World {
    rng: ChaCha20Rng,
    account: AccountId,
    signer: SigningKey,
    pinned: VerifyingKey,
    devices: Vec<Device>,
    current: AccountKey,
    recovery: RecoveryKey,
    signing_key: AccountSigningKey,
    kem_key: AccountKemKey,
    collections: Vec<CollectionId>,
}

fn device(rng: &mut ChaCha20Rng, account: AccountId, key: &SigningKey) -> Device {
    let identity = DeviceIdentity::generate(rng);
    let certificate = DeviceCertificate::new(
        account,
        (identity.verifying_key(), identity.kem_public_key()),
        "device",
        &AccountKey::generate(rng, 0).meta(),
        rng,
        1,
    )
    .unwrap();
    Device {
        id: certificate.device,
        signed: Signed::sign(key, &certificate),
        identity,
    }
}

fn world(seed: u8) -> World {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let account = AccountId::random(&mut rng);
    let signer = SigningKey::generate(&mut rng);
    let devices = (0..3).map(|_| device(&mut rng, account, &signer)).collect();
    let collections = (0..2).map(|_| CollectionId::random(&mut rng)).collect();
    World {
        account,
        pinned: signer.verifying_key(),
        signer,
        devices,
        current: AccountKey::generate(&mut rng, 4),
        recovery: RecoveryKey::generate(&mut rng),
        signing_key: AccountSigningKey::generate(&mut rng),
        kem_key: AccountKemKey::generate(&mut rng),
        collections,
        rng,
    }
}

impl World {
    /// Version 7: trusts devices 0 and 1, revokes device 2.
    fn list(&self) -> DeviceList {
        DeviceList {
            format: DEVICE_FORMAT,
            account: self.account,
            version: 7,
            devices: self.devices[..2]
                .iter()
                .map(|device| DeviceEntry {
                    device: device.id,
                    certificate: CertificateHash(device.signed.hash()),
                })
                .collect(),
            revoked: vec![self.devices[2].id],
        }
    }

    fn rotate_with(
        &mut self,
        list: &Signed<DeviceList>,
        certificates: &[Signed<DeviceCertificate>],
    ) -> Result<RotatedKeys, RotationError> {
        let recovery = self.recovery.wrap_key();
        let input = RotationInput {
            account: self.account,
            account_key: &self.pinned,
            list,
            certificates,
            current: &self.current,
            recovery: &recovery,
            signing_key: &self.signing_key,
            kem_key: &self.kem_key,
            collections: &self.collections,
        };
        rotate_keys(&mut self.rng, &input)
    }

    fn certificates(&self) -> Vec<Signed<DeviceCertificate>> {
        self.devices.iter().map(|d| d.signed.clone()).collect()
    }

    fn rotate(&mut self) -> Result<RotatedKeys, RotationError> {
        let list = Signed::sign(&self.signer, &self.list());
        let certificates = self.certificates();
        self.rotate_with(&list, &certificates)
    }
}

fn find(keys: &RotatedKeys, kind: EnvelopeKind) -> Vec<&Envelope> {
    keys.request
        .envelopes
        .iter()
        .filter(|e| e.kind == kind)
        .collect()
}

#[test]
fn trusted_devices_and_recovery_get_the_new_key_the_revoked_device_nothing() {
    let mut w = world(1);
    let keys = w.rotate().unwrap();
    assert_eq!(keys.request.epoch, 5);
    assert_eq!(keys.account_key.epoch(), 5);
    assert_eq!(keys.for_list, 7);
    assert!(keys.request.envelopes.iter().all(|e| e.epoch == 5));
    let to_devices = find(&keys, EnvelopeKind::AccountKeyToDevice);
    assert_eq!(to_devices.len(), 2);
    let collection_envelope = find(&keys, EnvelopeKind::CollectionKey)[0];
    for device in &w.devices[..2] {
        let sealed = to_devices
            .iter()
            .find(|e| e.device == Some(device.id))
            .unwrap();
        let key: AccountKey = unwrap_with(
            device.identity.kem_secret_key(),
            WrapContext::AccountKeyToDevice,
            &sealed.aad(w.account),
            &sealed.wrapped,
        )
        .unwrap();
        assert_eq!(key.epoch(), 5);
        // The unwrapped key is the batch's key: it opens the collection envelope.
        key.unwrap::<CollectionKey>(
            &collection_envelope.aad(w.account),
            &collection_envelope.wrapped,
        )
        .unwrap();
    }
    // Nothing in the batch opens for the revoked device.
    let revoked = &w.devices[2];
    assert!(to_devices.iter().all(|e| e.device != Some(revoked.id)));
    for sealed in &to_devices {
        assert!(
            unwrap_with::<AccountKey>(
                revoked.identity.kem_secret_key(),
                WrapContext::AccountKeyToDevice,
                &sealed.aad(w.account),
                &sealed.wrapped,
            )
            .is_err()
        );
    }
    // The old account key opens none of the new-epoch envelopes.
    for sealed in find(&keys, EnvelopeKind::CollectionKey) {
        assert!(
            w.current
                .unwrap::<CollectionKey>(&sealed.aad(w.account), &sealed.wrapped)
                .is_err()
        );
    }
    let recovery = find(&keys, EnvelopeKind::AccountKeyToRecovery);
    assert_eq!(recovery.len(), 1);
    let restored = w
        .recovery
        .wrap_key()
        .unwrap_account_key(&recovery[0].aad(w.account), &recovery[0].wrapped)
        .unwrap();
    assert_eq!(restored.epoch(), 5);
}

#[test]
fn the_chain_reaches_the_old_epoch_and_the_account_keys_move_along() {
    let mut w = world(2);
    let keys = w.rotate().unwrap();
    let older = find(&keys, EnvelopeKind::OlderAccountKey);
    assert_eq!(older.len(), 1);
    let previous: AccountKey = keys
        .account_key
        .unwrap(&older[0].aad(w.account), &older[0].wrapped)
        .unwrap();
    assert_eq!(previous.epoch(), 4);
    let signing = find(&keys, EnvelopeKind::AccountSigningKey);
    let signing: AccountSigningKey = keys
        .account_key
        .unwrap(&signing[0].aad(w.account), &signing[0].wrapped)
        .unwrap();
    assert_eq!(signing.verifying_key(), w.signing_key.verifying_key());
    let kem = find(&keys, EnvelopeKind::AccountKemKey);
    let kem: AccountKemKey = keys
        .account_key
        .unwrap(&kem[0].aad(w.account), &kem[0].wrapped)
        .unwrap();
    assert_eq!(kem.public_key(), w.kem_key.public_key());
}

#[test]
fn every_collection_gets_a_fresh_key_of_the_new_epoch() {
    let mut w = world(3);
    let keys = w.rotate().unwrap();
    let sealed = find(&keys, EnvelopeKind::CollectionKey);
    assert_eq!(sealed.len(), w.collections.len());
    assert_eq!(keys.collection_keys.len(), w.collections.len());
    for (collection, key) in &keys.collection_keys {
        assert_eq!(key.epoch(), 5);
        let envelope = sealed
            .iter()
            .find(|e| e.collection == Some(*collection))
            .unwrap();
        let opened: CollectionKey = keys
            .account_key
            .unwrap(&envelope.aad(w.account), &envelope.wrapped)
            .unwrap();
        let sealed_data = aead::seal(&key.meta(), &mut w.rng, b"aad", b"data").unwrap();
        assert!(aead::open(&opened.meta(), b"aad", &sealed_data).is_ok());
    }
    // Two collections never share a key.
    let [(_, first), (_, second)] = &keys.collection_keys[..] else {
        panic!("two collections");
    };
    let sealed_data = aead::seal(&first.meta(), &mut w.rng, b"aad", b"data").unwrap();
    assert!(aead::open(&second.meta(), b"aad", &sealed_data).is_err());
}

#[test]
fn a_list_not_signed_by_the_account_is_refused() {
    let mut w = world(4);
    let forger = SigningKey::generate(&mut w.rng);
    let list = Signed::sign(&forger, &w.list());
    let certificates = w.certificates();
    assert!(matches!(
        w.rotate_with(&list, &certificates),
        Err(RotationError::Rejected(_))
    ));
}

#[test]
fn another_accounts_list_or_format_is_refused() {
    let mut w = world(5);
    let mut other = w.list();
    other.account = AccountId::random(&mut w.rng);
    let certificates = w.certificates();
    let signed = Signed::sign(&w.signer, &other);
    assert_eq!(
        w.rotate_with(&signed, &certificates).unwrap_err(),
        RotationError::WrongAccount
    );
    let mut format = w.list();
    format.format = DEVICE_FORMAT + 1;
    let signed = Signed::sign(&w.signer, &format);
    assert_eq!(
        w.rotate_with(&signed, &certificates).unwrap_err(),
        RotationError::WrongAccount
    );
}

#[test]
fn a_server_swapped_kem_key_gets_no_envelope() {
    let mut w = world(6);
    let list = Signed::sign(&w.signer, &w.list());
    // Missing certificate for a trusted device.
    let certificates = vec![w.devices[0].signed.clone()];
    assert_eq!(
        w.rotate_with(&list, &certificates).unwrap_err(),
        RotationError::MissingCertificate
    );
    // A certificate for device 1's key but with the server's KEM key: its hash is not in the
    // list, so it is never used.
    let server = DeviceIdentity::generate(&mut w.rng);
    let honest = w.devices[1].signed.decode_unverified().unwrap();
    let swapped = DeviceCertificate {
        kem_key: server.kem_public_key(),
        ..honest
    };
    let certificates = vec![
        w.devices[0].signed.clone(),
        Signed::sign(&w.signer, &swapped),
    ];
    assert_eq!(
        w.rotate_with(&list, &certificates).unwrap_err(),
        RotationError::MissingCertificate
    );
    // A list entry pointing at a certificate signed by someone else.
    let other_signer = SigningKey::generate(&mut w.rng);
    let forged = Signed::sign(&other_signer, &swapped);
    let mut bad = w.list();
    bad.devices[1].certificate = CertificateHash(forged.hash());
    let bad = Signed::sign(&w.signer, &bad);
    let certificates = vec![w.devices[0].signed.clone(), forged];
    assert!(matches!(
        w.rotate_with(&bad, &certificates),
        Err(RotationError::Rejected(_))
    ));
    // A list entry naming device 0 with device 1's certificate.
    let mut crossed = w.list();
    crossed.devices[0].certificate = crossed.devices[1].certificate;
    let crossed = Signed::sign(&w.signer, &crossed);
    let certificates = w.certificates();
    assert_eq!(
        w.rotate_with(&crossed, &certificates).unwrap_err(),
        RotationError::MissingCertificate
    );
}

#[test]
fn the_last_epoch_cannot_rotate() {
    let mut w = world(7);
    w.current = AccountKey::generate(&mut w.rng, u32::MAX);
    assert_eq!(
        w.rotate().unwrap_err(),
        RotationError::EpochExhausted(u32::MAX)
    );
}

#[test]
fn debug_shows_counts_never_key_material() {
    let mut w = world(7);
    let keys = w.rotate().unwrap();
    // Exact text: only the epoch, counts and the list version, so a log line can never
    // carry the new account key, a collection key or a wrapped envelope.
    assert_eq!(
        format!("{keys:?}"),
        format!(
            "RotatedKeys {{ epoch: {:?}, envelopes: {}, collections: {}, for_list: {}, .. }}",
            keys.request.epoch,
            keys.request.envelopes.len(),
            keys.collection_keys.len(),
            keys.for_list,
        )
    );
}
