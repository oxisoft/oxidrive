use oxisoft_drive_crypto::keys::DeviceIdentity;
use oxisoft_drive_proto::Envelope;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::*;
use crate::{NewAccount, SignupInput, new_account};

struct World {
    device: DeviceIdentity,
    id: DeviceId,
    new: NewAccount,
}

fn world(seed: u64) -> World {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let device = DeviceIdentity::generate(&mut rng);
    let new = new_account(
        &mut rng,
        &SignupInput {
            invite: "invite",
            device: &device,
            device_name: "laptop",
            now_ms: 1_700_000_000_000,
        },
    )
    .unwrap();
    let id = DeviceId::from_key(&device.verifying_key());
    World { device, id, new }
}

impl World {
    fn keys(&self) -> Keys {
        Keys {
            envelopes: self.new.request.envelopes.clone(),
        }
    }

    fn open(&self, keys: &Keys) -> Result<DeviceKeys, KeysError> {
        open_device_keys(
            self.device.kem_secret_key(),
            self.id,
            self.new.request.account,
            keys,
        )
    }

    fn edit(&self, kind: EnvelopeKind, change: impl Fn(&mut Envelope)) -> Keys {
        let mut keys = self.keys();
        keys.envelopes
            .iter_mut()
            .filter(|e| e.kind == kind)
            .for_each(change);
        keys
    }
}

#[test]
fn a_new_accounts_keys_open_on_its_device() {
    let w = world(1);
    let opened = w.open(&w.keys()).unwrap();
    assert_eq!(opened.account_keys.len(), 1);
    assert_eq!(opened.account_keys[0].epoch(), w.new.account_key.epoch());
    assert_eq!(
        opened.signing_key.verifying_key(),
        w.new.signing_key.verifying_key()
    );
    assert!(format!("{opened:?}").contains("epochs: 1"));
}

#[test]
fn another_device_has_no_account_key() {
    let w = world(2);
    let other = world(3);
    let refused = open_device_keys(
        other.device.kem_secret_key(),
        other.id,
        w.new.request.account,
        &w.keys(),
    );
    assert_eq!(refused.unwrap_err(), KeysError::NoAccountKey);
    // Its own envelope relabelled to this device doesn't open either.
    let mut keys = w.keys();
    for e in &mut keys.envelopes {
        if e.kind == EnvelopeKind::AccountKeyToDevice {
            e.device = Some(other.id);
        }
    }
    let refused = open_device_keys(
        other.device.kem_secret_key(),
        other.id,
        w.new.request.account,
        &keys,
    );
    assert_eq!(refused.unwrap_err(), KeysError::Envelope);
}

#[test]
fn a_bad_device_envelope_is_refused() {
    let w = world(4);
    let damaged = w.edit(EnvelopeKind::AccountKeyToDevice, |e| e.wrapped[40] ^= 1);
    assert_eq!(w.open(&damaged).unwrap_err(), KeysError::Envelope);
    let relabelled = w.edit(EnvelopeKind::AccountKeyToDevice, |e| e.epoch = 1);
    assert_eq!(w.open(&relabelled).unwrap_err(), KeysError::Envelope);
    let in_collection = w.edit(EnvelopeKind::AccountKeyToDevice, |e| {
        e.collection = Some(oxisoft_drive_proto::CollectionId::from_bytes([1; 16]));
    });
    assert_eq!(w.open(&in_collection).unwrap_err(), KeysError::Envelope);
    let mut twice = w.keys();
    let own = twice
        .envelopes
        .iter()
        .find(|e| e.kind == EnvelopeKind::AccountKeyToDevice)
        .unwrap()
        .clone();
    twice.envelopes.push(own);
    assert_eq!(w.open(&twice).unwrap_err(), KeysError::Envelope);
}

#[test]
fn the_signing_key_must_open() {
    let w = world(5);
    let damaged = w.edit(EnvelopeKind::AccountSigningKey, |e| e.wrapped[40] ^= 1);
    assert_eq!(w.open(&damaged).unwrap_err(), KeysError::NoSigningKey);
    let other_epoch = w.edit(EnvelopeKind::AccountSigningKey, |e| e.epoch = 7);
    assert_eq!(w.open(&other_epoch).unwrap_err(), KeysError::NoSigningKey);
    let for_a_device = w.edit(EnvelopeKind::AccountSigningKey, |e| e.device = Some(w.id));
    assert_eq!(w.open(&for_a_device).unwrap_err(), KeysError::NoSigningKey);
    // Also when re-wrapped under that envelope's own AAD, so it would open: a signing key
    // envelope addressed to a device is not the account's (DR-151 mutant).
    let rng = ChaCha20Rng::seed_from_u64(55);
    let account = w.new.request.account;
    let rewrapped = w.edit(EnvelopeKind::AccountSigningKey, |e| {
        e.device = Some(w.id);
        e.wrapped = w
            .new
            .account_key
            .wrap(&mut rng.clone(), &e.aad(account), &w.new.signing_key)
            .unwrap();
    });
    assert_eq!(w.open(&rewrapped).unwrap_err(), KeysError::NoSigningKey);
    let mut none = w.keys();
    none.envelopes
        .retain(|e| e.kind != EnvelopeKind::AccountSigningKey);
    assert_eq!(w.open(&none).unwrap_err(), KeysError::NoSigningKey);
    // A damaged copy next to the good one is skipped.
    let mut extra = w.keys();
    let mut bad = extra
        .envelopes
        .iter()
        .find(|e| e.kind == EnvelopeKind::AccountSigningKey)
        .unwrap()
        .clone();
    bad.wrapped[40] ^= 1;
    extra.envelopes.insert(0, bad);
    assert!(w.open(&extra).is_ok());
}
