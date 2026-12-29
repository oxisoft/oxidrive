use oxisoft_drive_crypto::keys::{AccountKey, DeviceIdentity};
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::{DEVICE_FORMAT, DeviceEntry};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::*;

struct Device {
    id: DeviceId,
    key: VerifyingKey,
    signed: Signed<DeviceCertificate>,
}

struct World {
    rng: ChaCha20Rng,
    account: AccountId,
    account_key: SigningKey,
    laptop: Device,
    phone: Device,
    tablet: Device,
}

fn device(rng: &mut ChaCha20Rng, account: AccountId, key: &SigningKey, name: &str) -> Device {
    let identity = DeviceIdentity::generate(rng);
    let certificate = DeviceCertificate::new(
        account,
        (identity.verifying_key(), identity.kem_public_key()),
        name,
        &AccountKey::generate(rng, 0).meta(),
        rng,
        1,
    )
    .unwrap();
    Device {
        id: certificate.device,
        key: identity.verifying_key(),
        signed: Signed::sign(key, &certificate),
    }
}

fn world(seed: u8) -> World {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let account = AccountId::random(&mut rng);
    let account_key = SigningKey::generate(&mut rng);
    let laptop = device(&mut rng, account, &account_key, "laptop");
    let phone = device(&mut rng, account, &account_key, "phone");
    let tablet = device(&mut rng, account, &account_key, "tablet");
    World {
        rng,
        account,
        account_key,
        laptop,
        phone,
        tablet,
    }
}

fn entry(device: &Device) -> DeviceEntry {
    DeviceEntry {
        device: device.id,
        certificate: CertificateHash(device.signed.hash()),
    }
}

impl World {
    fn list(&self, version: u64, trusted: &[&Device], revoked: &[&Device]) -> DeviceList {
        DeviceList {
            format: DEVICE_FORMAT,
            account: self.account,
            version,
            devices: trusted.iter().map(|device| entry(device)).collect(),
            revoked: revoked.iter().map(|device| device.id).collect(),
        }
    }

    fn served(&self, list: &DeviceList, certificates: &[&Device]) -> Devices {
        Devices {
            list: Signed::sign(&self.account_key, list),
            certificates: certificates.iter().map(|d| d.signed.clone()).collect(),
        }
    }

    fn check(
        &self,
        fetched: &Devices,
        remembered: Option<&Devices>,
    ) -> Result<VerifiedDevices, DeviceListError> {
        verify_devices(DevicesInput {
            account: self.account,
            account_key: &self.account_key.verifying_key(),
            fetched,
            remembered,
        })
    }

    /// Laptop + phone trusted at version 1.
    fn v1(&self) -> Devices {
        let list = self.list(1, &[&self.laptop, &self.phone], &[]);
        self.served(&list, &[&self.laptop, &self.phone])
    }

    /// Phone revoked at version 2, tablet added.
    fn v2(&self) -> Devices {
        let list = self.list(2, &[&self.laptop, &self.tablet], &[&self.phone]);
        self.served(&list, &[&self.laptop, &self.tablet, &self.phone])
    }
}

fn keys(devices: &[&Device]) -> BTreeMap<DeviceId, VerifyingKey> {
    devices.iter().map(|d| (d.id, d.key.clone())).collect()
}

#[test]
fn first_list_is_accepted_and_builds_the_trusted_map() {
    let w = world(1);
    let fetched = w.v1();
    let verified = w.check(&fetched, None).unwrap();
    assert!(verified.changed);
    assert_eq!(verified.list.version, 1);
    assert_eq!(verified.trusted, keys(&[&w.laptop, &w.phone]));
    assert!(verified.revoked.is_empty());
    assert_eq!(verified.remember, fetched);
}

#[test]
fn same_list_again_is_unchanged() {
    let w = world(2);
    let v1 = w.v1();
    let verified = w.check(&v1, Some(&v1)).unwrap();
    assert!(!verified.changed);
    assert_eq!(verified.trusted, keys(&[&w.laptop, &w.phone]));
}

#[test]
fn newer_list_replaces_and_keeps_the_revoked_key() {
    let w = world(3);
    let v2 = w.v2();
    let verified = w.check(&v2, Some(&w.v1())).unwrap();
    assert!(verified.changed);
    assert_eq!(verified.trusted, keys(&[&w.laptop, &w.tablet]));
    assert_eq!(verified.revoked, keys(&[&w.phone]));
    assert_eq!(verified.remember.list, v2.list);
    assert_eq!(verified.remember.certificates.len(), 3);
}

#[test]
fn revoked_key_comes_from_the_remembered_certificates_when_not_served() {
    let w = world(4);
    let list = w.list(2, &[&w.laptop, &w.tablet], &[&w.phone]);
    let fetched = w.served(&list, &[&w.laptop, &w.tablet]);
    let verified = w.check(&fetched, Some(&w.v1())).unwrap();
    assert_eq!(verified.revoked, keys(&[&w.phone]));
    assert!(verified.remember.certificates.contains(&w.phone.signed));
}

#[test]
fn unknown_revoked_key_is_not_an_error() {
    let w = world(5);
    let list = w.list(2, &[&w.laptop], &[&w.phone]);
    let fetched = w.served(&list, &[&w.laptop]);
    let verified = w.check(&fetched, None).unwrap();
    assert!(verified.revoked.is_empty());
    assert_eq!(verified.trusted, keys(&[&w.laptop]));
}

#[test]
fn rollback_to_an_older_list_is_refused() {
    let w = world(6);
    assert_eq!(
        w.check(&w.v1(), Some(&w.v2())),
        Err(DeviceListError::List(ProtoError::ListRollback))
    );
}

#[test]
fn same_version_with_other_contents_is_refused() {
    let w = world(7);
    let list = w.list(1, &[&w.laptop, &w.phone, &w.tablet], &[]);
    let fetched = w.served(&list, &[&w.laptop, &w.phone, &w.tablet]);
    assert_eq!(
        w.check(&fetched, Some(&w.v1())),
        Err(DeviceListError::List(ProtoError::ListRollback))
    );
}

#[test]
fn revoked_device_trusted_again_is_refused() {
    let w = world(8);
    let list = w.list(3, &[&w.laptop, &w.tablet, &w.phone], &[]);
    let fetched = w.served(&list, &[&w.laptop, &w.tablet, &w.phone]);
    assert_eq!(
        w.check(&fetched, Some(&w.v2())),
        Err(DeviceListError::List(ProtoError::Inconsistent(
            "revoked device trusted again"
        )))
    );
}

#[test]
fn list_signed_by_another_key_is_refused() {
    let mut w = world(9);
    let other_key = SigningKey::generate(&mut w.rng);
    let list = w.list(2, &[&w.laptop, &w.phone, &w.tablet], &[]);
    let fetched = Devices {
        list: Signed::sign(&other_key, &list),
        certificates: vec![],
    };
    assert!(matches!(
        w.check(&fetched, Some(&w.v1())),
        Err(DeviceListError::List(ProtoError::Crypto(_)))
    ));
}

#[test]
fn list_of_another_account_is_refused() {
    let mut w = world(10);
    let mut list = w.list(1, &[&w.laptop], &[]);
    list.account = AccountId::random(&mut w.rng);
    let fetched = w.served(&list, &[&w.laptop]);
    assert_eq!(
        w.check(&fetched, None),
        Err(DeviceListError::List(ProtoError::Inconsistent(
            "device list account"
        )))
    );
}

#[test]
fn unknown_list_format_is_refused() {
    let w = world(11);
    let mut list = w.list(1, &[&w.laptop], &[]);
    list.format = DEVICE_FORMAT + 1;
    let fetched = w.served(&list, &[&w.laptop]);
    assert_eq!(
        w.check(&fetched, None),
        Err(DeviceListError::List(ProtoError::UnsupportedFormat(
            DEVICE_FORMAT + 1
        )))
    );
}

#[test]
fn damaged_remembered_list_is_reported() {
    let mut w = world(12);
    let other_key = SigningKey::generate(&mut w.rng);
    let list = w.list(1, &[&w.laptop], &[]);
    let remembered = Devices {
        list: Signed::sign(&other_key, &list),
        certificates: vec![w.laptop.signed.clone()],
    };
    assert!(matches!(
        w.check(&w.v2(), Some(&remembered)),
        Err(DeviceListError::Remembered(ProtoError::Crypto(_)))
    ));
}

#[test]
fn trusted_device_without_certificate_is_refused() {
    let w = world(13);
    let list = w.list(1, &[&w.laptop, &w.phone], &[]);
    let fetched = w.served(&list, &[&w.laptop]);
    assert_eq!(
        w.check(&fetched, None),
        Err(DeviceListError::MissingCertificate(w.phone.id))
    );
}

#[test]
fn certificate_with_another_hash_does_not_count() {
    let w = world(14);
    // The list names the tablet's certificate hash for the phone: the phone's own certificate
    // doesn't match the hash, the tablet's names another device.
    let mut list = w.list(1, &[&w.laptop, &w.phone], &[]);
    list.devices[1].certificate = CertificateHash(w.tablet.signed.hash());
    let fetched = w.served(&list, &[&w.laptop, &w.phone]);
    assert_eq!(
        w.check(&fetched, None),
        Err(DeviceListError::MissingCertificate(w.phone.id))
    );
    let fetched = w.served(&list, &[&w.laptop, &w.tablet]);
    assert_eq!(
        w.check(&fetched, None),
        Err(DeviceListError::Certificate {
            device: w.phone.id,
            error: ProtoError::Inconsistent("certificate device"),
        })
    );
}

#[test]
fn certificate_signed_by_another_key_is_refused() {
    let mut w = world(15);
    let other_key = SigningKey::generate(&mut w.rng);
    let forged = device(&mut w.rng, w.account, &other_key, "forged");
    let list = w.list(1, &[&w.laptop, &forged], &[]);
    let fetched = w.served(&list, &[&w.laptop, &forged]);
    assert!(matches!(
        w.check(&fetched, None),
        Err(DeviceListError::Certificate { device, error: ProtoError::Crypto(_) }) if device == forged.id
    ));
}

#[test]
fn forged_revoked_certificate_is_ignored() {
    let mut w = world(16);
    let other_key = SigningKey::generate(&mut w.rng);
    let list = w.list(2, &[&w.laptop], &[&w.phone]);
    let certificate = w.phone.signed.decode_unverified().unwrap();
    let forged = Signed::sign(&other_key, &certificate);
    let fetched = Devices {
        list: Signed::sign(&w.account_key, &list),
        certificates: vec![w.laptop.signed.clone(), forged],
    };
    let verified = w.check(&fetched, None).unwrap();
    assert!(verified.revoked.is_empty());
    assert_eq!(
        verified.remember.certificates,
        vec![w.laptop.signed.clone()]
    );
}

#[test]
fn trusted_certificate_may_come_from_the_remembered_set() {
    let w = world(17);
    let list = w.list(2, &[&w.laptop, &w.phone], &[]);
    let fetched = w.served(&list, &[&w.laptop]);
    let verified = w.check(&fetched, Some(&w.v1())).unwrap();
    assert_eq!(verified.trusted, keys(&[&w.laptop, &w.phone]));
    assert_eq!(verified.remember.certificates.len(), 2);
}
