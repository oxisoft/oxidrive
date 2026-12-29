//! Remote wipe (DR-124, docs/device-revoke.md).
//!
//! A trusted device of the account orders a revoked device to erase itself. The order is a
//! [`DeviceWipe`] signed by the issuing device's identity key and bound to the signed device
//! list that revokes the target. The server only stores and delivers it: it holds no device
//! or account signing key, so it cannot forge one, and since a revoked device is never
//! trusted again ([`DeviceList::check_update`]) it cannot wipe a device the user still uses.

use minicbor::{Decode, Encode};
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::sign::{SignContext, VerifyingKey};

use crate::signed::{Signable, Signed};
use crate::{AccountId, CertificateHash, DeviceCertificate, DeviceId, DeviceList, ProtoError};

/// Format version of device wipes.
pub const WIPE_FORMAT: u8 = 1;

/// Length of a wipe's random nonce.
pub const WIPE_NONCE_LEN: usize = 16;

/// An order to a revoked device: erase your keys and data. Signed by the ISSUING device's
/// identity key (so the log can tell which device sent it), valid only together with the
/// account-signed device list that revokes the target.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct DeviceWipe {
    /// Format version; [`WIPE_FORMAT`].
    #[n(0)]
    pub format: u8,
    /// The account.
    #[n(1)]
    pub account: AccountId,
    /// The device to wipe; revoked by the list with `list_version`.
    #[n(2)]
    pub target: DeviceId,
    /// The device that sent the wipe; trusted by that list.
    #[n(3)]
    pub issuer: DeviceId,
    /// Version of the signed device list that revokes `target`.
    #[n(4)]
    pub list_version: u64,
    /// Also delete the synced files on a desktop (a mobile app's sandbox always goes).
    #[n(5)]
    pub erase_files: bool,
    /// When the wipe was issued, milliseconds since the Unix epoch.
    #[n(6)]
    pub issued_ms: u64,
    /// Random, so two wipes of one device never encode alike.
    #[cbor(n(7), with = "minicbor::bytes")]
    pub nonce: [u8; WIPE_NONCE_LEN],
}

impl Signable for DeviceWipe {
    const CONTEXT: SignContext = SignContext::DeviceWipe;
}

impl DeviceWipe {
    /// A new wipe of `target` by `issuer`, bound to the revoking list `devices`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Inconsistent`] if `devices` doesn't revoke `target`, doesn't trust
    /// `issuer`, or `issuer == target`: such a wipe would never verify.
    pub fn new<R: CryptoRng>(
        devices: &DeviceList,
        target: DeviceId,
        issuer: DeviceId,
        erase_files: bool,
        rng: &mut R,
        issued_ms: u64,
    ) -> Result<Self, ProtoError> {
        let mut nonce = [0; WIPE_NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        let wipe = Self {
            format: WIPE_FORMAT,
            account: devices.account,
            target,
            issuer,
            list_version: devices.version,
            erase_files,
            issued_ms,
            nonce,
        };
        wipe.check_against(devices)?;
        Ok(wipe)
    }

    /// Verifies a signed wipe from raw signed parts, the way the server checks it on upload
    /// and the target checks it before it erases anything:
    ///
    /// 1. `devices` is signed by the account signing key, for `account`, at exactly the
    ///    wipe's `list_version`, trusts the issuer and revokes the target;
    /// 2. `issuer` is the issuer's certificate, signed by the account signing key, and its
    ///    hash is the one the list holds for the issuer;
    /// 3. the wipe is signed by that certificate's device key, for `account`, with a known
    ///    format, and `issuer != target`.
    ///
    /// The caller must make sure `account_key` is the account's real signing key (pinned or
    /// verified, never taken from the server unchecked).
    ///
    /// # Errors
    ///
    /// [`ProtoError::Crypto`] for any bad signature, [`ProtoError::UnsupportedFormat`], or
    /// [`ProtoError::Inconsistent`].
    pub fn verify(
        signed: &Signed<Self>,
        account: AccountId,
        account_key: &VerifyingKey,
        issuer: &Signed<DeviceCertificate>,
        devices: &Signed<DeviceList>,
    ) -> Result<Self, ProtoError> {
        let list = devices.verify(account_key)?;
        if list.account != account {
            return Err(ProtoError::Inconsistent("wipe list account"));
        }
        let certificate = DeviceCertificate::verify(issuer, account, account_key)?;
        let wipe = signed.verify(&certificate.verifying_key)?;
        if wipe.format != WIPE_FORMAT {
            return Err(ProtoError::UnsupportedFormat(wipe.format));
        }
        if wipe.account != account {
            return Err(ProtoError::Inconsistent("wipe account"));
        }
        if wipe.issuer != certificate.device {
            return Err(ProtoError::Inconsistent("wipe issuer"));
        }
        wipe.check_against(&list)?;
        let listed = list
            .devices
            .iter()
            .find(|entry| entry.device == wipe.issuer)
            .map(|entry| entry.certificate);
        if listed != Some(CertificateHash(issuer.hash())) {
            return Err(ProtoError::Inconsistent("wipe issuer certificate"));
        }
        Ok(wipe)
    }

    /// The checks against an already verified list.
    fn check_against(&self, devices: &DeviceList) -> Result<(), ProtoError> {
        if self.account != devices.account {
            return Err(ProtoError::Inconsistent("wipe list account"));
        }
        if self.list_version != devices.version {
            return Err(ProtoError::Inconsistent("wipe list version"));
        }
        if self.issuer == self.target {
            return Err(ProtoError::Inconsistent("wipe issuer is target"));
        }
        if !devices.is_trusted(&self.issuer) {
            return Err(ProtoError::Inconsistent("wipe issuer not trusted"));
        }
        if !devices.revoked.contains(&self.target) {
            return Err(ProtoError::Inconsistent("wipe target not revoked"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{damaged, random_bytes, rng};
    use crate::{DEVICE_FORMAT, DeviceEntry};
    use oxisoft_drive_crypto::keys::{AccountKey, DeviceIdentity};
    use oxisoft_drive_crypto::sign::SigningKey;
    use proptest::prelude::*;

    struct Device {
        identity: DeviceIdentity,
        signed: Signed<DeviceCertificate>,
        id: DeviceId,
    }

    struct World {
        account: AccountId,
        account_key: SigningKey,
        issuer: Device,
        target: Device,
        /// Version 2: trusts the issuer, revokes the target.
        list: Signed<DeviceList>,
        wipe: DeviceWipe,
    }

    fn device(
        rng: &mut rand_chacha::ChaCha20Rng,
        account: AccountId,
        account_key: &SigningKey,
        name: &str,
    ) -> Device {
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
        let id = certificate.device;
        Device {
            identity,
            signed: Signed::sign(account_key, &certificate),
            id,
        }
    }

    fn list(
        account: AccountId,
        version: u64,
        trusted: &[&Device],
        revoked: &[DeviceId],
    ) -> DeviceList {
        DeviceList {
            format: DEVICE_FORMAT,
            account,
            version,
            devices: trusted
                .iter()
                .map(|device| DeviceEntry {
                    device: device.id,
                    certificate: CertificateHash(device.signed.hash()),
                })
                .collect(),
            revoked: revoked.to_vec(),
        }
    }

    fn world(seed: u8) -> World {
        let mut rng = rng(seed);
        let account = AccountId::random(&mut rng);
        let account_key = SigningKey::generate(&mut rng);
        let issuer = device(&mut rng, account, &account_key, "laptop");
        let target = device(&mut rng, account, &account_key, "phone");
        let revoking = list(account, 2, &[&issuer], &[target.id]);
        let wipe = DeviceWipe::new(&revoking, target.id, issuer.id, true, &mut rng, 5).unwrap();
        World {
            account,
            list: Signed::sign(&account_key, &revoking),
            account_key,
            issuer,
            target,
            wipe,
        }
    }

    impl World {
        fn sign(&self, wipe: &DeviceWipe) -> Signed<DeviceWipe> {
            Signed::sign(self.issuer.identity.signing_key(), wipe)
        }

        fn verify(&self, signed: &Signed<DeviceWipe>) -> Result<DeviceWipe, ProtoError> {
            DeviceWipe::verify(
                signed,
                self.account,
                &self.account_key.verifying_key(),
                &self.issuer.signed,
                &self.list,
            )
        }

        fn verify_with_list(
            &self,
            signed: &Signed<DeviceWipe>,
            devices: &DeviceList,
        ) -> Result<DeviceWipe, ProtoError> {
            DeviceWipe::verify(
                signed,
                self.account,
                &self.account_key.verifying_key(),
                &self.issuer.signed,
                &Signed::sign(&self.account_key, devices),
            )
        }

        fn revoking(&self) -> DeviceList {
            self.list.verify(&self.account_key.verifying_key()).unwrap()
        }
    }

    #[test]
    fn a_valid_wipe_verifies_and_round_trips() {
        let world = world(1);
        let signed = world.sign(&world.wipe);
        assert_eq!(world.verify(&signed), Ok(world.wipe.clone()));
        let bytes = minicbor::to_vec(&signed).unwrap();
        let decoded: Signed<DeviceWipe> = minicbor::decode(&bytes).unwrap();
        assert_eq!(world.verify(&decoded), Ok(world.wipe.clone()));
        assert!(world.wipe.erase_files);
        assert_eq!(world.wipe.list_version, 2);
    }

    #[test]
    fn nonces_differ() {
        let world = world(2);
        let other = DeviceWipe::new(
            &world.revoking(),
            world.target.id,
            world.issuer.id,
            true,
            &mut rng(3),
            5,
        )
        .unwrap();
        assert_ne!(other.nonce, world.wipe.nonce);
    }

    #[test]
    fn new_refuses_a_wipe_that_could_never_verify() {
        let world = world(4);
        let revoking = world.revoking();
        // Target still trusted.
        assert_eq!(
            DeviceWipe::new(
                &revoking,
                world.issuer.id,
                world.target.id,
                false,
                &mut rng(5),
                5
            ),
            Err(ProtoError::Inconsistent("wipe issuer not trusted"))
        );
        assert_eq!(
            DeviceWipe::new(
                &revoking,
                world.issuer.id,
                world.issuer.id,
                false,
                &mut rng(5),
                5
            ),
            Err(ProtoError::Inconsistent("wipe issuer is target"))
        );
        let keeping = list(world.account, 2, &[&world.issuer, &world.target], &[]);
        assert_eq!(
            DeviceWipe::new(
                &keeping,
                world.target.id,
                world.issuer.id,
                false,
                &mut rng(5),
                5
            ),
            Err(ProtoError::Inconsistent("wipe target not revoked"))
        );
    }

    #[test]
    fn forged_signatures_are_rejected() {
        let world = world(6);
        let other = self::world(7);
        // Signed by a device of another account.
        let forged = Signed::sign(other.issuer.identity.signing_key(), &world.wipe);
        assert!(matches!(world.verify(&forged), Err(ProtoError::Crypto(_))));
        // Signed by the account key: wipes come from a device, never from the account key.
        let by_account = Signed::sign(&world.account_key, &world.wipe);
        assert!(matches!(
            world.verify(&by_account),
            Err(ProtoError::Crypto(_))
        ));
        // Signed by the target itself.
        let by_target = Signed::sign(world.target.identity.signing_key(), &world.wipe);
        assert!(matches!(
            world.verify(&by_target),
            Err(ProtoError::Crypto(_))
        ));
        // A list signed by someone other than the account (a server).
        let fake_list = Signed::sign(&other.account_key, &world.revoking());
        assert!(matches!(
            DeviceWipe::verify(
                &world.sign(&world.wipe),
                world.account,
                &world.account_key.verifying_key(),
                &world.issuer.signed,
                &fake_list,
            ),
            Err(ProtoError::Crypto(_))
        ));
        // An issuer certificate signed by someone other than the account.
        let certificate = world.issuer.signed.decode_unverified().unwrap();
        let fake_certificate = Signed::sign(&other.account_key, &certificate);
        assert!(matches!(
            DeviceWipe::verify(
                &world.sign(&world.wipe),
                world.account,
                &world.account_key.verifying_key(),
                &fake_certificate,
                &world.list,
            ),
            Err(ProtoError::Crypto(_))
        ));
    }

    #[test]
    fn damaged_and_truncated_signatures_are_rejected() {
        let world = world(8);
        let signed = world.sign(&world.wipe);
        let bytes = minicbor::to_vec(&signed).unwrap();
        // Flip one bit in the last byte (inside the signature), and cut the tail off.
        let mut flipped = bytes.clone();
        *flipped.last_mut().unwrap() ^= 1;
        let cut = &bytes[..bytes.len() - 1];
        for broken in [flipped.as_slice(), cut] {
            if let Ok(decoded) = minicbor::decode::<Signed<DeviceWipe>>(broken) {
                assert!(world.verify(&decoded).is_err());
            }
        }
    }

    #[test]
    fn the_wipe_must_match_the_account_list_and_issuer() {
        let world = world(9);
        let other = self::world(10);
        let mut wrong = world.wipe.clone();
        wrong.account = other.account;
        assert_eq!(
            world.verify(&world.sign(&wrong)),
            Err(ProtoError::Inconsistent("wipe account"))
        );
        let mut wrong = world.wipe.clone();
        wrong.format = 2;
        assert_eq!(
            world.verify(&world.sign(&wrong)),
            Err(ProtoError::UnsupportedFormat(2))
        );
        // Signed by the issuer but naming another device as issuer.
        let mut wrong = world.wipe.clone();
        wrong.issuer = other.issuer.id;
        assert_eq!(
            world.verify(&world.sign(&wrong)),
            Err(ProtoError::Inconsistent("wipe issuer"))
        );
        // Bound to another list version: an older or newer list.
        for version in [1, 3] {
            let mut wrong = world.wipe.clone();
            wrong.list_version = version;
            assert_eq!(
                world.verify(&world.sign(&wrong)),
                Err(ProtoError::Inconsistent("wipe list version"))
            );
        }
        // Wipe for another (unrevoked) device of the account.
        let mut wrong = world.wipe.clone();
        wrong.target = other.target.id;
        assert_eq!(
            world.verify(&world.sign(&wrong)),
            Err(ProtoError::Inconsistent("wipe target not revoked"))
        );
        // Issuer = target.
        let mut wrong = world.wipe.clone();
        wrong.target = world.issuer.id;
        assert_eq!(
            world.verify(&world.sign(&wrong)),
            Err(ProtoError::Inconsistent("wipe issuer is target"))
        );
    }

    #[test]
    fn the_list_must_revoke_the_target_and_trust_the_issuer() {
        let world = world(11);
        let signed = world.sign(&world.wipe);
        // A list of another account, signed by the account key.
        let mut foreign = world.revoking();
        foreign.account = AccountId::random(&mut rng(12));
        assert_eq!(
            world.verify_with_list(&signed, &foreign),
            Err(ProtoError::Inconsistent("wipe list account"))
        );
        // Target still trusted at that version.
        let keeping = list(world.account, 2, &[&world.issuer, &world.target], &[]);
        assert_eq!(
            world.verify_with_list(&signed, &keeping),
            Err(ProtoError::Inconsistent("wipe target not revoked"))
        );
        // Issuer not in the list (or revoked itself).
        let without_issuer = list(world.account, 2, &[], &[world.target.id]);
        assert_eq!(
            world.verify_with_list(&signed, &without_issuer),
            Err(ProtoError::Inconsistent("wipe issuer not trusted"))
        );
        let issuer_revoked = list(
            world.account,
            2,
            &[&world.issuer],
            &[world.target.id, world.issuer.id],
        );
        assert_eq!(
            world.verify_with_list(&signed, &issuer_revoked),
            Err(ProtoError::Inconsistent("wipe issuer not trusted"))
        );
        // The list holds another certificate for the issuer.
        let mut swapped = world.revoking();
        swapped.devices[0].certificate = CertificateHash(world.target.signed.hash());
        assert_eq!(
            world.verify_with_list(&signed, &swapped),
            Err(ProtoError::Inconsistent("wipe issuer certificate"))
        );
    }

    #[test]
    fn the_issuer_certificate_must_be_for_this_account() {
        let world = world(13);
        let other = self::world(14);
        // Certificate of another account, re-signed by this account key: account mismatch.
        let certificate = other.issuer.signed.decode_unverified().unwrap();
        let resigned = Signed::sign(&world.account_key, &certificate);
        assert_eq!(
            DeviceWipe::verify(
                &world.sign(&world.wipe),
                world.account,
                &world.account_key.verifying_key(),
                &resigned,
                &world.list,
            ),
            Err(ProtoError::Inconsistent("certificate account"))
        );
    }

    static DAMAGE_BASE: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
        let world = world(16);
        minicbor::to_vec(world.sign(&world.wipe)).unwrap()
    });

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]
        /// Hostile bytes produce errors, never panics.
        #[test]
        fn random_bytes_never_panic(bytes in random_bytes()) {
            if let Ok(signed) = minicbor::decode::<Signed<DeviceWipe>>(&bytes) {
                let world = world(15);
                prop_assert!(world.verify(&signed).is_err());
            }
        }

        /// A damaged encoding never verifies as anything but the untouched original (the
        /// ML-DSA half is hedged, so the original is signed once and kept).
        #[test]
        fn damaged_wipes_never_verify(bytes in damaged(DAMAGE_BASE.clone())) {
            let world = world(16);
            if let Ok(signed) = minicbor::decode::<Signed<DeviceWipe>>(&bytes)
                && world.verify(&signed).is_ok()
            {
                prop_assert_eq!(&bytes, &*DAMAGE_BASE);
            }
        }
    }
}
