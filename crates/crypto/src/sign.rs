//! Hybrid post-quantum signatures: Ed25519 and ML-DSA-65 (FIPS 204), always both, always bound
//! to a [`SignContext`].
//!
//! A signature is valid only if BOTH halves verify: Ed25519 in strict mode (no malleable
//! signatures, no weak public keys) and ML-DSA-65. There is no way to sign or verify with one
//! half alone, so an attacker has to break both schemes: a quantum computer that breaks
//! Ed25519 still faces ML-DSA, and a flaw found in the young ML-DSA still leaves Ed25519.
//!
//! Both halves sign the same bytes, `HYBRID ‖ 0x00 ‖ context ‖ 0x00 ‖ message`: the context
//! keeps a signature made for one purpose (say, a commit) from being passed off as another
//! (say, a device certificate), and the hybrid label keeps either half from being reused as a
//! plain single-scheme signature over the same message.
//!
//! The private key is one 32-byte seed. Each half's key is derived from it with BLAKE3 under
//! its own context, so recovering one half's key (say, Ed25519 by a quantum attacker) reveals
//! nothing about the seed or the other half. ML-DSA keys come from their seed per FIPS 204
//! (`ML-DSA.KeyGen_internal`); signing is FIPS 204's default hedged mode, which mixes fresh
//! randomness from AWS-LC into a deterministic nonce, so a weak RNG cannot leak the key.
//! ML-DSA is AWS-LC's (FIPS 140-3 validated, constant time, mldsa-native); see
//! `docs/threat-model.md` for why.

use std::fmt;

use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair, UnparsedPublicKey,
};
use ed25519_dalek::{Signer, ed25519::signature::Error as DalekError};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::context;
use crate::hash;
use crate::secret::Secret32;

/// Length of the Ed25519 half of a public key.
pub const ED25519_KEY_LEN: usize = 32;
/// Length of the ML-DSA-65 half of a public key.
pub const ML_DSA_65_KEY_LEN: usize = 1952;
/// Length of the Ed25519 half of a signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Length of the ML-DSA-65 half of a signature.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// Public key length in bytes: Ed25519 key ‖ ML-DSA-65 key.
pub const VERIFYING_KEY_LEN: usize = ED25519_KEY_LEN + ML_DSA_65_KEY_LEN;
/// Signature length in bytes: Ed25519 signature ‖ ML-DSA-65 signature.
pub const SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + ML_DSA_65_SIGNATURE_LEN;

/// What a signature is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignContext {
    /// A device answering the server's authentication challenge.
    AuthChallenge,
    /// The account certifying a device.
    DeviceCertificate,
    /// The account's list of trusted devices.
    DeviceList,
    /// A commit in a collection's change log.
    Commit,
    /// A device attesting the newest head it has seen.
    HeadAttestation,
    /// The account publishing its KEM public key.
    AccountKemKey,
    /// A device allowing its inbox key to write to the account's photo inbox (DR-123).
    InboxGrant,
    /// An inbox key answering the server's authentication challenge (inbox-scoped session).
    InboxAuth,
    /// An inbox key signing one uploaded inbox item.
    InboxItem,
    /// A device ordering a revoked device of the account to erase itself (DR-124).
    DeviceWipe,
}

impl SignContext {
    const fn as_str(self) -> &'static str {
        match self {
            Self::AuthChallenge => context::SIGN_AUTH_CHALLENGE,
            Self::DeviceCertificate => context::SIGN_DEVICE_CERTIFICATE,
            Self::DeviceList => context::SIGN_DEVICE_LIST,
            Self::Commit => context::SIGN_COMMIT,
            Self::HeadAttestation => context::SIGN_HEAD_ATTESTATION,
            Self::AccountKemKey => context::SIGN_ACCOUNT_KEM_KEY,
            Self::InboxGrant => context::SIGN_INBOX_GRANT,
            Self::InboxAuth => context::SIGN_INBOX_AUTH,
            Self::InboxItem => context::SIGN_INBOX_ITEM,
            Self::DeviceWipe => context::SIGN_DEVICE_WIPE,
        }
    }

    fn frame(self, message: &[u8]) -> Vec<u8> {
        let hybrid = context::SIGN_HYBRID.as_bytes();
        let context = self.as_str().as_bytes();
        let mut framed = Vec::with_capacity(hybrid.len() + context.len() + 2 + message.len());
        framed.extend_from_slice(hybrid);
        framed.push(0);
        framed.extend_from_slice(context);
        framed.push(0);
        framed.extend_from_slice(message);
        framed
    }
}

/// A hybrid private key: one secret seed and the two key pairs derived from it. Wiped on drop
/// (the seed and the Ed25519 key here; AWS-LC clears the ML-DSA key when it is freed).
pub struct SigningKey {
    seed: Secret32,
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa: PqdsaKeyPair,
}

impl SigningKey {
    /// A new random key.
    pub fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        Self::from_seed(Secret32::random(rng))
    }

    fn from_seed(seed: Secret32) -> Self {
        let ed25519_seed = hash::derive_key(context::SIGN_SEED_ED25519, seed.expose());
        let ml_dsa_seed = hash::derive_key(context::SIGN_SEED_ML_DSA_65, seed.expose());
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(ed25519_seed.expose());
        let ml_dsa = ml_dsa_from_seed(ml_dsa_seed.expose());
        Self {
            seed,
            ed25519,
            ml_dsa,
        }
    }

    /// Signs `message` for the given purpose with both halves.
    ///
    /// # Panics
    ///
    /// Only if AWS-LC fails to sign with a valid key into a buffer of the right size, which
    /// would be a bug or a broken RNG; signing anyway would be worse than stopping.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "AWS-LC signing with a valid key into a right-sized buffer cannot fail"
    )]
    pub fn sign(&self, context: SignContext, message: &[u8]) -> Signature {
        let framed = context.frame(message);
        let mut bytes = [0; SIGNATURE_LEN];
        let (ed25519, ml_dsa) = bytes.split_at_mut(ED25519_SIGNATURE_LEN);
        ed25519.copy_from_slice(&self.ed25519.sign(&framed).to_bytes());
        let written = self
            .ml_dsa
            .sign(&framed, ml_dsa)
            .expect("ML-DSA-65 signing failed");
        assert_eq!(
            written, ML_DSA_65_SIGNATURE_LEN,
            "ML-DSA-65 signature length"
        );
        Signature(Box::new(bytes))
    }

    /// The public half.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        let mut ml_dsa = Box::new([0; ML_DSA_65_KEY_LEN]);
        ml_dsa.copy_from_slice(self.ml_dsa.public_key().as_ref());
        VerifyingKey {
            ed25519: self.ed25519.verifying_key(),
            ml_dsa,
        }
    }

    pub(crate) fn to_keystore_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.seed.expose())
    }

    pub(crate) fn from_keystore_bytes(bytes: &[u8; 32]) -> Self {
        Self::from_seed(Secret32::from_bytes(*bytes))
    }
}

/// FIPS 204 `ML-DSA.KeyGen_internal(ξ)`. Any 32 bytes are a valid seed.
#[expect(
    clippy::expect_used,
    reason = "FIPS 204 key generation accepts every 32-byte seed"
)]
fn ml_dsa_from_seed(seed: &[u8; 32]) -> PqdsaKeyPair {
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).expect("any 32-byte ML-DSA-65 seed is valid")
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

/// A hybrid public key: Ed25519 and ML-DSA-65.
///
/// The ML-DSA half is boxed so keys stay small on the stack and inside async state machines
/// (an inline 1952-byte array made the engine's futures trip `clippy::large_futures`).
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    ed25519: ed25519_dalek::VerifyingKey,
    ml_dsa: Box<[u8; ML_DSA_65_KEY_LEN]>,
}

impl VerifyingKey {
    /// Reads a stored public key (Ed25519 key ‖ ML-DSA-65 key).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] if the Ed25519 half is not a valid curve point or the
    /// ML-DSA-65 half is not a valid encoded key.
    pub fn from_bytes(bytes: &[u8; VERIFYING_KEY_LEN]) -> Result<Self, CryptoError> {
        let (ed25519, ml_dsa) = bytes.split_at(ED25519_KEY_LEN);
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(
            ed25519.try_into().map_err(|_| CryptoError::InvalidKey)?,
        )
        .map_err(|_| CryptoError::InvalidKey)?;
        ParsedPublicKey::new(&ML_DSA_65, ml_dsa).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self {
            ed25519,
            ml_dsa: Box::new(ml_dsa.try_into().map_err(|_| CryptoError::InvalidKey)?),
        })
    }

    /// The stored form: Ed25519 key ‖ ML-DSA-65 key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; VERIFYING_KEY_LEN] {
        let mut bytes = [0; VERIFYING_KEY_LEN];
        bytes[..ED25519_KEY_LEN].copy_from_slice(self.ed25519.as_bytes());
        bytes[ED25519_KEY_LEN..].copy_from_slice(&self.ml_dsa[..]);
        bytes
    }

    /// Checks that `signature` was made by this key over `message` for this purpose. Both
    /// halves are always checked, and both must pass.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidSignature`] if either half fails.
    pub fn verify(
        &self,
        context: SignContext,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), CryptoError> {
        let framed = context.frame(message);
        let (ed25519, ml_dsa) = signature.0.split_at(ED25519_SIGNATURE_LEN);
        let ed25519 = ed25519_dalek::Signature::from_slice(ed25519)
            .and_then(|signature| self.ed25519.verify_strict(&framed, &signature))
            .map_err(|_: DalekError| ());
        let ml_dsa = UnparsedPublicKey::new(&ML_DSA_65, &self.ml_dsa[..])
            .verify(&framed, ml_dsa)
            .map_err(|_| ());
        match (ed25519, ml_dsa) {
            (Ok(()), Ok(())) => Ok(()),
            _ => Err(CryptoError::InvalidSignature),
        }
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey(")?;
        for byte in self.ed25519.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "+")?;
        for byte in &self.ml_dsa[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "..)")
    }
}

/// A hybrid signature: Ed25519 signature ‖ ML-DSA-65 signature.
///
/// Boxed for the same reason as [`VerifyingKey`]: 3373 bytes inline bloat every future holding one.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8; SIGNATURE_LEN]>);

impl Signature {
    /// Wraps stored bytes. Validity is only known after [`VerifyingKey::verify`].
    #[must_use]
    pub fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// The stored form.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }

    /// The stored form, copied.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        *self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{from_hex, from_hex_array, rng, to_hex};
    use proptest::prelude::*;

    /// RFC 8032 §7.1, tests 1–3: secret key, public key, message, signature.
    const RFC_8032: [(&str, &str, &str, &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc4 4449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a 0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a 84877f1eb8e5d974d873e06522490155
             5fb8821590a33bacc61e39701cf9b46b d25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f 5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc 9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540 a2b27b5416503f8fb3762223ebdb69da
             085ac1e43e15996e458f3613d0f11d8c 387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b1 66d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f058 0816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a3 0ce548a284743a445e3680d7db5ac3ac
             18ff9b538d16f290ae67f760984dc659 4a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    /// The Ed25519 half is plain Ed25519: the RFC's secret keys give the RFC's public keys,
    /// and signatures over the unframed message match the RFC.
    #[test]
    fn ed25519_half_matches_rfc_8032() {
        for (secret, public, message, signature) in RFC_8032 {
            let key = ed25519_dalek::SigningKey::from_bytes(&from_hex_array::<32>(secret));
            assert_eq!(key.verifying_key().to_bytes(), from_hex_array::<32>(public));
            assert_eq!(
                key.sign(&from_hex(message)).to_bytes(),
                from_hex_array::<64>(signature)
            );
        }
    }

    /// The ML-DSA-65 half is FIPS 204 key generation: the IETF LAMPS example key (seed
    /// 00 01 .. 1f, draft-ietf-lamps-dilithium-certificates `examples/ML-DSA-65.pub`) comes out
    /// byte for byte.
    #[test]
    fn ml_dsa_half_matches_lamps_example_key() {
        let seed: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let expected = include_bytes!("../tests/data/ml-dsa-65-lamps-example.pk");
        assert_eq!(
            ml_dsa_from_seed(&seed).public_key().as_ref(),
            expected.as_slice()
        );
    }

    /// The seed's expansion into the two halves: each half from its own BLAKE3 context.
    #[test]
    fn seed_expands_into_two_independent_halves() {
        let key = SigningKey::from_keystore_bytes(&[7; 32]);
        let public = key.verifying_key().to_bytes();
        let ed25519_seed = hash::derive_key(context::SIGN_SEED_ED25519, &[7; 32]);
        let ml_dsa_seed = hash::derive_key(context::SIGN_SEED_ML_DSA_65, &[7; 32]);
        assert_eq!(
            public[..ED25519_KEY_LEN],
            *ed25519_dalek::SigningKey::from_bytes(ed25519_seed.expose())
                .verifying_key()
                .as_bytes()
        );
        assert_eq!(
            public[ED25519_KEY_LEN..],
            *ml_dsa_from_seed(ml_dsa_seed.expose()).public_key().as_ref()
        );
        assert_ne!(ed25519_seed.expose(), ml_dsa_seed.expose());
        assert_ne!(ed25519_seed.expose(), &[7; 32]);
    }

    #[test]
    fn both_halves_sign_the_hybrid_framed_message() {
        let key = SigningKey::generate(&mut rng(54));
        let public = key.verifying_key();
        let signature = key.sign(SignContext::Commit, b"message");
        let framed = SignContext::Commit.frame(b"message");
        let mut expected = context::SIGN_HYBRID.as_bytes().to_vec();
        expected.push(0);
        expected.extend_from_slice(context::SIGN_COMMIT.as_bytes());
        expected.push(0);
        expected.extend_from_slice(b"message");
        assert_eq!(framed, expected);

        let bytes = signature.to_bytes();
        let ed25519 =
            ed25519_dalek::Signature::from_slice(&bytes[..ED25519_SIGNATURE_LEN]).unwrap();
        let ml_dsa = UnparsedPublicKey::new(&ML_DSA_65, &public.ml_dsa[..]);
        assert!(public.ed25519.verify_strict(&framed, &ed25519).is_ok());
        assert!(
            ml_dsa
                .verify(&framed, &bytes[ED25519_SIGNATURE_LEN..])
                .is_ok()
        );
        // Neither half verifies over the bare message or the old single-scheme framing.
        let mut old = context::SIGN_COMMIT.as_bytes().to_vec();
        old.push(0);
        old.extend_from_slice(b"message");
        for other in [b"message".to_vec(), old] {
            assert!(public.ed25519.verify_strict(&other, &ed25519).is_err());
            assert!(
                ml_dsa
                    .verify(&other, &bytes[ED25519_SIGNATURE_LEN..])
                    .is_err()
            );
        }
    }

    /// No fallback: a valid half next to a broken one is rejected, whichever half is broken.
    #[test]
    fn one_valid_half_is_not_enough() {
        let key = SigningKey::generate(&mut rng(55));
        let public = key.verifying_key();
        let good = key.sign(SignContext::DeviceList, b"devices").to_bytes();
        let foreign = SigningKey::generate(&mut rng(56))
            .sign(SignContext::DeviceList, b"devices")
            .to_bytes();

        let mut ed25519_only = good;
        ed25519_only[ED25519_SIGNATURE_LEN..].copy_from_slice(&foreign[ED25519_SIGNATURE_LEN..]);
        let mut ml_dsa_only = good;
        ml_dsa_only[..ED25519_SIGNATURE_LEN].copy_from_slice(&foreign[..ED25519_SIGNATURE_LEN]);
        let mut zero_ml_dsa = good;
        zero_ml_dsa[ED25519_SIGNATURE_LEN..].fill(0);
        let mut zero_ed25519 = good;
        zero_ed25519[..ED25519_SIGNATURE_LEN].fill(0);

        assert_eq!(
            public.verify(
                SignContext::DeviceList,
                b"devices",
                &Signature::from_bytes(good)
            ),
            Ok(())
        );
        for bad in [ed25519_only, ml_dsa_only, zero_ml_dsa, zero_ed25519] {
            assert_eq!(
                public.verify(
                    SignContext::DeviceList,
                    b"devices",
                    &Signature::from_bytes(bad)
                ),
                Err(CryptoError::InvalidSignature)
            );
        }
    }

    /// A key whose halves come from two different keys verifies nothing either key signed.
    #[test]
    fn mixed_public_keys_verify_nothing() {
        let a = SigningKey::generate(&mut rng(57));
        let b = SigningKey::generate(&mut rng(58));
        let mut mixed = a.verifying_key().to_bytes();
        mixed[ED25519_KEY_LEN..].copy_from_slice(&b.verifying_key().to_bytes()[ED25519_KEY_LEN..]);
        let mixed = VerifyingKey::from_bytes(&mixed).unwrap();
        for key in [&a, &b] {
            let signature = key.sign(SignContext::Commit, b"m");
            assert_eq!(
                mixed.verify(SignContext::Commit, b"m", &signature),
                Err(CryptoError::InvalidSignature)
            );
        }
    }

    #[test]
    fn contexts_separate_signatures() {
        let key = SigningKey::generate(&mut rng(50));
        let public = key.verifying_key();
        let all = [
            SignContext::AuthChallenge,
            SignContext::DeviceCertificate,
            SignContext::DeviceList,
            SignContext::Commit,
            SignContext::HeadAttestation,
            SignContext::AccountKemKey,
            SignContext::InboxGrant,
            SignContext::InboxAuth,
            SignContext::InboxItem,
            SignContext::DeviceWipe,
        ];
        for signed in all {
            let signature = key.sign(signed, b"message");
            for checked in all {
                let expected = if checked == signed {
                    Ok(())
                } else {
                    Err(CryptoError::InvalidSignature)
                };
                assert_eq!(
                    public.verify(checked, b"message", &signature),
                    expected,
                    "{signed:?} checked as {checked:?}"
                );
            }
        }
    }

    #[test]
    fn keys_and_signatures_round_trip_through_bytes() {
        let key = SigningKey::generate(&mut rng(51));
        let public = VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap();
        assert_eq!(public, key.verifying_key());
        let signature = Signature::from_bytes(key.sign(SignContext::DeviceList, b"x").to_bytes());
        // DR-144: the borrowed form is the stored bytes, the same as the copy.
        assert_eq!(signature.as_bytes(), &signature.to_bytes());
        assert!(signature.as_bytes().iter().any(|&byte| byte > 1));
        assert!(
            public
                .verify(SignContext::DeviceList, b"x", &signature)
                .is_ok()
        );
        let restored = SigningKey::from_keystore_bytes(&key.to_keystore_bytes());
        assert_eq!(restored.verifying_key(), public);
        let again = restored.sign(SignContext::DeviceList, b"y");
        assert!(public.verify(SignContext::DeviceList, b"y", &again).is_ok());
    }

    #[test]
    fn different_seeds_give_different_halves() {
        let a = SigningKey::generate(&mut rng(59))
            .verifying_key()
            .to_bytes();
        let b = SigningKey::generate(&mut rng(60))
            .verifying_key()
            .to_bytes();
        assert_ne!(a[..ED25519_KEY_LEN], b[..ED25519_KEY_LEN]);
        assert_ne!(a[ED25519_KEY_LEN..], b[ED25519_KEY_LEN..]);
    }

    #[test]
    fn invalid_public_keys_are_rejected() {
        let valid = SigningKey::generate(&mut rng(61))
            .verifying_key()
            .to_bytes();
        // Ed25519 half: not a valid compressed Edwards point (y = 2 has no x on the curve).
        let mut bad_ed25519 = valid;
        bad_ed25519[..ED25519_KEY_LEN].fill(0);
        bad_ed25519[0] = 2;
        assert_eq!(
            VerifyingKey::from_bytes(&bad_ed25519),
            Err(CryptoError::InvalidKey)
        );
        // ML-DSA half: whatever AWS-LC refuses as a key is refused here too.
        let mut odd_ml_dsa = valid;
        odd_ml_dsa[ED25519_KEY_LEN..].fill(0xff);
        assert_eq!(
            VerifyingKey::from_bytes(&odd_ml_dsa).is_ok(),
            ParsedPublicKey::new(&ML_DSA_65, &odd_ml_dsa[ED25519_KEY_LEN..]).is_ok()
        );
    }

    #[test]
    fn debug_shows_public_data_only() {
        let key = SigningKey::generate(&mut rng(52));
        assert_eq!(format!("{key:?}"), "SigningKey(..)");
        let public = key.verifying_key();
        let bytes = public.to_bytes();
        let ed25519 = to_hex(&bytes[..ED25519_KEY_LEN]);
        let ml_dsa = to_hex(&bytes[ED25519_KEY_LEN..ED25519_KEY_LEN + 8]);
        assert_eq!(
            format!("{public:?}"),
            format!("VerifyingKey({ed25519}+{ml_dsa}..)")
        );
        let signature = key.sign(SignContext::Commit, b"");
        let prefix = to_hex(&signature.to_bytes()[..8]);
        assert_eq!(format!("{signature:?}"), format!("Signature({prefix}..)"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn tampering_is_detected(message in prop::collection::vec(any::<u8>(), 0..512),
                                 flip in any::<prop::sample::Index>(),
                                 bit in 0u8..8) {
            let key = SigningKey::generate(&mut rng(53));
            let signature = key.sign(SignContext::Commit, &message);
            let public = key.verifying_key();
            prop_assert!(public.verify(SignContext::Commit, &message, &signature).is_ok());

            let mut bad_signature = signature.to_bytes();
            let i = flip.index(SIGNATURE_LEN);
            bad_signature[i] ^= 1 << bit;
            prop_assert!(public
                .verify(SignContext::Commit, &message, &Signature::from_bytes(bad_signature))
                .is_err());

            if !message.is_empty() {
                let mut bad_message = message.clone();
                let i = flip.index(bad_message.len());
                bad_message[i] ^= 1 << bit;
                prop_assert!(public.verify(SignContext::Commit, &bad_message, &signature).is_err());
            }
        }
    }
}
