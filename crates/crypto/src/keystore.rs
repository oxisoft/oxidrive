//! The keystore key and the keystore file format (DR-116, docs/client.md "Device keystore").
//!
//! A device without an OS keyring (a headless server) keeps its secrets in a file sealed under
//! a **keystore key**: 256 random bits from the OS CSPRNG, shown once to the admin as 24 BIP-39
//! English words for the backup, and read by the daemon from a key file.
//!
//! There is no passphrase and no password hashing: the key has full strength. BIP-39 is used
//! only as the word encoding of the 256-bit entropy, never its PBKDF2 seed step. The file key
//! is derived with BLAKE3 `derive_key` under a frozen context (as the recovery wrap key is),
//! and the payload is sealed with XChaCha20-Poly1305. Every primitive on this path is
//! symmetric with a 256-bit key, so a quantum attacker (Grover) still faces about 128-bit
//! security; nothing here uses RSA or elliptic curves.
//!
//! File format, version 1:
//!
//! ```text
//! "OXKS" (4) ‖ version = 1 (1) ‖ nonce (24) ‖ ciphertext ‖ tag (16)
//! ```
//!
//! The 5-byte header is authenticated as associated data, so it can't be changed without
//! the open failing. What the payload holds is the caller's business.

use std::fmt;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::aead;
use crate::context;
use crate::hash;
use crate::recovery::{decode_words, encode_words};
use crate::secret::Secret32;
use crate::{CryptoError, KeystoreFormatError};

/// The first four bytes of every keystore file.
pub const MAGIC: [u8; 4] = *b"OXKS";
/// The format version this crate writes and reads.
pub const VERSION: u8 = 1;
/// Length of the header (magic and version), authenticated as associated data.
pub const HEADER_LEN: usize = MAGIC.len() + 1;
/// Bytes a keystore file adds to its payload.
pub const OVERHEAD: usize = HEADER_LEN + aead::OVERHEAD;
/// Length of a raw (binary) keystore key.
pub const KEY_LEN: usize = 32;

const HEADER: [u8; HEADER_LEN] = [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION];

/// The keystore key. Wiped on drop, never printed.
pub struct KeystoreKey(Secret32);

impl KeystoreKey {
    /// A new random keystore key. Pass the OS CSPRNG.
    pub fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        Self(Secret32::random(rng))
    }

    /// The 24 words to show the admin once, separated by single spaces.
    ///
    /// # Errors
    ///
    /// Only if the word encoder rejects 32 bytes of entropy, which it never does.
    pub fn to_words(&self) -> Result<Zeroizing<String>, CryptoError> {
        encode_words(&self.0)
    }

    /// Reads the words back, forgiving upper case and extra whitespace.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidRecoveryPhrase`] saying whether the word count, a word, or the
    /// checksum is wrong. The words never appear in the error.
    pub fn from_words(words: &str) -> Result<Self, CryptoError> {
        decode_words(words).map(Self)
    }

    /// Reads the contents of a key file: exactly 32 raw bytes, 64 hex digits, or the 24
    /// words (surrounding whitespace is ignored for the text forms).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidRecoveryPhrase`] if the text is neither hex nor valid words.
    pub fn from_key_file(contents: &[u8]) -> Result<Self, CryptoError> {
        if let Ok(raw) = <[u8; KEY_LEN]>::try_from(contents) {
            return Ok(Self(Secret32::from_bytes(raw)));
        }
        let text = std::str::from_utf8(contents).map_err(|_| {
            CryptoError::InvalidRecoveryPhrase(crate::RecoveryPhraseError::UnknownWord)
        })?;
        let text = text.trim();
        if let Some(raw) = parse_hex(text) {
            return Ok(Self(Secret32::from_bytes(*raw)));
        }
        Self::from_words(text)
    }

    /// The key that seals the keystore file.
    fn file_key(&self) -> Secret32 {
        hash::derive_key(context::KEYSTORE_WRAP, self.0.expose())
    }

    /// Seals `payload` into a keystore file (header, then the sealed payload).
    ///
    /// # Errors
    ///
    /// [`CryptoError::TooLarge`] if `payload` exceeds the cipher's limit.
    pub fn seal<R: CryptoRng>(&self, rng: &mut R, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sealed = aead::seal_with(&self.file_key(), rng, &HEADER, payload)?;
        let mut file = Vec::with_capacity(HEADER_LEN + sealed.len());
        file.extend_from_slice(&HEADER);
        file.extend_from_slice(&sealed);
        Ok(file)
    }

    /// Checks and opens a keystore file made by [`KeystoreKey::seal`]. The payload is wiped
    /// when dropped.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKeystore`] if the file is not a keystore file or has a version
    /// this crate doesn't know; [`CryptoError::Decrypt`] for a wrong key or any change to the
    /// file.
    pub fn open(&self, file: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (header, sealed) = file
            .split_first_chunk::<HEADER_LEN>()
            .ok_or(CryptoError::InvalidKeystore(KeystoreFormatError::Truncated))?;
        if header[..MAGIC.len()] != MAGIC {
            return Err(CryptoError::InvalidKeystore(KeystoreFormatError::Magic));
        }
        if header[MAGIC.len()] != VERSION {
            return Err(CryptoError::InvalidKeystore(KeystoreFormatError::Version(
                header[MAGIC.len()],
            )));
        }
        aead::open_with(&self.file_key(), header, sealed)
    }
}

impl fmt::Debug for KeystoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeystoreKey(..)")
    }
}

/// 64 hex digits (either case) as 32 bytes.
fn parse_hex(text: &str) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    let digits = text.as_bytes();
    if digits.len() != 2 * KEY_LEN {
        return None;
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, pair) in out.iter_mut().zip(pairs) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        // `+`, not `|`: the nibbles never overlap, so `|` and `^` would be the same value and an
        // untestable mutant.
        *byte = u8::try_from(high * 16 + low).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecoveryPhraseError;
    use crate::recovery::RecoveryKey;
    use crate::test_util::{rng, to_hex};
    use proptest::prelude::*;

    fn key(seed: u8) -> KeystoreKey {
        KeystoreKey::generate(&mut rng(seed))
    }

    #[test]
    fn seal_then_open_round_trips() {
        let key = key(1);
        let file = key.seal(&mut rng(2), b"device secrets").unwrap();
        assert_eq!(&file[..HEADER_LEN], b"OXKS\x01");
        assert_eq!(file.len(), b"device secrets".len() + OVERHEAD);
        assert_eq!(&*key.open(&file).unwrap(), b"device secrets");
        let empty = key.seal(&mut rng(3), b"").unwrap();
        assert_eq!(empty.len(), OVERHEAD);
        assert!(key.open(&empty).unwrap().is_empty());
    }

    #[test]
    fn a_wrong_key_cannot_open() {
        let file = key(1).seal(&mut rng(2), b"secret").unwrap();
        assert_eq!(key(9).open(&file), Err(CryptoError::Decrypt));
    }

    #[test]
    fn every_changed_byte_is_refused() {
        let key = key(1);
        let file = key.seal(&mut rng(2), b"secret").unwrap();
        for index in 0..file.len() {
            let mut tampered = file.clone();
            tampered[index] ^= 0x01;
            let err = key.open(&tampered).unwrap_err();
            let expected = match index {
                0..4 => CryptoError::InvalidKeystore(KeystoreFormatError::Magic),
                4 => CryptoError::InvalidKeystore(KeystoreFormatError::Version(0)),
                _ => CryptoError::Decrypt,
            };
            assert_eq!(err, expected, "byte {index}");
        }
    }

    #[test]
    fn truncated_files_are_refused() {
        let key = key(1);
        let file = key.seal(&mut rng(2), b"secret").unwrap();
        for len in 0..file.len() {
            let err = key.open(&file[..len]).unwrap_err();
            if len < HEADER_LEN {
                assert_eq!(
                    err,
                    CryptoError::InvalidKeystore(KeystoreFormatError::Truncated),
                    "len {len}"
                );
            } else {
                assert_eq!(err, CryptoError::Decrypt, "len {len}");
            }
        }
        let mut longer = file.clone();
        longer.push(0);
        assert_eq!(key.open(&longer), Err(CryptoError::Decrypt));
    }

    #[test]
    fn an_unknown_version_is_named() {
        let key = key(1);
        let mut file = key.seal(&mut rng(2), b"secret").unwrap();
        file[4] = 2;
        assert_eq!(
            key.open(&file),
            Err(CryptoError::InvalidKeystore(KeystoreFormatError::Version(
                2
            )))
        );
    }

    #[test]
    fn the_file_key_is_not_the_recovery_wrap_key() {
        // The same 256 bits as a recovery key and as a keystore key give different keys, so
        // the two uses can never stand in for each other.
        let bytes = [7; 32];
        let keystore = KeystoreKey(Secret32::from_bytes(bytes));
        let recovery = hash::derive_key(context::RECOVERY_WRAP, &bytes);
        assert_ne!(keystore.file_key().expose(), recovery.expose());
        assert_ne!(keystore.file_key().expose(), &bytes);
        // And the words are the plain BIP-39 encoding, same as the recovery key's.
        let words = keystore.to_words().unwrap();
        let as_recovery = RecoveryKey::from_words(&words).unwrap();
        assert_eq!(*as_recovery.to_words().unwrap(), *words);
    }

    #[test]
    fn key_files_accept_words_hex_and_raw() {
        let key = key(4);
        let file = key.seal(&mut rng(5), b"payload").unwrap();
        let words = key.to_words().unwrap();
        let hex = to_hex(key.0.expose());
        let forms: [Vec<u8>; 5] = [
            words.as_bytes().to_vec(),
            format!("\n  {}  \n", words.to_uppercase()).into_bytes(),
            hex.clone().into_bytes(),
            format!("{}\n", hex.to_uppercase()).into_bytes(),
            key.0.expose().to_vec(),
        ];
        for form in forms {
            let back = KeystoreKey::from_key_file(&form).unwrap();
            assert_eq!(&*back.open(&file).unwrap(), b"payload");
        }
    }

    #[test]
    fn bad_key_files_explain_without_secrets() {
        let err = |contents: &[u8]| match KeystoreKey::from_key_file(contents) {
            Err(CryptoError::InvalidRecoveryPhrase(reason)) => reason,
            other => panic!("expected a phrase error, got {other:?}"),
        };
        assert_eq!(err(b""), RecoveryPhraseError::WordCount);
        assert_eq!(
            err(b"\xff\xfe not text at all, and not 32 bytes"),
            RecoveryPhraseError::UnknownWord
        );
        // 63 or 65 hex digits, or a non-hex digit, fall through to the word reader, which
        // finds no such word.
        let hex = "ab".repeat(32);
        assert_eq!(err(&hex.as_bytes()[..63]), RecoveryPhraseError::UnknownWord);
        assert_eq!(
            err(format!("{hex}a").as_bytes()),
            RecoveryPhraseError::UnknownWord
        );
        let mut bad = hex.clone().into_bytes();
        bad[10] = b'g';
        assert_eq!(err(&bad), RecoveryPhraseError::UnknownWord);
        let words = key(6).to_words().unwrap();
        let mut list: Vec<&str> = words.split(' ').collect();
        list[3] = "oxidrive";
        assert_eq!(
            err(list.join(" ").as_bytes()),
            RecoveryPhraseError::UnknownWord
        );
        let mut swapped: Vec<&str> = words.split(' ').collect();
        let (a, b) = (0..swapped.len())
            .flat_map(|i| (i + 1..swapped.len()).map(move |j| (i, j)))
            .find(|&(i, j)| swapped[i] != swapped[j])
            .unwrap();
        swapped.swap(a, b);
        assert_eq!(
            err(swapped.join(" ").as_bytes()),
            RecoveryPhraseError::Checksum
        );
    }

    #[test]
    fn hex_parsing_is_exact() {
        assert_eq!(*parse_hex(&"0f".repeat(32)).unwrap(), [0x0f; 32]);
        assert_eq!(*parse_hex(&"F0".repeat(32)).unwrap(), [0xf0; 32]);
        let mixed = to_hex(&(0..32).collect::<Vec<u8>>());
        let expected: Vec<u8> = (0..32).collect();
        assert_eq!(parse_hex(&mixed).unwrap().to_vec(), expected);
        assert!(parse_hex(&"0".repeat(62)).is_none());
        assert!(parse_hex(&format!("{}z", "0".repeat(63))).is_none());
    }

    #[test]
    fn debug_is_silent() {
        assert_eq!(format!("{:?}", key(7)), "KeystoreKey(..)");
    }

    proptest! {
        #[test]
        fn words_round_trip(seed in any::<u8>()) {
            let key = key(seed);
            let words = key.to_words().unwrap();
            prop_assert_eq!(words.split(' ').count(), 24);
            let back = KeystoreKey::from_words(&words).unwrap();
            prop_assert_eq!(back.0.expose(), key.0.expose());
        }

        #[test]
        fn any_payload_round_trips(payload in proptest::collection::vec(any::<u8>(), 0..512)) {
            let key = key(8);
            let file = key.seal(&mut rng(9), &payload).unwrap();
            prop_assert_eq!(file.len(), payload.len() + OVERHEAD);
            let opened = key.open(&file).unwrap();
            prop_assert_eq!(opened.as_slice(), payload.as_slice());
        }
    }
}
