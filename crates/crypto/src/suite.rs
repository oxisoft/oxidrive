//! The cryptographic suite: which primitives an object was made with.
//!
//! Every stored object carries its suite ID, so a future suite can be introduced without
//! breaking existing data (requirement N4).

use crate::CryptoError;

/// A combination of primitives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Suite {
    /// XChaCha20-Poly1305, BLAKE3, hybrid Ed25519 + ML-DSA-65 signatures (both must verify),
    /// and HPKE with X-Wing (X25519 + ML-KEM-768), HKDF-SHA256 and ChaCha20-Poly1305.
    ///
    /// ID 1 was the same suite with Ed25519-only signatures. It never held user data and is
    /// retired for good (DR-120): there is no fallback to single-scheme signatures.
    V2,
}

impl Suite {
    /// The suite used for everything new.
    pub const CURRENT: Self = Self::V2;

    /// The byte stored in objects.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::V2 => 2,
        }
    }

    /// Reads a stored suite byte.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnsupportedSuite`] for an unknown ID.
    pub const fn from_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            2 => Ok(Self::V2),
            other => Err(CryptoError::UnsupportedSuite(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip() {
        assert_eq!(Suite::CURRENT, Suite::V2);
        assert_eq!(Suite::V2.id(), 2);
        assert_eq!(Suite::from_id(Suite::V2.id()), Ok(Suite::V2));
    }

    #[test]
    fn unknown_ids_are_rejected() {
        // 1 = the retired Ed25519-only suite.
        for id in [0, 1, 3, 255] {
            assert_eq!(Suite::from_id(id), Err(CryptoError::UnsupportedSuite(id)));
        }
    }
}
