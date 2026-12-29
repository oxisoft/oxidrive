//! Every domain-separation string, in one place.
//!
//! BLAKE3 recommends contexts of the form "application, date, purpose". Changing any of these
//! strings changes every key derived with it, so they are frozen: the format vectors in the
//! tests fail if one is edited.

pub(crate) const COLLECTION_META: &str = "oxidrive 2026-09-28 collection meta key";
pub(crate) const COLLECTION_ID: &str = "oxidrive 2026-09-28 collection id key";
pub(crate) const RECOVERY_WRAP: &str = "oxidrive 2026-09-28 recovery wrap key";
pub(crate) const ACCOUNT_META: &str = "oxidrive 2026-09-28 account meta key";

/// Node keys (DR-121, docs/node-keys.md).
pub(crate) const COLLECTION_ROOT_NODE: &str = "oxidrive 2026-12-27 collection root node key";
pub(crate) const NODE_HINT: &str = "oxidrive 2026-12-27 node hint key";
pub(crate) const FILE_DATA: &str = "oxidrive 2026-12-27 file data key";
pub(crate) const FILE_ID: &str = "oxidrive 2026-12-27 file id key";
pub(crate) const FILE_CHUNKING: &str = "oxidrive 2026-12-27 file chunking key";
pub(crate) const FILE_THUMB: &str = "oxidrive 2026-12-27 file thumbnail key";

/// Keystore file key, from the keystore key (DR-116, docs/client.md "Device keystore").
pub(crate) const KEYSTORE_WRAP: &str = "oxidrive 2026-12-29 keystore wrap key";

/// Input to the keyed XOF that expands a chunking key into the gear table.
pub(crate) const GEAR_TABLE: &[u8] = b"oxidrive 2026-09-28 gear table";

pub(crate) const SIGN_AUTH_CHALLENGE: &str = "oxidrive 2026-09-28 sign auth challenge";
pub(crate) const SIGN_DEVICE_CERTIFICATE: &str = "oxidrive 2026-09-28 sign device certificate";
pub(crate) const SIGN_DEVICE_LIST: &str = "oxidrive 2026-09-28 sign device list";
pub(crate) const SIGN_COMMIT: &str = "oxidrive 2026-09-28 sign commit";
pub(crate) const SIGN_HEAD_ATTESTATION: &str = "oxidrive 2026-09-28 sign head attestation";
pub(crate) const SIGN_ACCOUNT_KEM_KEY: &str = "oxidrive 2026-09-28 sign account kem key";

/// Photo inbox (DR-123, docs/photo-inbox.md).
pub(crate) const SIGN_INBOX_GRANT: &str = "oxidrive 2026-12-28 sign inbox grant";
pub(crate) const SIGN_INBOX_AUTH: &str = "oxidrive 2026-12-28 sign inbox auth challenge";
pub(crate) const SIGN_INBOX_ITEM: &str = "oxidrive 2026-12-28 sign inbox item";

/// Remote wipe (DR-124, docs/device-revoke.md).
pub(crate) const SIGN_DEVICE_WIPE: &str = "oxidrive 2026-12-28 sign device wipe";

/// Label in front of every hybrid (Ed25519 + ML-DSA-65) signed message (DR-120).
pub(crate) const SIGN_HYBRID: &str = "oxidrive 2026-12-27 hybrid signature ed25519 ml-dsa-65";
/// Derive each half's private key from the one signing seed (DR-120).
pub(crate) const SIGN_SEED_ED25519: &str = "oxidrive 2026-12-27 signing seed ed25519";
pub(crate) const SIGN_SEED_ML_DSA_65: &str = "oxidrive 2026-12-27 signing seed ml-dsa-65";

pub(crate) const WRAP_ACCOUNT_KEY_TO_DEVICE: &[u8] =
    b"oxidrive 2026-09-28 wrap account key to device";
pub(crate) const WRAP_COLLECTION_KEY_TO_ACCOUNT: &[u8] =
    b"oxidrive 2026-09-28 wrap collection key to account";
/// HPKE `info` for an inbox item's payload, sealed to the account KEM key (DR-123).
pub(crate) const SEAL_INBOX_ITEM: &[u8] = b"oxidrive 2026-12-28 seal inbox item to account";

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn contexts_are_distinct_and_contain_no_nul() {
        let all: [&[u8]; 29] = [
            COLLECTION_META.as_bytes(),
            COLLECTION_ROOT_NODE.as_bytes(),
            NODE_HINT.as_bytes(),
            FILE_DATA.as_bytes(),
            FILE_ID.as_bytes(),
            FILE_CHUNKING.as_bytes(),
            FILE_THUMB.as_bytes(),
            COLLECTION_ID.as_bytes(),
            RECOVERY_WRAP.as_bytes(),
            KEYSTORE_WRAP.as_bytes(),
            ACCOUNT_META.as_bytes(),
            GEAR_TABLE,
            SIGN_AUTH_CHALLENGE.as_bytes(),
            SIGN_DEVICE_CERTIFICATE.as_bytes(),
            SIGN_DEVICE_LIST.as_bytes(),
            SIGN_COMMIT.as_bytes(),
            SIGN_HEAD_ATTESTATION.as_bytes(),
            SIGN_ACCOUNT_KEM_KEY.as_bytes(),
            SIGN_INBOX_GRANT.as_bytes(),
            SIGN_INBOX_AUTH.as_bytes(),
            SIGN_INBOX_ITEM.as_bytes(),
            SIGN_DEVICE_WIPE.as_bytes(),
            SIGN_HYBRID.as_bytes(),
            SIGN_SEED_ED25519.as_bytes(),
            SIGN_SEED_ML_DSA_65.as_bytes(),
            WRAP_ACCOUNT_KEY_TO_DEVICE,
            WRAP_COLLECTION_KEY_TO_ACCOUNT,
            SEAL_INBOX_ITEM,
            b"oxidrive 2026-09-28 ",
        ];
        let unique: HashSet<&[u8]> = all.iter().copied().collect();
        assert_eq!(unique.len(), all.len());
        // Signatures frame messages as context ‖ 0x00 ‖ message, so a NUL inside a context
        // would make framing ambiguous.
        assert!(all.iter().all(|context| !context.contains(&0)));
    }
}
