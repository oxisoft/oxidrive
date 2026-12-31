//! oxidrive wire and storage formats: identifiers, names, node records, signed commits and
//! their hash chain, device certificates and lists, head attestations, key envelopes, the
//! pairing code, and every server API message.
//!
//! Everything is CBOR. Top-level formats are maps with integer keys, so optional fields can
//! be added later without breaking older readers (requirement N4). Signed objects keep the
//! exact bytes that were signed ([`Signed`]); they are decoded only after the signature
//! checks out.
//!
//! The crate performs no I/O and never reads a clock: timestamps are passed in.

pub mod api;
mod cbor;
mod collection;
mod commit;
mod device;
mod envelope;
mod error;
mod ids;
mod inbox;
mod name;
mod node;
mod pairing;
mod signed;
mod wipe;

pub use collection::{COLLECTION_CONFIG_FORMAT, CollectionConfig};
pub use commit::{COMMIT_FORMAT, Commit, CommitDraft, CommitHeader, RecordSlot, verify_chain};
pub use device::{
    DEVICE_FORMAT, DeviceCertificate, DeviceEntry, DeviceList, HeadAttestation, KemKeyPublication,
};
pub use envelope::{Envelope, EnvelopeKind};
pub use error::{ChainError, NameError, ProtoError};
pub use ids::{
    AccountId, CertificateHash, ChunkId, CollectionId, CommitHash, ContentHash, DeviceId, ID_LEN,
    InboxItemId, KeysHash, LeaseId, NodeId, PairingId, RecordHash, Seq, Version,
};
pub use inbox::{
    INBOX_FORMAT, InboxGrant, InboxItem, InboxKind, InboxPayload, InboxTarget, inbox_node_id,
};
pub use name::{MAX_NAME_LEN, Name};
pub use node::{
    ChunkRef, ContentSeal, FileInfo, NODE_FORMAT, NodeKind, NodePayload, NodeRecord, RecordContext,
    RecordKey,
};
pub use pairing::{PAIRING_FORMAT, PairingCode, approval_mac_data, auth_message, keys_hash};
pub use signed::{Signable, Signed};
pub use wipe::{DeviceWipe, WIPE_FORMAT, WIPE_NONCE_LEN};

#[cfg(test)]
mod test_util {
    use proptest::prelude::*;
    use proptest::sample::Index;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    pub(crate) fn rng(seed: u8) -> ChaCha20Rng {
        ChaCha20Rng::from_seed([seed; 32])
    }

    /// Hostile input for never-panic tests: up to 512 arbitrary bytes.
    pub(crate) fn random_bytes() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(any::<u8>(), 0..512)
    }

    /// A valid encoding damaged the way a hostile peer might: up to four bytes flipped,
    /// then possibly cut short. Damaged inputs get past the first CBOR header and reach
    /// the deeper decoding paths that random bytes rarely hit.
    pub(crate) fn damaged(valid: Vec<u8>) -> impl Strategy<Value = Vec<u8>> {
        assert!(!valid.is_empty(), "damaged() needs a non-empty encoding");
        (
            prop::collection::vec((any::<Index>(), 1..=u8::MAX), 0..4),
            any::<Option<Index>>(),
        )
            .prop_map(move |(flips, cut)| {
                let mut bytes = valid.clone();
                for (at, mask) in flips {
                    let at = at.index(bytes.len());
                    bytes[at] ^= mask;
                }
                if let Some(cut) = cut {
                    bytes.truncate(cut.index(bytes.len()));
                }
                bytes
            })
    }
}
