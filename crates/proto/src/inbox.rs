//! The photo inbox (DR-123, docs/photo-inbox.md): write-only uploads from a locked device.
//!
//! A locked phone holds only an inbox signing key, the [`InboxGrant`] that lets it write, and
//! the account's public KEM key. Each photo becomes one [`InboxItem`]: a header the server
//! sees (account, collection, device, item ID, epochs, chunk IDs) and a [`InboxPayload`]
//! (the file key and every bit of metadata) sealed to the account KEM key with X-Wing, padded
//! with Padmé. The header and the sealed bytes are signed by the inbox key. An unlocked device
//! opens the payload and claims the item as a node whose ID is [`inbox_node_id`], so a replay
//! can never import a photo twice.

use minicbor::{Decode, Encode};
use oxisoft_drive_chunking::padme;
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::kem::{self, KemPublicKey, KemSecretKey, SealContext};
use oxisoft_drive_crypto::keys::{FileKey, IdKey};
use oxisoft_drive_crypto::sign::{SignContext, VerifyingKey};
use zeroize::Zeroizing;

use crate::cbor;
use crate::ids::ID_LEN;
use crate::signed::{Signable, Signed};
use crate::{
    AccountId, ChunkId, ChunkRef, CollectionId, DeviceCertificate, DeviceId, DeviceList,
    InboxItemId, Name, NodeId, ProtoError, RecordKey,
};

/// Format version of inbox grants, items and payloads.
pub const INBOX_FORMAT: u8 = 1;

const SEAL_AAD_LABEL: &[u8] = b"oxidrive inbox item v1";
const NODE_ID_LABEL: &[u8] = b"oxidrive inbox node v1";

/// A device allowing its inbox key to write to one collection's inbox. Signed by the DEVICE
/// identity key while the device is unlocked; trusted only while that device is trusted in
/// the account's current device list.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct InboxGrant {
    /// Format version; [`INBOX_FORMAT`].
    #[n(0)]
    pub format: u8,
    /// The account.
    #[n(1)]
    pub account: AccountId,
    /// The granting device; the grant is signed by its identity key.
    #[n(2)]
    pub device: DeviceId,
    /// The inbox key's public half (hybrid Ed25519 + ML-DSA-65).
    #[cbor(n(3), with = "cbor::verifying_key")]
    pub inbox_key: VerifyingKey,
    /// The collection (the photo library) the key may write to.
    #[n(4)]
    pub collection: CollectionId,
    /// When the grant was made, milliseconds since the Unix epoch.
    #[n(5)]
    pub issued_ms: u64,
}

impl Signable for InboxGrant {
    const CONTEXT: SignContext = SignContext::InboxGrant;
}

impl InboxGrant {
    /// Verifies a signed grant: signed by `certificate`'s device key, known format, this
    /// account and collection, and the device trusted in `devices` (a revoked device's grants
    /// die with it). `certificate` and `devices` must already be verified against the account.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Crypto`] for a bad signature, [`ProtoError::UnsupportedFormat`], or
    /// [`ProtoError::Inconsistent`].
    pub fn verify(
        signed: &Signed<Self>,
        account: AccountId,
        collection: CollectionId,
        certificate: &DeviceCertificate,
        devices: &DeviceList,
    ) -> Result<Self, ProtoError> {
        let grant = signed.verify(&certificate.verifying_key)?;
        if grant.format != INBOX_FORMAT {
            return Err(ProtoError::UnsupportedFormat(grant.format));
        }
        if grant.account != account || certificate.account != account || devices.account != account
        {
            return Err(ProtoError::Inconsistent("grant account"));
        }
        if grant.collection != collection {
            return Err(ProtoError::Inconsistent("grant collection"));
        }
        if grant.device != certificate.device {
            return Err(ProtoError::Inconsistent("grant device"));
        }
        if !devices.is_trusted(&grant.device) {
            return Err(ProtoError::Inconsistent("grant device not trusted"));
        }
        Ok(grant)
    }
}

/// What an inbox item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum InboxKind {
    /// A still photo.
    #[n(0)]
    Photo,
    /// A video.
    #[n(1)]
    Video,
    /// One part of a live photo (still or motion).
    #[n(2)]
    LivePhotoPart,
}

/// The sealed part of an inbox item. Carries no content hash: the collection `IdKey` it would
/// need is not on a locked device; the claimer fills the record's hash after a download.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct InboxPayload {
    /// Format version; [`INBOX_FORMAT`].
    #[n(0)]
    pub format: u8,
    /// The file's key; its chunks are sealed under keys derived from it (chunk format 2).
    #[n(1)]
    pub key: RecordKey,
    /// The photo's file name.
    #[n(2)]
    pub name: Name,
    /// What it is.
    #[n(3)]
    pub kind: InboxKind,
    /// Size in bytes.
    #[n(4)]
    pub size: u64,
    /// Modification time, milliseconds since the Unix epoch.
    #[n(5)]
    pub mtime_ms: i64,
    /// When the photo was taken, if known.
    #[n(6)]
    pub taken_ms: Option<i64>,
    /// The content chunks, in order, with their plaintext lengths.
    #[n(7)]
    pub chunks: Vec<ChunkRef>,
    /// The thumbnail chunks (sealed under the file's `ThumbKey`), smallest first.
    #[n(8)]
    pub thumbs: Vec<ChunkRef>,
}

impl InboxPayload {
    /// A payload for a new photo under `file_key`.
    #[must_use]
    pub fn new(file_key: &FileKey, name: Name, kind: InboxKind, size: u64, mtime_ms: i64) -> Self {
        Self {
            format: INBOX_FORMAT,
            key: RecordKey::file(file_key),
            name,
            kind,
            size,
            mtime_ms,
            taken_ms: None,
            chunks: Vec::new(),
            thumbs: Vec::new(),
        }
    }

    /// The file key.
    #[must_use]
    pub const fn file_key(&self) -> FileKey {
        self.key.to_file_key()
    }

    /// Every chunk the item uploads, as the header lists them: content, then thumbnails.
    #[must_use]
    pub fn chunk_ids(&self) -> Vec<ChunkId> {
        self.chunks
            .iter()
            .chain(&self.thumbs)
            .map(|chunk| chunk.id)
            .collect()
    }
}

/// One uploaded photo, as the server stores it. Signed by the inbox key.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct InboxItem {
    /// Format version; [`INBOX_FORMAT`].
    #[n(0)]
    pub format: u8,
    /// The account.
    #[n(1)]
    pub account: AccountId,
    /// The collection whose inbox the item is in.
    #[n(2)]
    pub collection: CollectionId,
    /// The uploading device (its grant's device).
    #[n(3)]
    pub device: DeviceId,
    /// The item.
    #[n(4)]
    pub item: InboxItemId,
    /// Epoch of the account KEM key the payload is sealed to.
    #[n(5)]
    pub kem_epoch: u32,
    /// Collection key epoch the chunks were sealed under.
    #[n(6)]
    pub chunk_epoch: u32,
    /// Every chunk of the item: content, then thumbnails. Visible so the server can accept
    /// exactly these uploads and count them against the quota.
    #[n(7)]
    pub chunks: Vec<ChunkId>,
    /// The padded [`InboxPayload`], sealed to the account KEM key.
    #[cbor(n(8), with = "minicbor::bytes")]
    pub sealed: Vec<u8>,
    /// When the item was made, milliseconds since the Unix epoch.
    #[n(9)]
    pub created_ms: u64,
}

impl Signable for InboxItem {
    const CONTEXT: SignContext = SignContext::InboxItem;
}

/// Where an item goes and what it was sealed under; bound into the sealed payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboxTarget {
    /// The account.
    pub account: AccountId,
    /// The collection.
    pub collection: CollectionId,
    /// The uploading device.
    pub device: DeviceId,
    /// Epoch of the account KEM key sealed to.
    pub kem_epoch: u32,
    /// Collection key epoch of the chunks.
    pub chunk_epoch: u32,
}

impl InboxItem {
    /// Seals `payload` to the account KEM key `to` as a new item with a random ID.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] for a payload over 4 GiB; [`ProtoError::Crypto`] if sealing to
    /// `to` fails; [`ProtoError::UnsupportedFormat`] for a payload of another format.
    pub fn seal<R: CryptoRng>(
        target: &InboxTarget,
        to: &KemPublicKey,
        payload: &InboxPayload,
        rng: &mut R,
        created_ms: u64,
    ) -> Result<Self, ProtoError> {
        if payload.format != INBOX_FORMAT {
            return Err(ProtoError::UnsupportedFormat(payload.format));
        }
        let item = InboxItemId::random(rng);
        let encoded = Zeroizing::new(cbor::to_vec(payload));
        let len = u32::try_from(encoded.len()).map_err(|_| ProtoError::TooLarge)?;
        let padded = padded_len(len).ok_or(ProtoError::TooLarge)?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(padded));
        plaintext.extend_from_slice(&len.to_le_bytes());
        plaintext.extend_from_slice(&encoded);
        plaintext.resize(padded, 0);
        let sealed = kem::seal_to(
            rng,
            to,
            SealContext::InboxItem,
            &seal_aad(target, item),
            &plaintext,
        )?;
        Ok(Self {
            format: INBOX_FORMAT,
            account: target.account,
            collection: target.collection,
            device: target.device,
            item,
            kem_epoch: target.kem_epoch,
            chunk_epoch: target.chunk_epoch,
            chunks: payload.chunk_ids(),
            sealed,
            created_ms,
        })
    }

    /// The target this item names in its header.
    #[must_use]
    pub const fn target(&self) -> InboxTarget {
        InboxTarget {
            account: self.account,
            collection: self.collection,
            device: self.device,
            kem_epoch: self.kem_epoch,
            chunk_epoch: self.chunk_epoch,
        }
    }

    /// Verifies a signed item against a grant verified with [`InboxGrant::verify`]: signed by
    /// the grant's inbox key, known format, and the grant's account, collection and device.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Crypto`] for a bad signature, [`ProtoError::UnsupportedFormat`], or
    /// [`ProtoError::Inconsistent`].
    pub fn verify(signed: &Signed<Self>, grant: &InboxGrant) -> Result<Self, ProtoError> {
        let item = signed.verify(&grant.inbox_key)?;
        if item.format != INBOX_FORMAT {
            return Err(ProtoError::UnsupportedFormat(item.format));
        }
        if item.account != grant.account {
            return Err(ProtoError::Inconsistent("item account"));
        }
        if item.collection != grant.collection {
            return Err(ProtoError::Inconsistent("item collection"));
        }
        if item.device != grant.device {
            return Err(ProtoError::Inconsistent("item device"));
        }
        Ok(item)
    }

    /// Opens the payload with the account KEM key of [`Self::kem_epoch`] and checks it
    /// against the header.
    ///
    /// # Errors
    ///
    /// [`ProtoError::Crypto`] for another key, a moved or modified item;
    /// [`ProtoError::Decode`] or [`ProtoError::UnsupportedFormat`] for a bad payload;
    /// [`ProtoError::Inconsistent`] for bad padding or a chunk list that disagrees.
    pub fn open(&self, account_kem: &KemSecretKey) -> Result<InboxPayload, ProtoError> {
        let plaintext = kem::open_with(
            account_kem,
            SealContext::InboxItem,
            &seal_aad(&self.target(), self.item),
            &self.sealed,
        )?;
        let (len, rest) = plaintext
            .split_first_chunk::<4>()
            .ok_or(ProtoError::Inconsistent("payload length"))?;
        let len = u32::from_le_bytes(*len);
        let (encoded, padding) = rest
            .split_at_checked(len as usize)
            .ok_or(ProtoError::Inconsistent("payload length"))?;
        if padded_len(len) != Some(plaintext.len()) || padding.iter().any(|&byte| byte != 0) {
            return Err(ProtoError::Inconsistent("payload padding"));
        }
        let payload: InboxPayload = minicbor::decode(encoded)?;
        if payload.format != INBOX_FORMAT {
            return Err(ProtoError::UnsupportedFormat(payload.format));
        }
        if payload.chunk_ids() != self.chunks {
            return Err(ProtoError::Inconsistent("chunk references"));
        }
        Ok(payload)
    }
}

/// The node an inbox item becomes when claimed: a keyed hash of the collection `IdKey` over
/// the item ID. Deterministic, so a claimer that finds this node in the collection history
/// (live or deleted) knows the item was claimed before and never imports it again.
#[must_use]
pub fn inbox_node_id(collection_id_key: &IdKey, item: InboxItemId) -> NodeId {
    let digest = hash::keyed_hash(
        collection_id_key,
        &[NODE_ID_LABEL, item.as_bytes()].concat(),
    );
    let mut id = [0; ID_LEN];
    id.copy_from_slice(&digest.as_bytes()[..ID_LEN]);
    NodeId::from_bytes(id)
}

fn seal_aad(target: &InboxTarget, item: InboxItemId) -> Vec<u8> {
    [
        SEAL_AAD_LABEL,
        target.account.as_bytes(),
        target.collection.as_bytes(),
        target.device.as_bytes(),
        item.as_bytes(),
        &target.kem_epoch.to_le_bytes(),
        &target.chunk_epoch.to_le_bytes(),
    ]
    .concat()
}

/// Padded plaintext length for an encoded payload of `len` bytes (4-byte length prefix
/// included), or `None` if it wouldn't fit in memory.
fn padded_len(len: u32) -> Option<usize> {
    let prefixed = len.checked_add(4)?;
    usize::try_from(padme(prefixed)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{damaged, random_bytes, rng};
    use crate::{CertificateHash, DEVICE_FORMAT, DeviceEntry};
    use oxisoft_drive_crypto::keys::{AccountKemKey, AccountKey, CollectionKey, DeviceIdentity};
    use oxisoft_drive_crypto::sign::SigningKey;
    use proptest::prelude::*;

    struct World {
        account: AccountId,
        collection: CollectionId,
        kem: AccountKemKey,
        identity: DeviceIdentity,
        certificate: DeviceCertificate,
        devices: DeviceList,
        inbox_key: SigningKey,
        grant: InboxGrant,
    }

    fn world(seed: u8) -> World {
        let mut rng = rng(seed);
        let account = AccountId::random(&mut rng);
        let collection = CollectionId::random(&mut rng);
        let kem = AccountKemKey::generate(&mut rng);
        let identity = DeviceIdentity::generate(&mut rng);
        let certificate = DeviceCertificate::new(
            account,
            (identity.verifying_key(), identity.kem_public_key()),
            "phone",
            &AccountKey::generate(&mut rng, 0).meta(),
            &mut rng,
            1,
        )
        .unwrap();
        let devices = DeviceList {
            format: DEVICE_FORMAT,
            account,
            version: 1,
            devices: vec![DeviceEntry {
                device: certificate.device,
                certificate: CertificateHash(hash::hash(b"cert")),
            }],
            revoked: vec![],
        };
        let inbox_key = SigningKey::generate(&mut rng);
        let grant = InboxGrant {
            format: INBOX_FORMAT,
            account,
            device: certificate.device,
            inbox_key: inbox_key.verifying_key(),
            collection,
            issued_ms: 2,
        };
        World {
            account,
            collection,
            kem,
            identity,
            certificate,
            devices,
            inbox_key,
            grant,
        }
    }

    fn chunk(n: u8, len: u32) -> ChunkRef {
        ChunkRef {
            id: ChunkId(hash::hash(&[n])),
            len,
        }
    }

    fn payload(seed: u8) -> InboxPayload {
        let mut payload = InboxPayload::new(
            &FileKey::generate(&mut rng(seed)),
            Name::new("IMG_0001.HEIC").unwrap(),
            InboxKind::Photo,
            3_000_000,
            1_790_000_000_000,
        );
        payload.taken_ms = Some(1_789_999_999_000);
        payload.chunks = vec![chunk(1, 2_000_000), chunk(2, 1_000_000)];
        payload.thumbs = vec![chunk(3, 16_384)];
        payload
    }

    fn target(world: &World) -> InboxTarget {
        InboxTarget {
            account: world.account,
            collection: world.collection,
            device: world.certificate.device,
            kem_epoch: 0,
            chunk_epoch: 3,
        }
    }

    fn item(world: &World, payload: &InboxPayload) -> InboxItem {
        InboxItem::seal(
            &target(world),
            &world.kem.public_key(),
            payload,
            &mut rng(99),
            5,
        )
        .unwrap()
    }

    #[test]
    fn an_item_round_trips_through_grant_signature_and_seal() {
        let world = world(1);
        let signed_grant = Signed::sign(world.identity.signing_key(), &world.grant);
        let grant = InboxGrant::verify(
            &signed_grant,
            world.account,
            world.collection,
            &world.certificate,
            &world.devices,
        )
        .unwrap();
        let payload = payload(2);
        let item = item(&world, &payload);
        assert_eq!(item.chunks, payload.chunk_ids());
        assert_eq!(item.chunks.len(), 3);
        let signed = Signed::sign(&world.inbox_key, &item);
        let verified = InboxItem::verify(&signed, &grant).unwrap();
        let opened = verified.open(world.kem.secret_key()).unwrap();
        assert_eq!(opened, payload);
        assert_eq!(
            opened.file_key().to_record_bytes(),
            payload.file_key().to_record_bytes()
        );
        // Nothing about the photo is visible.
        let bytes = minicbor::to_vec(&signed).unwrap();
        assert!(!bytes.windows(8).any(|window| window == b"IMG_0001"));
    }

    #[test]
    fn grants_need_the_right_device_account_collection_and_trust() {
        let world = world(3);
        let other = self::world(4);
        let sign = |grant: &InboxGrant| Signed::sign(world.identity.signing_key(), grant);
        let verify = |signed: &Signed<InboxGrant>, devices: &DeviceList| {
            InboxGrant::verify(
                signed,
                world.account,
                world.collection,
                &world.certificate,
                devices,
            )
        };
        assert!(verify(&sign(&world.grant), &world.devices).is_ok());
        // Signed by another device's key.
        let forged = Signed::sign(other.identity.signing_key(), &world.grant);
        assert!(matches!(
            verify(&forged, &world.devices),
            Err(ProtoError::Crypto(_))
        ));
        // Signed by the inbox key itself: a locked device can't extend its own grant.
        let selfish = Signed::sign(&world.inbox_key, &world.grant);
        assert!(matches!(
            verify(&selfish, &world.devices),
            Err(ProtoError::Crypto(_))
        ));
        let mut wrong = world.grant.clone();
        wrong.account = other.account;
        assert_eq!(
            verify(&sign(&wrong), &world.devices),
            Err(ProtoError::Inconsistent("grant account"))
        );
        let mut wrong = world.grant.clone();
        wrong.collection = other.collection;
        assert_eq!(
            verify(&sign(&wrong), &world.devices),
            Err(ProtoError::Inconsistent("grant collection"))
        );
        let mut wrong = world.grant.clone();
        wrong.device = other.certificate.device;
        assert_eq!(
            verify(&sign(&wrong), &world.devices),
            Err(ProtoError::Inconsistent("grant device"))
        );
        let mut wrong = world.grant.clone();
        wrong.format = 2;
        assert_eq!(
            verify(&sign(&wrong), &world.devices),
            Err(ProtoError::UnsupportedFormat(2))
        );
        // A device list of another account.
        assert_eq!(
            verify(&sign(&world.grant), &other.devices),
            Err(ProtoError::Inconsistent("grant account"))
        );
        // A certificate of another account, even with the same key.
        let mut foreign = world.certificate.clone();
        foreign.account = other.account;
        assert_eq!(
            InboxGrant::verify(
                &sign(&world.grant),
                world.account,
                world.collection,
                &foreign,
                &world.devices,
            ),
            Err(ProtoError::Inconsistent("grant account"))
        );
        // Revoked, or simply not listed.
        let revoked = DeviceList {
            version: 2,
            devices: vec![],
            revoked: vec![world.certificate.device],
            ..world.devices.clone()
        };
        let unlisted = DeviceList {
            devices: vec![],
            ..world.devices.clone()
        };
        for devices in [&revoked, &unlisted] {
            assert_eq!(
                verify(&sign(&world.grant), devices),
                Err(ProtoError::Inconsistent("grant device not trusted"))
            );
        }
    }

    type Change = fn(&mut InboxItem, &World);

    #[test]
    fn items_must_match_their_grant() {
        let world = world(5);
        let other = self::world(6);
        let item = item(&world, &payload(7));
        let sign = |item: &InboxItem| Signed::sign(&world.inbox_key, item);
        assert!(InboxItem::verify(&sign(&item), &world.grant).is_ok());
        // Signed by another inbox key, or by the device identity key.
        for key in [&other.inbox_key, world.identity.signing_key()] {
            assert!(matches!(
                InboxItem::verify(&Signed::sign(key, &item), &world.grant),
                Err(ProtoError::Crypto(_))
            ));
        }
        let cases: [(Change, &str); 3] = [
            (|item, other| item.account = other.account, "item account"),
            (
                |item, other| item.collection = other.collection,
                "item collection",
            ),
            (
                |item, other| item.device = other.certificate.device,
                "item device",
            ),
        ];
        for (change, reason) in cases {
            let mut moved = item.clone();
            change(&mut moved, &other);
            assert_eq!(
                InboxItem::verify(&sign(&moved), &world.grant),
                Err(ProtoError::Inconsistent(reason))
            );
        }
        let mut future = item.clone();
        future.format = 2;
        assert_eq!(
            InboxItem::verify(&sign(&future), &world.grant),
            Err(ProtoError::UnsupportedFormat(2))
        );
    }

    #[test]
    fn a_moved_or_altered_header_does_not_open() {
        let world = world(8);
        let other = self::world(9);
        let item = item(&world, &payload(10));
        let key = world.kem.secret_key();
        assert!(item.open(key).is_ok());
        assert!(matches!(
            item.open(other.kem.secret_key()),
            Err(ProtoError::Crypto(_))
        ));
        let changes: [Change; 7] = [
            |item, other| item.account = other.account,
            |item, other| item.collection = other.collection,
            |item, other| item.device = other.certificate.device,
            |item, _| item.item = InboxItemId::from_bytes([7; 16]),
            |item, _| item.kem_epoch += 1,
            |item, _| item.chunk_epoch += 1,
            |item, _| *item.sealed.last_mut().unwrap() ^= 1,
        ];
        for change in changes {
            let mut moved = item.clone();
            change(&mut moved, &other);
            assert!(matches!(moved.open(key), Err(ProtoError::Crypto(_))));
        }
        let mut swapped = item.clone();
        swapped.chunks.swap(0, 1);
        assert_eq!(
            swapped.open(key),
            Err(ProtoError::Inconsistent("chunk references"))
        );
        let mut dropped = item.clone();
        dropped.chunks.pop();
        assert_eq!(
            dropped.open(key),
            Err(ProtoError::Inconsistent("chunk references"))
        );
    }

    /// Seals raw plaintext the way [`InboxItem::seal`] does, to reach the checks after
    /// decryption.
    fn sealed_raw(world: &World, header: &InboxItem, plaintext: &[u8]) -> InboxItem {
        let sealed = kem::seal_to(
            &mut rng(11),
            &world.kem.public_key(),
            SealContext::InboxItem,
            &seal_aad(&header.target(), header.item),
            plaintext,
        )
        .unwrap();
        InboxItem {
            sealed,
            ..header.clone()
        }
    }

    fn framed(encoded: &[u8], pad_to: usize) -> Vec<u8> {
        let mut plaintext = u32::try_from(encoded.len()).unwrap().to_le_bytes().to_vec();
        plaintext.extend_from_slice(encoded);
        plaintext.resize(pad_to, 0);
        plaintext
    }

    #[test]
    fn bad_payloads_inside_a_good_seal_are_rejected() {
        let world = world(12);
        let payload = payload(13);
        let header = item(&world, &payload);
        let key = world.kem.secret_key();
        let encoded = cbor::to_vec(&payload);
        let padded = padded_len(u32::try_from(encoded.len()).unwrap()).unwrap();
        assert_eq!(
            sealed_raw(&world, &header, &framed(&encoded, padded))
                .open(key)
                .unwrap(),
            payload
        );
        // Shorter than the length prefix, or a length past the end.
        assert_eq!(
            sealed_raw(&world, &header, &[1, 0]).open(key),
            Err(ProtoError::Inconsistent("payload length"))
        );
        assert_eq!(
            sealed_raw(&world, &header, &[9, 0, 0, 0, 1]).open(key),
            Err(ProtoError::Inconsistent("payload length"))
        );
        // Not padded to the Padmé size, or padded with non-zero bytes.
        assert_eq!(
            sealed_raw(&world, &header, &framed(&encoded, padded + 1)).open(key),
            Err(ProtoError::Inconsistent("payload padding"))
        );
        if padded > encoded.len() + 4 {
            let mut dirty = framed(&encoded, padded);
            *dirty.last_mut().unwrap() = 1;
            assert_eq!(
                sealed_raw(&world, &header, &dirty).open(key),
                Err(ProtoError::Inconsistent("payload padding"))
            );
        }
        // A future payload format.
        let future = InboxPayload {
            format: 2,
            ..payload.clone()
        };
        let encoded = cbor::to_vec(&future);
        let padded = padded_len(u32::try_from(encoded.len()).unwrap()).unwrap();
        assert_eq!(
            sealed_raw(&world, &header, &framed(&encoded, padded)).open(key),
            Err(ProtoError::UnsupportedFormat(2))
        );
        // Garbage that is no payload at all.
        let garbage = framed(&[0xff; 3], padded_len(3).unwrap());
        assert!(matches!(
            sealed_raw(&world, &header, &garbage).open(key),
            Err(ProtoError::Decode(_))
        ));
        // Sealing refuses a payload of another format.
        assert_eq!(
            InboxItem::seal(
                &target(&world),
                &world.kem.public_key(),
                &future,
                &mut rng(14),
                5
            ),
            Err(ProtoError::UnsupportedFormat(2))
        );
    }

    #[test]
    fn payload_sizes_are_padded() {
        let world = world(15);
        let mut short = payload(16);
        short.name = Name::new("a.jpg").unwrap();
        let mut long = payload(16);
        long.name = Name::new("a-slightly-longer-name.jpg").unwrap();
        let a = item(&world, &short);
        let b = item(&world, &long);
        let len = |payload: &InboxPayload| cbor::to_vec(payload).len();
        assert_ne!(len(&short), len(&long));
        // Both fall into the same Padmé bucket.
        if padded_len(u32::try_from(len(&short)).unwrap())
            == padded_len(u32::try_from(len(&long)).unwrap())
        {
            assert_eq!(a.sealed.len(), b.sealed.len());
        }
    }

    #[test]
    fn inbox_node_ids_are_deterministic_and_keyed() {
        let item = InboxItemId::from_bytes([1; 16]);
        let key = CollectionKey::generate(&mut rng(17), 0);
        let other = CollectionKey::generate(&mut rng(18), 0);
        assert_eq!(
            inbox_node_id(&key.id(), item),
            inbox_node_id(&key.id(), item)
        );
        assert_ne!(
            inbox_node_id(&key.id(), item),
            inbox_node_id(&other.id(), item)
        );
        assert_ne!(
            inbox_node_id(&key.id(), item),
            inbox_node_id(&key.id(), InboxItemId::from_bytes([2; 16]))
        );
        // Not the plain item ID, and not an unlabelled keyed hash of it.
        let unlabelled = hash::keyed_hash(&key.id(), item.as_bytes());
        assert_ne!(inbox_node_id(&key.id(), item).as_bytes(), item.as_bytes());
        assert_ne!(
            inbox_node_id(&key.id(), item).as_bytes()[..],
            unlabelled.as_bytes()[..ID_LEN]
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]
        /// Hostile bytes produce errors, never panics.
        #[test]
        fn random_bytes_never_panic(bytes in random_bytes()) {
            let _ = minicbor::decode::<InboxGrant>(&bytes);
            let _ = minicbor::decode::<InboxItem>(&bytes);
            let _ = minicbor::decode::<InboxPayload>(&bytes);
            let _ = minicbor::decode::<Signed<InboxGrant>>(&bytes);
            let _ = minicbor::decode::<Signed<InboxItem>>(&bytes);
        }

        /// A damaged signed item goes through every step a claimer takes with one from the
        /// server: decode, verify, open.
        #[test]
        fn damaged_items_never_panic(bytes in damaged({
            let world = world(20);
            minicbor::to_vec(Signed::sign(&world.inbox_key, &item(&world, &payload(21)))).unwrap()
        })) {
            let world = world(20);
            if let Ok(signed) = minicbor::decode::<Signed<InboxItem>>(&bytes) {
                let _ = InboxItem::verify(&signed, &world.grant);
                if let Ok(item) = signed.decode_unverified() {
                    let _ = item.open(world.kem.secret_key());
                }
            }
        }
    }
}
