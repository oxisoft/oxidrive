//! The engine's photo inbox claim pass (DR-123) end to end on the in-memory server: a locked
//! phone's photos land in the collection, the inbox empties, other devices download them; a
//! replayed item is never imported twice; an untrusted device's item stays put; a taken name
//! gets a `(photo)` suffix; a lost delete answer is harmless; an item of an older collection
//! epoch is re-chunked under the current one, and one whose content disagrees with its payload
//! is refused and kept; on unlock the phone's own check tells claimed, waiting and dropped
//! uploads apart.

use std::collections::BTreeMap;

use oxisoft_drive_chunking::{ChunkKeys, seal_chunk};
use oxisoft_drive_core::{FsRules, InboxAuthority, InboxClaimApi, RelPath, UploadCheck, Uploaded};
use oxisoft_drive_crypto::hash;
use oxisoft_drive_crypto::keys::{AccountKemKey, AccountKey, DeviceIdentity, FileKey};
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::api::InboxListing;
use oxisoft_drive_proto::{
    AccountId, CertificateHash, ChunkId, ChunkRef, DEVICE_FORMAT, DeviceCertificate, DeviceEntry,
    DeviceList, INBOX_FORMAT, InboxGrant, InboxItem, InboxKind, InboxPayload, InboxTarget, Name,
    Signed,
};
use oxisoft_drive_testkit::{ServerFailure, ServerOp, World, block_on};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

/// A locked phone with a write-only inbox grant.
struct Phone {
    rng: ChaCha20Rng,
    account: AccountId,
    kem: Option<AccountKemKey>,
    certificate: DeviceCertificate,
    inbox_key: SigningKey,
    grant: Signed<InboxGrant>,
    /// Bytes per uploaded chunk (100 by default; big photos use bigger parts).
    part: usize,
}

impl Phone {
    #[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
    fn new(seed: u8) -> Self {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let account = AccountId::from_bytes([1; 16]);
        let kem = AccountKemKey::generate(&mut ChaCha20Rng::from_seed([0xaa; 32]));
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
        let inbox_key = SigningKey::generate(&mut rng);
        let grant = Signed::sign(
            identity.signing_key(),
            &InboxGrant {
                format: INBOX_FORMAT,
                account,
                device: certificate.device,
                inbox_key: inbox_key.verifying_key(),
                collection: oxisoft_drive_testkit::COLLECTION,
                issued_ms: 1,
            },
        );
        Self {
            rng,
            account,
            kem: Some(kem),
            certificate,
            inbox_key,
            grant,
            part: 100,
        }
    }

    /// The claimer's view: this phone trusted (or not) in the device list.
    fn authority(&mut self, trusted: bool) -> InboxAuthority {
        let devices = DeviceList {
            format: DEVICE_FORMAT,
            account: self.account,
            version: 1,
            devices: if trusted {
                vec![DeviceEntry {
                    device: self.certificate.device,
                    certificate: CertificateHash(hash::hash(b"cert")),
                }]
            } else {
                vec![]
            },
            revoked: vec![],
        };
        InboxAuthority {
            account: self.account,
            certificates: BTreeMap::from([(self.certificate.device, self.certificate.clone())]),
            devices,
            account_kem: BTreeMap::from([(
                0,
                AccountKemKey::generate(&mut ChaCha20Rng::from_seed([0xaa; 32])),
            )]),
            library: None,
        }
    }

    /// Seals `content` as a photo named `name` and leaves it complete in the inbox.
    fn upload(
        &mut self,
        world: &World,
        name: &str,
        content: &[u8],
        created_ms: u64,
    ) -> InboxListing {
        self.upload_tampered(world, name, content, created_ms, |_| {})
    }

    /// As [`Phone::upload`], but `tamper` edits the payload after the chunks are declared and
    /// before it is sealed: a buggy or hostile uploader whose payload disagrees with its chunks.
    #[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
    fn upload_tampered(
        &mut self,
        world: &World,
        name: &str,
        content: &[u8],
        created_ms: u64,
        tamper: impl FnOnce(&mut InboxPayload),
    ) -> InboxListing {
        let file_key = FileKey::generate(&mut self.rng);
        // The world's collection key is epoch 0.
        let chunk_keys = ChunkKeys::new(&file_key, 0);
        let mut payload = InboxPayload::new(
            &file_key,
            Name::new(name).unwrap(),
            InboxKind::Photo,
            content.len() as u64,
            1_790_000_000_000,
        );
        let mut chunks = Vec::new();
        for part in content.chunks(self.part) {
            let sealed = seal_chunk(
                &chunk_keys,
                &mut self.rng,
                world.collection.as_bytes(),
                part,
            )
            .unwrap();
            let id = ChunkId(sealed.id);
            payload.chunks.push(ChunkRef {
                id,
                len: u32::try_from(part.len()).unwrap(),
            });
            chunks.push((id, sealed.object));
        }
        tamper(&mut payload);
        let target = InboxTarget {
            account: self.account,
            collection: world.collection,
            device: self.certificate.device,
            kem_epoch: 0,
            chunk_epoch: 0,
        };
        let kem = self.kem.as_ref().unwrap();
        let item = InboxItem::seal(
            &target,
            &kem.public_key(),
            &payload,
            &mut self.rng,
            created_ms,
        )
        .unwrap();
        let listing = InboxListing {
            created_ms,
            item: Signed::sign(&self.inbox_key, &item),
            grant: self.grant.clone(),
        };
        world
            .server
            .inner()
            .put_inbox_item(world.collection, listing.clone(), chunks)
            .unwrap();
        listing
    }
}

#[expect(clippy::unwrap_used, reason = "test helper: fixed valid paths")]
fn path(text: &str) -> RelPath {
    RelPath::parse(text).unwrap()
}

#[test]
fn photos_are_claimed_once_and_reach_every_device() {
    let world = World::new(FsRules::default(), 1);
    let mut laptop = world.device(0).unwrap();
    let mut desktop = world.device(1).unwrap();
    let mut phone = Phone::new(3);
    let authority = phone.authority(true);
    let photo: Vec<u8> = (0..=255).cycle().take(450).collect();
    let first = phone.upload(&world, "IMG_1.jpg", &photo, 10);
    phone.upload(&world, "IMG_1.jpg", b"second photo, same name", 20);

    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.imported.len(), 2);
    assert_eq!(report.commits, 1);
    assert!(report.refused.is_empty() && report.already_claimed.is_empty());
    assert_eq!(world.server.inner().inbox_count(world.collection), 0);

    desktop.sync().unwrap();
    laptop.sync().unwrap();
    for device in [&laptop, &desktop] {
        let tree = device.tree();
        assert_eq!(tree.get(&path("IMG_1.jpg")), Some(&Some(photo.clone())));
        assert_eq!(
            tree.get(&path("IMG_1 (photo).jpg")),
            Some(&Some(b"second photo, same name".to_vec()))
        );
    }

    // The server replays the first item: it is recognised and only deleted.
    world
        .server
        .inner()
        .put_inbox_item(world.collection, first, vec![])
        .unwrap();
    let commits = world.server.inner().commits(world.collection).len();
    let report = block_on(desktop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.already_claimed.len(), 1);
    assert_eq!(report.imported, vec![]);
    assert_eq!(report.commits, 0);
    assert_eq!(
        world.server.inner().commits(world.collection).len(),
        commits
    );
    assert_eq!(world.server.inner().inbox_count(world.collection), 0);
}

#[test]
fn a_deleted_photo_is_not_resurrected_by_a_replay() {
    let world = World::new(FsRules::default(), 1);
    let mut laptop = world.device(0).unwrap();
    let mut phone = Phone::new(4);
    let authority = phone.authority(true);
    let listing = phone.upload(&world, "IMG_2.jpg", b"delete me", 10);
    block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    laptop.sync().unwrap();
    laptop.fs.remove(&path("IMG_2.jpg"));
    laptop.sync().unwrap();
    assert_eq!(laptop.tree().get(&path("IMG_2.jpg")), None);

    world
        .server
        .inner()
        .put_inbox_item(world.collection, listing, vec![])
        .unwrap();
    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.already_claimed.len(), 1);
    laptop.sync().unwrap();
    assert_eq!(laptop.tree().get(&path("IMG_2.jpg")), None);
}

#[test]
fn an_untrusted_phone_is_refused_and_its_photo_stays_in_the_inbox() {
    let world = World::new(FsRules::default(), 1);
    let mut laptop = world.device(0).unwrap();
    let mut phone = Phone::new(5);
    let authority = phone.authority(false);
    phone.upload(&world, "IMG_3.jpg", b"from a revoked phone", 10);
    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.refused.len(), 1);
    assert_eq!(report.imported, vec![]);
    assert_eq!(report.commits, 0);
    assert_eq!(world.server.inner().inbox_count(world.collection), 1);
}

#[test]
fn a_lost_delete_answer_or_failed_delete_is_finished_by_the_next_pass() {
    let world = World::new(FsRules::default(), 1);
    let mut laptop = world.device(0).unwrap();
    let mut phone = Phone::new(6);
    let authority = phone.authority(true);
    phone.upload(&world, "IMG_4.jpg", b"one", 10);
    world
        .server
        .fail_next(ServerOp::DeleteInboxItem, ServerFailure::Unavailable);
    assert!(block_on(laptop.engine.claim_inbox(&authority)).is_err());
    // The commit landed, the item is still listed: the next pass only deletes it.
    assert_eq!(world.server.inner().inbox_count(world.collection), 1);
    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.already_claimed.len(), 1);
    assert_eq!(report.commits, 0);
    assert_eq!(world.server.inner().inbox_count(world.collection), 0);
    laptop.sync().unwrap();
    assert_eq!(
        laptop.tree().get(&path("IMG_4.jpg")),
        Some(&Some(b"one".to_vec()))
    );
}

#[test]
fn an_item_of_an_older_epoch_is_rechunked_under_the_current_one() {
    // A rotation happened after the phone uploaded: devices write under epoch 1, the item's
    // chunks are sealed under epoch 0.
    let world = World::new(FsRules::default(), 1).with_epochs(2);
    let mut laptop = world.device(0).unwrap();
    let mut desktop = world.device(1).unwrap();
    let mut phone = Phone::new(7);
    let authority = phone.authority(true);
    let photo: Vec<u8> = (0..=255).cycle().take(3000).collect();
    let listing = phone.upload(&world, "IMG_5.jpg", &photo, 10);
    let old_chunks = listing.item.decode_unverified().unwrap().chunks;
    assert_eq!(
        world.server.inner().chunk_count(world.collection),
        old_chunks.len()
    );

    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.imported.len(), 1);
    assert_eq!(report.rechunked, vec![report.imported[0].0]);
    assert_eq!(report.commits, 1);
    assert_eq!(report.refused, vec![]);
    assert_eq!(world.server.inner().inbox_count(world.collection), 0);

    // The content was uploaded again under the new key: the server holds both copies.
    assert!(world.server.inner().chunk_count(world.collection) > old_chunks.len());

    desktop.sync().unwrap();
    assert_eq!(
        desktop.tree().get(&path("IMG_5.jpg")),
        Some(&Some(photo.clone()))
    );

    // A replay is still recognised: the node comes from the item's own epoch.
    world
        .server
        .inner()
        .put_inbox_item(world.collection, listing, vec![])
        .unwrap();
    let report = block_on(desktop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.already_claimed.len(), 1);
    assert_eq!(report.commits, 0);
}

#[test]
fn an_older_epoch_item_whose_content_disagrees_is_refused_and_kept() {
    let world = World::new(FsRules::default(), 1).with_epochs(2);
    let mut laptop = world.device(0).unwrap();
    let mut phone = Phone::new(8);
    let authority = phone.authority(true);
    let photo: Vec<u8> = (0..=255).cycle().take(1000).collect();
    let good = phone.upload(&world, "IMG_6.jpg", &photo, 10);
    // The payload claims one byte more than its chunks hold.
    let long = phone.upload_tampered(&world, "IMG_7.jpg", &photo, 20, |payload| {
        payload.size += 1;
    });
    // A declared chunk length that doesn't match the chunk (the total still adds up).
    let short = phone.upload_tampered(&world, "IMG_8.jpg", &photo, 30, |payload| {
        payload.chunks[0].len -= 1;
        payload.chunks[1].len += 1;
    });
    let id = |listing: &InboxListing| listing.item.decode_unverified().unwrap().item;
    let chunks_before = world.server.inner().chunk_count(world.collection);

    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.imported.len(), 1);
    assert_eq!(report.imported[0].0, id(&good));
    assert_eq!(report.rechunked, vec![id(&good)]);
    let mut refused = report.refused.clone();
    refused.sort();
    let mut expected = vec![id(&long), id(&short)];
    expected.sort();
    assert_eq!(refused, expected);
    assert_eq!(report.commits, 1);
    // The bad items stay for the user to look at; only the good one was re-uploaded.
    assert_eq!(world.server.inner().inbox_count(world.collection), 2);
    let good_chunks = good.item.decode_unverified().unwrap().chunks.len();
    assert!(world.server.inner().chunk_count(world.collection) <= chunks_before + good_chunks + 1);

    laptop.sync().unwrap();
    let tree = laptop.tree();
    assert_eq!(tree.get(&path("IMG_6.jpg")), Some(&Some(photo.clone())));
    assert_eq!(tree.get(&path("IMG_7.jpg")), None);
    assert_eq!(tree.get(&path("IMG_8.jpg")), None);

    // The next pass refuses them again and imports nothing.
    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.refused.len(), 2);
    assert_eq!(report.imported, vec![]);
    assert_eq!(report.commits, 0);
}

/// The phone's local record of an upload (what `InboxUploader::upload` returns).
#[expect(clippy::unwrap_used, reason = "test helper: a listing the test made")]
fn uploaded(listing: &InboxListing) -> Uploaded {
    let item = listing.item.decode_unverified().unwrap();
    Uploaded {
        item: item.item,
        chunk_epoch: item.chunk_epoch,
        chunks_sent: item.chunks.len(),
    }
}

#[test]
fn the_unlock_check_tells_claimed_waiting_and_dropped_uploads_apart() {
    let world = World::new(FsRules::default(), 1);
    let mut laptop = world.device(0).unwrap();
    let mut phone_engine = world.device(1).unwrap();
    let mut phone = Phone::new(9);
    let authority = phone.authority(true);
    let kept = uploaded(&phone.upload(&world, "IMG_10.jpg", b"kept", 10));
    let deleted = uploaded(&phone.upload(&world, "IMG_11.jpg", b"deleted later", 20));
    block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    laptop.sync().unwrap();
    laptop.fs.remove(&path("IMG_11.jpg"));
    laptop.sync().unwrap();

    // Uploaded after that claim: one waits, the server silently drops the other.
    let waiting = uploaded(&phone.upload(&world, "IMG_12.jpg", b"waiting", 30));
    let dropped = uploaded(&phone.upload(&world, "IMG_13.jpg", b"dropped", 40));
    block_on(
        world
            .server
            .inner()
            .delete_inbox_item(world.collection, dropped.item),
    )
    .unwrap();

    let uploads = [
        kept.clone(),
        deleted.clone(),
        waiting.clone(),
        dropped.clone(),
    ];
    let check = block_on(phone_engine.engine.check_uploads(&uploads)).unwrap();
    assert_eq!(
        check,
        UploadCheck {
            claimed: vec![kept.item, deleted.item],
            waiting: vec![waiting.item],
            missing: vec![dropped.item],
        }
    );

    // Once the waiting one is claimed, only the dropped one is left missing.
    block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    let check = block_on(phone_engine.engine.check_uploads(&uploads)).unwrap();
    assert_eq!(check.claimed, vec![kept.item, deleted.item, waiting.item]);
    assert_eq!(check.waiting, vec![]);
    assert_eq!(check.missing, vec![dropped.item]);
}

#[test]
fn more_items_than_one_page_are_all_listed_checked_and_claimed() {
    // One more item than the engine's page size (100): both the claim pass and the unlock
    // check must read the second page.
    let world = World::new(FsRules::default(), 1);
    let mut laptop = world.device(0).unwrap();
    let mut phone_engine = world.device(1).unwrap();
    let mut phone = Phone::new(10);
    let authority = phone.authority(true);
    let uploads: Vec<Uploaded> = (0..101_u64)
        .map(|n| {
            uploaded(&phone.upload(
                &world,
                &format!("IMG_{n}.jpg"),
                format!("photo {n}").as_bytes(),
                10 + n,
            ))
        })
        .collect();
    let check = block_on(phone_engine.engine.check_uploads(&uploads)).unwrap();
    assert_eq!(check.waiting.len(), 101);
    assert_eq!(check.missing, vec![]);

    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.imported.len(), 101);
    assert_eq!(report.refused, vec![]);
    assert_eq!(world.server.inner().inbox_count(world.collection), 0);
    let check = block_on(phone_engine.engine.check_uploads(&uploads)).unwrap();
    assert_eq!(check.claimed.len(), 101);
}

#[test]
fn a_current_epoch_item_whose_content_disagrees_is_refused_and_kept() {
    let world = World::new(FsRules::default(), 1);
    let mut laptop = world.device(0).unwrap();
    let mut phone = Phone::new(11);
    let authority = phone.authority(true);
    let good = phone.upload(&world, "IMG_20.jpg", b"a good photo", 10);
    let bad = phone.upload_tampered(&world, "IMG_21.jpg", b"a bad photo", 20, |payload| {
        payload.size += 1;
    });
    let id = |listing: &InboxListing| listing.item.decode_unverified().unwrap().item;
    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.imported.len(), 1);
    assert_eq!(report.imported[0].0, id(&good));
    assert_eq!(report.refused, vec![id(&bad)]);
    assert_eq!(world.server.inner().inbox_count(world.collection), 1);
}

#[test]
fn a_server_failure_while_claiming_fails_the_pass_instead_of_refusing() {
    // Current epoch (claim_item) and older epoch (re-chunk): an unavailable server is this
    // device's problem, never the item's, so the pass fails and the item is claimed later.
    for epochs in [1, 2] {
        let world = World::new(FsRules::default(), 1).with_epochs(epochs);
        let mut laptop = world.device(0).unwrap();
        let mut phone = Phone::new(12);
        let authority = phone.authority(true);
        phone.upload(&world, "IMG_22.jpg", b"claimed on the second try", 10);
        world
            .server
            .fail_next(ServerOp::GetChunk, ServerFailure::Unavailable);
        assert!(block_on(laptop.engine.claim_inbox(&authority)).is_err());
        assert_eq!(world.server.inner().inbox_count(world.collection), 1);
        let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
        assert_eq!(report.imported.len(), 1, "epochs {epochs}");
        assert_eq!(report.refused, vec![]);
    }
}

#[test]
fn a_lost_commit_race_reuses_the_rechunked_content() {
    // The same older-epoch claim twice, the second time losing one commit race: the retry
    // must reuse the re-chunked content (same epoch), not upload it again under a new key.
    let photo: Vec<u8> = (0..=255).cycle().take(3000).collect();
    let mut counts = Vec::new();
    for race in [false, true] {
        let world = World::new(FsRules::default(), 1).with_epochs(2);
        let mut laptop = world.device(0).unwrap();
        let mut phone = Phone::new(13);
        let authority = phone.authority(true);
        phone.upload(&world, "IMG_23.jpg", &photo, 10);
        if race {
            world
                .server
                .fail_next(ServerOp::Append, ServerFailure::Conflict);
        }
        let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
        assert_eq!(report.imported.len(), 1);
        assert_eq!(report.retries, usize::from(race));
        counts.push(world.server.inner().chunk_count(world.collection));
    }
    assert_eq!(counts[0], counts[1]);
}

#[test]
fn a_big_older_epoch_item_is_rechunked_in_two_upload_batches() {
    // 33 MiB of zeros under epoch 0: the re-chunk asks the server which chunks it lacks once
    // per 32 MiB (`UPLOAD_BATCH_BYTES`), so twice, and uploads the one repeated chunk once.
    let world = World::new(FsRules::default(), 1).with_epochs(2);
    let mut laptop = world.device(0).unwrap();
    let mut phone = Phone::new(14);
    phone.part = 1024 * 1024;
    let authority = phone.authority(true);
    phone.upload(&world, "IMG_24.jpg", &vec![0; 33 * 1024 * 1024], 10);
    let missing = world.server.calls(ServerOp::Missing);
    let puts = world.server.calls(ServerOp::PutChunk);
    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.rechunked.len(), 1);
    assert_eq!(world.server.calls(ServerOp::Missing) - missing, 2);
    assert_eq!(world.server.calls(ServerOp::PutChunk) - puts, 1);
}

#[test]
fn commits_before_a_lost_race_are_counted() {
    // 1001 photos need two commits (1000 records each at most). The second one loses a
    // race after the first landed: the retry commits the last photo, so the pass made two
    // commits, one of them in the lost attempt.
    let world = World::new(FsRules::default(), 1);
    let mut laptop = world.device(0).unwrap();
    let mut phone = Phone::new(15);
    let authority = phone.authority(true);
    for n in 0..1001_u64 {
        phone.upload(
            &world,
            &format!("IMG_{n}.jpg"),
            format!("photo {n}").as_bytes(),
            10 + n,
        );
    }
    world
        .server
        .fail_nth(ServerOp::Append, 1, ServerFailure::Conflict);
    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.retries, 1);
    assert_eq!(report.commits, 2, "{report:?}");
    assert_eq!(report.imported.len() + report.already_claimed.len(), 1001);
    assert_eq!(world.server.inner().inbox_count(world.collection), 0);
}
