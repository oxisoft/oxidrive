//! The photo inbox end to end on the real service (DR-123): a locked phone grants itself an
//! inbox key, signs in with it and uploads a sealed photo through the inbox calls only; a
//! laptop's claim pass verifies the item against the certificates and device list the server
//! hands out, commits it with the inbox-held chunks (no re-upload) and deletes it; another
//! device downloads the photo; a replay of the deleted item imports nothing.

use std::collections::BTreeMap;
use std::sync::Mutex;

use oxisoft_drive_chunking::ChunkParams;
use oxisoft_drive_core::{
    FsRules, InboxAuthority, InboxUploadApi, InboxUploader, Photo, RelPath, ServerError,
};
use oxisoft_drive_crypto::keys::AccountKemKey;
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::{
    ChunkId, DeviceId, INBOX_FORMAT, InboxGrant, InboxItem, InboxItemId, InboxKind, InboxTarget,
    Name, Signed,
};
use oxisoft_drive_server::Caller;
use oxisoft_drive_server_sqlite::SqliteStore;
use oxisoft_drive_testkit::{ACCOUNT, COLLECTION, ServiceServer, World, block_on};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

/// The phone is device 2 of the world: trusted, so its certificate is on the server.
const PHONE: usize = 2;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The phone's inbox key (signing keys don't clone; the uploader takes its own copy).
fn phone_inbox_key() -> SigningKey {
    SigningKey::generate(&mut ChaCha20Rng::from_seed([0x1b; 32]))
}

/// What the phone sent, kept so the test can replay it.
#[derive(Default)]
struct Sent {
    items: Vec<Signed<InboxItem>>,
    chunks: Vec<(ChunkId, Vec<u8>)>,
}

/// The phone's inbox session, recording what goes through it.
struct Recording<'a, A> {
    inner: &'a A,
    sent: Mutex<Sent>,
}

#[expect(
    clippy::unwrap_used,
    reason = "test fake: a poisoned lock is a failed test"
)]
impl<A: InboxUploadApi> InboxUploadApi for Recording<'_, A> {
    async fn create_inbox_item(&self, item: &Signed<InboxItem>) -> Result<(), ServerError> {
        self.sent.lock().unwrap().items.push(item.clone());
        self.inner.create_inbox_item(item).await
    }

    async fn put_inbox_chunk(
        &self,
        item: InboxItemId,
        chunk: ChunkId,
        object: Vec<u8>,
    ) -> Result<bool, ServerError> {
        self.sent
            .lock()
            .unwrap()
            .chunks
            .push((chunk, object.clone()));
        self.inner.put_inbox_chunk(item, chunk, object).await
    }

    async fn inbox_quota(&self) -> Result<u64, ServerError> {
        self.inner.inbox_quota().await
    }
}

/// Uploads `content` as photo `name` the way a locked phone does: core's [`InboxUploader`]
/// over an inbox session only. Returns the signed item and the sealed chunks it sent.
#[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
fn phone_upload(
    server: &ServiceServer<SqliteStore>,
    rng: &mut ChaCha20Rng,
    inbox_key: &SigningKey,
    kem: &AccountKemKey,
    name: &str,
    content: &[u8],
) -> (Signed<InboxItem>, Vec<(ChunkId, Vec<u8>)>) {
    let phone = DeviceId::from_key(
        &World::<oxisoft_drive_testkit::MemServer>::signing_key(PHONE).verifying_key(),
    );
    let inbox = server.inbox_session(phone, inbox_key).unwrap();
    assert!(block_on(inbox.inbox_quota()).unwrap() > 0);
    let recording = Recording {
        inner: &inbox,
        sent: Mutex::default(),
    };
    let target = InboxTarget {
        account: ACCOUNT,
        collection: COLLECTION,
        device: phone,
        kem_epoch: 0,
        chunk_epoch: 0,
    };
    let uploader = InboxUploader::new(
        target,
        kem.public_key(),
        phone_inbox_key(),
        ChunkParams::new(64, 256, 1024).unwrap(),
    );
    let name = Name::new(name).unwrap();
    let photo = Photo {
        name: &name,
        kind: InboxKind::Photo,
        mtime_ms: 1_790_000_000_000,
        taken_ms: None,
        content,
    };
    let result = block_on(uploader.upload(&recording, rng, photo, now_ms())).unwrap();
    let sent = recording.sent.into_inner().unwrap();
    assert_eq!(sent.items.len(), 1);
    assert_eq!(result.chunks_sent, sent.chunks.len());
    let item = sent.items.into_iter().next().unwrap();
    assert_eq!(item.decode_unverified().unwrap().item, result.item);
    (item, sent.chunks)
}

#[expect(clippy::unwrap_used, reason = "test: fixed valid inputs")]
fn path(text: &str) -> RelPath {
    RelPath::parse(text).unwrap()
}

#[test]
#[expect(clippy::too_many_lines, reason = "one story, step by step")]
fn a_locked_phones_photo_reaches_every_device_through_the_real_service() {
    let world = World::with_server(
        FsRules::default(),
        PHONE,
        ServiceServer::sqlite(PHONE).unwrap(),
    );
    let server = world.server.inner();
    let mut rng = ChaCha20Rng::from_seed([0x51; 32]);
    let kem = AccountKemKey::generate(&mut ChaCha20Rng::from_seed([0xaa; 32]));

    // The phone, unlocked once, hands in its inbox grant with a full session.
    let phone_key = World::<oxisoft_drive_testkit::MemServer>::signing_key(PHONE);
    let phone = DeviceId::from_key(&phone_key.verifying_key());
    let inbox_key = phone_inbox_key();
    let grant = InboxGrant {
        format: INBOX_FORMAT,
        account: ACCOUNT,
        device: phone,
        inbox_key: inbox_key.verifying_key(),
        collection: COLLECTION,
        issued_ms: 1,
    };
    server
        .run(server.service().put_inbox_grant(
            Caller {
                account: ACCOUNT,
                device: phone,
            },
            &Signed::sign(&phone_key, &grant),
        ))
        .unwrap();

    // Locked: two photos, one name.
    let photo: Vec<u8> = (0..4000_u32)
        .map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes()[2])
        .collect();
    let first = phone_upload(server, &mut rng, &inbox_key, &kem, "IMG_7.jpg", &photo);
    assert!(first.1.len() > 1, "the photo is sent in several chunks");
    phone_upload(
        server,
        &mut rng,
        &inbox_key,
        &kem,
        "IMG_7.jpg",
        b"the second one",
    );

    // The laptop's authority comes from what the server hands out.
    let devices = server.run(server.service().devices(ACCOUNT)).unwrap();
    let authority = InboxAuthority {
        account: ACCOUNT,
        certificates: devices
            .certificates
            .iter()
            .map(|signed| {
                let certificate = signed.decode_unverified().unwrap();
                (certificate.device, certificate)
            })
            .collect(),
        devices: devices.list.decode_unverified().unwrap(),
        account_kem: BTreeMap::from([(0, kem)]),
        library: None,
    };
    let mut laptop = world.device(0).unwrap();
    let mut desktop = world.device(1).unwrap();
    let report = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert_eq!(report.imported.len(), 2, "{report:?}");
    assert_eq!(report.commits, 1);
    assert!(report.refused.is_empty() && report.epoch_moved.is_empty());
    let left = server.run(server.service().inbox_items(
        Caller {
            account: ACCOUNT,
            device: phone,
        },
        COLLECTION,
        None,
        50,
    ));
    assert_eq!(left.unwrap().len(), 0, "claimed items are deleted");

    desktop.sync().unwrap();
    laptop.sync().unwrap();
    for device in [&laptop, &desktop] {
        let tree = device.tree();
        assert_eq!(tree.get(&path("IMG_7.jpg")), Some(&Some(photo.clone())));
        assert_eq!(
            tree.get(&path("IMG_7 (photo).jpg")),
            Some(&Some(b"the second one".to_vec()))
        );
    }

    // The first item comes back complete after its delete (a replaying server, or the phone
    // re-sending it): the next pass recognises it by its node, imports nothing and deletes it.
    let service = server.service();
    let caller = server.inbox_session(phone, &inbox_key).unwrap().caller();
    let (first, first_chunks) = first;
    let replayed = server
        .run(service.create_inbox_item(caller, &first))
        .unwrap();
    // The collection holds every chunk already, so the first one completes the item.
    let (chunk, object) = &first_chunks[0];
    assert!(
        server
            .run(service.put_inbox_chunk(caller, replayed, *chunk, object))
            .unwrap()
    );
    let again = block_on(laptop.engine.claim_inbox(&authority)).unwrap();
    assert!(again.imported.is_empty(), "{again:?}");
    assert_eq!(again.already_claimed, vec![replayed]);
    assert_eq!(again.commits, 0);
    let left = server.run(service.inbox_items(
        Caller {
            account: ACCOUNT,
            device: phone,
        },
        COLLECTION,
        None,
        50,
    ));
    assert_eq!(left.unwrap().len(), 0, "the replayed item is deleted");
    laptop.sync().unwrap();
    assert_eq!(laptop.tree().len(), 2, "still two photos");
}
