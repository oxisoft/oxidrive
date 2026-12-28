//! The photo inbox end to end on the real service (DR-123): a locked phone grants itself an
//! inbox key, signs in with it and uploads a sealed photo through the inbox calls only; a
//! laptop's claim pass verifies the item against the certificates and device list the server
//! hands out, commits it with the inbox-held chunks (no re-upload) and deletes it; another
//! device downloads the photo; a replay of the deleted item imports nothing.

use std::collections::BTreeMap;

use oxisoft_drive_chunking::{ChunkKeys, seal_chunk};
use oxisoft_drive_core::{FsRules, InboxAuthority, RelPath};
use oxisoft_drive_crypto::keys::{AccountKemKey, FileKey};
use oxisoft_drive_crypto::sign::{SignContext, SigningKey};
use oxisoft_drive_proto::{
    ChunkId, ChunkRef, DeviceId, INBOX_FORMAT, InboxGrant, InboxItem, InboxKind, InboxPayload,
    InboxTarget, Name, Signed, auth_message,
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

/// Uploads `content` as photo `name` the way a locked phone does: inbox session only.
#[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
fn phone_upload(
    server: &ServiceServer<SqliteStore>,
    rng: &mut ChaCha20Rng,
    inbox_key: &SigningKey,
    kem: &AccountKemKey,
    name: &str,
    content: &[u8],
) -> (Signed<InboxItem>, Vec<(ChunkId, Vec<u8>)>) {
    let service = server.service();
    let phone = DeviceId::from_key(
        &World::<oxisoft_drive_testkit::MemServer>::signing_key(PHONE).verifying_key(),
    );
    let origin = "https://drive.example.com";
    let challenge = server.run(service.challenge(phone)).unwrap();
    let answer = inbox_key.sign(
        SignContext::InboxAuth,
        &auth_message(origin, &challenge.nonce, phone),
    );
    let session = server
        .run(service.inbox_sign_in(phone, &challenge.nonce, &answer, origin))
        .unwrap();
    let caller = server
        .run(service.authenticate_inbox(&session.token))
        .unwrap();

    let file_key = FileKey::generate(rng);
    let chunk_keys = ChunkKeys::new(&file_key, 0);
    let mut payload = InboxPayload::new(
        &file_key,
        Name::new(name).unwrap(),
        InboxKind::Photo,
        content.len() as u64,
        1_790_000_000_000,
    );
    let mut chunks = Vec::new();
    for part in content.chunks(100) {
        let sealed = seal_chunk(&chunk_keys, rng, COLLECTION.as_bytes(), part).unwrap();
        let id = ChunkId(sealed.id);
        payload.chunks.push(ChunkRef {
            id,
            len: u32::try_from(part.len()).unwrap(),
        });
        chunks.push((id, sealed.object));
    }
    let target = InboxTarget {
        account: ACCOUNT,
        collection: COLLECTION,
        device: phone,
        kem_epoch: 0,
        chunk_epoch: 0,
    };
    let item = InboxItem::seal(&target, &kem.public_key(), &payload, rng, now_ms()).unwrap();
    let signed = Signed::sign(inbox_key, &item);
    let id = server
        .run(service.create_inbox_item(caller, &signed))
        .unwrap();
    let last = chunks.len() - 1;
    for (number, (chunk, object)) in chunks.iter().enumerate() {
        let complete = server
            .run(service.put_inbox_chunk(caller, id, *chunk, object))
            .unwrap();
        assert_eq!(
            complete,
            number == last,
            "complete only after the last chunk"
        );
    }
    (signed, chunks)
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
    let inbox_key = SigningKey::generate(&mut rng);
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
    let photo: Vec<u8> = (0..=255).cycle().take(450).collect();
    let first = phone_upload(server, &mut rng, &inbox_key, &kem, "IMG_7.jpg", &photo);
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
    let challenge = server.run(service.challenge(phone)).unwrap();
    let answer = inbox_key.sign(
        SignContext::InboxAuth,
        &auth_message("https://drive.example.com", &challenge.nonce, phone),
    );
    let session = server
        .run(service.inbox_sign_in(
            phone,
            &challenge.nonce,
            &answer,
            "https://drive.example.com",
        ))
        .unwrap();
    let caller = server
        .run(service.authenticate_inbox(&session.token))
        .unwrap();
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
