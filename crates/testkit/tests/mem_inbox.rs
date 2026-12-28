//! The in-memory fakes of core's [`InboxClaimApi`] (DR-123): [`MemServer`] lists stored items
//! oldest first with paging and deletes each once; [`Flaky`] fails the inbox calls on demand,
//! and a lost delete answer still deletes.

use oxisoft_drive_core::{InboxClaimApi, ServerApi, ServerError};
use oxisoft_drive_crypto::keys::{AccountKemKey, DeviceIdentity, FileKey};
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::api::InboxListing;
use oxisoft_drive_proto::{
    AccountId, ChunkId, ChunkRef, CollectionId, DeviceId, INBOX_FORMAT, InboxGrant, InboxItem,
    InboxItemId, InboxKind, InboxPayload, InboxTarget, Name, Signed,
};
use oxisoft_drive_testkit::{Flaky, MemServer, ServerFailure, ServerOp};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

/// The output of a future that is ready at once (the fakes never wait).
#[expect(clippy::panic, reason = "a pending fake call is a test failure")]
fn now<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("a fake call is ready at once"),
    }
}

struct Uploader {
    rng: ChaCha20Rng,
    account: AccountId,
    collection: CollectionId,
    device: DeviceId,
    kem: AccountKemKey,
    inbox_key: SigningKey,
    grant: Signed<InboxGrant>,
}

impl Uploader {
    fn new() -> Self {
        let mut rng = ChaCha20Rng::from_seed([0x5c; 32]);
        let account = AccountId::random(&mut rng);
        let collection = CollectionId::random(&mut rng);
        let kem = AccountKemKey::generate(&mut rng);
        let identity = DeviceIdentity::generate(&mut rng);
        let device = DeviceId::from_key(&identity.verifying_key());
        let inbox_key = SigningKey::generate(&mut rng);
        let grant = Signed::sign(
            identity.signing_key(),
            &InboxGrant {
                format: INBOX_FORMAT,
                account,
                device,
                inbox_key: inbox_key.verifying_key(),
                collection,
                issued_ms: 1,
            },
        );
        Self {
            rng,
            account,
            collection,
            device,
            kem,
            inbox_key,
            grant,
        }
    }

    /// A complete item made at `created_ms`, with its one chunk object.
    #[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
    fn upload(&mut self, created_ms: u64) -> (InboxItemId, InboxListing, Vec<(ChunkId, Vec<u8>)>) {
        let mut payload = InboxPayload::new(
            &FileKey::generate(&mut self.rng),
            Name::new("IMG_0001.HEIC").unwrap(),
            InboxKind::Photo,
            4,
            1_790_000_000_000,
        );
        let id = ChunkId(oxisoft_drive_crypto::hash::hash(&created_ms.to_be_bytes()));
        payload.chunks = vec![ChunkRef { id, len: 4 }];
        let target = InboxTarget {
            account: self.account,
            collection: self.collection,
            device: self.device,
            kem_epoch: 0,
            chunk_epoch: 1,
        };
        let item = InboxItem::seal(
            &target,
            &self.kem.public_key(),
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
        (
            item.item,
            listing,
            vec![(id, created_ms.to_le_bytes().to_vec())],
        )
    }
}

#[expect(
    clippy::unwrap_used,
    reason = "test helper: the fakes list valid items"
)]
fn ids(
    server: &impl InboxClaimApi,
    collection: CollectionId,
    after: Option<(u64, InboxItemId)>,
    limit: u32,
) -> Vec<(u64, InboxItemId)> {
    now(server.inbox_items(collection, after, limit))
        .unwrap()
        .items
        .iter()
        .map(|listing| {
            (
                listing.created_ms,
                listing.item.decode_unverified().unwrap().item,
            )
        })
        .collect()
}

#[test]
fn mem_server_lists_oldest_first_pages_and_deletes_once() {
    let server = MemServer::new();
    let mut uploader = Uploader::new();
    let collection = uploader.collection;
    let mut made = Vec::new();
    for created_ms in [30, 10, 20] {
        let (item, listing, chunks) = uploader.upload(created_ms);
        server
            .put_inbox_item(collection, listing, chunks.clone())
            .unwrap();
        // The chunks are stored like any other, so the claimer can download them.
        assert_eq!(
            now(server.get_chunk(collection, chunks[0].0)).unwrap(),
            chunks[0].1
        );
        made.push((created_ms, item));
    }
    made.sort();
    assert_eq!(server.inbox_count(collection), 3);
    assert_eq!(ids(&server, collection, None, 50), made);
    assert_eq!(ids(&server, collection, None, 2), made[..2]);
    assert_eq!(ids(&server, collection, Some(made[1]), 50), made[2..]);
    assert_eq!(ids(&server, collection, Some(made[2]), 50), Vec::new());
    assert_eq!(
        ids(&server, CollectionId::from_bytes([9; 16]), None, 50),
        Vec::new()
    );

    assert_eq!(now(server.delete_inbox_item(collection, made[0].1)), Ok(()));
    assert_eq!(
        now(server.delete_inbox_item(collection, made[0].1)),
        Err(ServerError::NotFound)
    );
    assert_eq!(ids(&server, collection, None, 50), made[1..]);
    assert_eq!(server.inbox_count(collection), 2);
}

#[test]
fn flaky_fails_inbox_calls_and_a_lost_delete_answer_still_deletes() {
    let server = Flaky::new(MemServer::new());
    let mut uploader = Uploader::new();
    let collection = uploader.collection;
    let (item, listing, chunks) = uploader.upload(5);
    server
        .inner()
        .put_inbox_item(collection, listing, chunks)
        .unwrap();

    server.fail_next(ServerOp::InboxItems, ServerFailure::Unavailable);
    assert!(matches!(
        now(server.inbox_items(collection, None, 50)),
        Err(ServerError::Unavailable(_))
    ));
    assert_eq!(ids(&server, collection, None, 50), vec![(5, item)]);
    assert_eq!(server.calls(ServerOp::InboxItems), 2);

    server.fail_next(ServerOp::DeleteInboxItem, ServerFailure::Unavailable);
    assert!(now(server.delete_inbox_item(collection, item)).is_err());
    assert_eq!(server.inner().inbox_count(collection), 1);

    server.fail_next(ServerOp::DeleteInboxItem, ServerFailure::LostResponse);
    assert!(now(server.delete_inbox_item(collection, item)).is_err());
    assert_eq!(server.inner().inbox_count(collection), 0);
    // The retry after the lost answer finds it gone: the claimer treats that as done.
    assert_eq!(
        now(server.delete_inbox_item(collection, item)),
        Err(ServerError::NotFound)
    );
    assert_eq!(server.calls(ServerOp::DeleteInboxItem), 3);
}
