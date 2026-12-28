use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use oxisoft_drive_chunking::{ChunkKeys, ChunkParams, open_chunk};
use oxisoft_drive_crypto::keys::AccountKemKey;
use oxisoft_drive_crypto::sign::{SigningKey, VerifyingKey};
use oxisoft_drive_proto::api::Limits;
use oxisoft_drive_proto::{
    AccountId, ChunkId, CollectionId, DeviceId, InboxItem, InboxItemId, InboxKind, InboxTarget,
    Name, Signed,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::{InboxUploader, Photo};
use crate::error::EngineError;
use crate::traits::{InboxUploadApi, ServerError};

/// Polls a future that never waits (the fake server answers at once).
fn ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the fake server never waits"),
    }
}

/// An inbox that keeps what it is sent and checks the declared chunks like the server does.
#[derive(Default)]
struct FakeInbox {
    items: Mutex<Vec<Signed<InboxItem>>>,
    chunks: Mutex<BTreeMap<[u8; 32], Vec<u8>>>,
    puts: Mutex<Vec<ChunkId>>,
    refuse_create: bool,
    never_complete: bool,
}

impl FakeInbox {
    fn item(&self) -> InboxItem {
        let items = self.items.lock().unwrap();
        assert_eq!(items.len(), 1);
        items[0].decode_unverified().unwrap()
    }
}

impl FakeInbox {
    fn create(&self, item: &Signed<InboxItem>) -> Result<(), ServerError> {
        if self.refuse_create {
            return Err(ServerError::Rejected("quota".into()));
        }
        self.items.lock().unwrap().push(item.clone());
        Ok(())
    }

    fn put(&self, item: InboxItemId, chunk: ChunkId, object: Vec<u8>) -> Result<bool, ServerError> {
        let items = self.items.lock().unwrap();
        let declared = items
            .iter()
            .map(|signed| signed.decode_unverified().unwrap())
            .find(|found| found.item == item)
            .ok_or(ServerError::NotFound)?;
        if !declared.chunks.contains(&chunk) {
            return Err(ServerError::Rejected("not declared".into()));
        }
        self.puts.lock().unwrap().push(chunk);
        let mut chunks = self.chunks.lock().unwrap();
        chunks.insert(*chunk.0.as_bytes(), object);
        let complete = declared
            .chunks
            .iter()
            .all(|id| chunks.contains_key(id.0.as_bytes()));
        Ok(complete && !self.never_complete)
    }
}

impl InboxUploadApi for FakeInbox {
    fn create_inbox_item(
        &self,
        item: &Signed<InboxItem>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        std::future::ready(self.create(item))
    }

    fn put_inbox_chunk(
        &self,
        item: InboxItemId,
        chunk: ChunkId,
        object: Vec<u8>,
    ) -> impl Future<Output = Result<bool, ServerError>> + Send {
        std::future::ready(self.put(item, chunk, object))
    }

    fn inbox_quota(&self) -> impl Future<Output = Result<u64, ServerError>> + Send {
        std::future::ready(Ok(u64::MAX))
    }
}

const COLLECTION: CollectionId = CollectionId::from_bytes([7; 16]);

struct Setup {
    uploader: InboxUploader,
    inbox_key: VerifyingKey,
    kem: AccountKemKey,
    rng: ChaCha20Rng,
}

fn setup() -> Setup {
    let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
    let kem = AccountKemKey::generate(&mut rng);
    let inbox_key = SigningKey::generate(&mut rng);
    let verifying = inbox_key.verifying_key();
    let target = InboxTarget {
        account: AccountId::from_bytes([1; 16]),
        collection: COLLECTION,
        device: DeviceId::from_bytes([2; 16]),
        kem_epoch: 3,
        chunk_epoch: 4,
    };
    let params = ChunkParams::new(64, 256, 1024).unwrap();
    Setup {
        uploader: InboxUploader::new(target, kem.public_key(), inbox_key, params),
        inbox_key: verifying,
        kem,
        rng,
    }
}

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

/// Pseudo-random bytes (so the chunker cuts in several places).
fn noise(len: usize, seed: u8) -> Vec<u8> {
    let mut state = u32::from(seed) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect()
}

#[test]
fn an_uploaded_photo_opens_only_with_the_account_key() {
    let Setup {
        uploader,
        inbox_key,
        kem,
        mut rng,
    } = setup();
    let inbox = FakeInbox::default();
    let content = noise(5000, 9);
    let photo_name = name("IMG_1.heic");
    let uploaded = ready(uploader.upload(
        &inbox,
        &mut rng,
        Photo {
            name: &photo_name,
            kind: InboxKind::Photo,
            mtime_ms: 1_700_000_000_000,
            taken_ms: Some(1_699_999_999_000),
            content: &content,
        },
        42,
    ))
    .unwrap();

    let signed = inbox.items.lock().unwrap()[0].clone();
    let item = signed.verify(&inbox_key).unwrap();
    assert_eq!(item.item, uploaded.item);
    assert_eq!(item.target(), uploader.target());
    assert_eq!(item.created_ms, 42);
    let payload = item.open(kem.secret_key()).unwrap();
    assert_eq!(payload.name, photo_name);
    assert_eq!(payload.kind, InboxKind::Photo);
    assert_eq!(payload.size, 5000);
    assert_eq!(payload.mtime_ms, 1_700_000_000_000);
    assert_eq!(payload.taken_ms, Some(1_699_999_999_000));
    assert!(payload.chunks.len() > 2, "several chunks: {payload:?}");
    assert_eq!(
        item.chunks,
        payload.chunk_ids(),
        "header declares the chunks"
    );
    assert_eq!(uploaded.chunks_sent, payload.chunks.len());

    // The chunks open under the payload's file key at the target's chunk epoch.
    let keys = ChunkKeys::new(&payload.file_key(), 4);
    let chunks = inbox.chunks.lock().unwrap();
    let mut joined = Vec::new();
    for chunk in &payload.chunks {
        let object = &chunks[chunk.id.0.as_bytes()];
        let plain = open_chunk(&keys, COLLECTION.as_bytes(), &chunk.id.0, object).unwrap();
        assert_eq!(plain.len(), chunk.len as usize);
        joined.extend_from_slice(&plain);
    }
    assert_eq!(joined, content);

    // Another account key opens nothing.
    let other = AccountKemKey::generate(&mut ChaCha20Rng::from_seed([0x44; 32]));
    assert!(item.open(other.secret_key()).is_err());
}

#[test]
fn a_repeated_chunk_is_sent_once() {
    let Setup {
        uploader, mut rng, ..
    } = setup();
    let inbox = FakeInbox::default();
    // The same block four times: content-defined cuts repeat, so chunk IDs do.
    let block = noise(1500, 5);
    let content: Vec<u8> = block.iter().copied().cycle().take(6000).collect();
    let photo_name = name("burst.jpg");
    let uploaded = ready(uploader.upload(
        &inbox,
        &mut rng,
        Photo {
            name: &photo_name,
            kind: InboxKind::Photo,
            mtime_ms: 0,
            taken_ms: None,
            content: &content,
        },
        1,
    ))
    .unwrap();
    let item = inbox.item();
    let distinct: std::collections::BTreeSet<_> =
        item.chunks.iter().map(|id| *id.0.as_bytes()).collect();
    assert!(distinct.len() < item.chunks.len(), "content repeats");
    assert_eq!(uploaded.chunks_sent, distinct.len());
    assert_eq!(inbox.puts.lock().unwrap().len(), distinct.len());
}

#[test]
fn the_same_photo_twice_shares_nothing() {
    let Setup {
        uploader, mut rng, ..
    } = setup();
    let inbox = FakeInbox::default();
    let content = noise(3000, 1);
    let photo_name = name("same.jpg");
    let photo = Photo {
        name: &photo_name,
        kind: InboxKind::Photo,
        mtime_ms: 0,
        taken_ms: None,
        content: &content,
    };
    let first = ready(uploader.upload(&inbox, &mut rng, photo, 1)).unwrap();
    let second = ready(uploader.upload(&inbox, &mut rng, photo, 2)).unwrap();
    assert_ne!(first.item, second.item);
    let items = inbox.items.lock().unwrap();
    let a: InboxItem = items[0].decode_unverified().unwrap();
    let b: InboxItem = items[1].decode_unverified().unwrap();
    // A fresh file key per upload: the server can't link two uploads by chunk IDs.
    assert!(a.chunks.iter().all(|id| !b.chunks.contains(id)));
}

#[test]
fn an_empty_photo_is_refused_before_the_server_is_asked() {
    let Setup {
        uploader, mut rng, ..
    } = setup();
    let inbox = FakeInbox::default();
    let photo_name = name("empty.jpg");
    let result = ready(uploader.upload(
        &inbox,
        &mut rng,
        Photo {
            name: &photo_name,
            kind: InboxKind::Photo,
            mtime_ms: 0,
            taken_ms: None,
            content: b"",
        },
        1,
    ));
    assert!(matches!(result, Err(EngineError::EmptyPhoto)), "{result:?}");
    assert!(inbox.items.lock().unwrap().is_empty());
}

#[test]
fn a_refused_item_sends_no_chunk() {
    let Setup {
        uploader, mut rng, ..
    } = setup();
    let inbox = FakeInbox {
        refuse_create: true,
        ..FakeInbox::default()
    };
    let content = noise(2000, 3);
    let photo_name = name("full.jpg");
    let result = ready(uploader.upload(
        &inbox,
        &mut rng,
        Photo {
            name: &photo_name,
            kind: InboxKind::Video,
            mtime_ms: 0,
            taken_ms: None,
            content: &content,
        },
        1,
    ));
    assert!(
        matches!(result, Err(EngineError::Server(ServerError::Rejected(_)))),
        "{result:?}"
    );
    assert!(inbox.puts.lock().unwrap().is_empty());
}

#[test]
fn an_item_the_server_never_completes_is_an_error() {
    let Setup {
        uploader, mut rng, ..
    } = setup();
    let inbox = FakeInbox {
        never_complete: true,
        ..FakeInbox::default()
    };
    let content = noise(2000, 4);
    let photo_name = name("lost.jpg");
    let result = ready(uploader.upload(
        &inbox,
        &mut rng,
        Photo {
            name: &photo_name,
            kind: InboxKind::LivePhotoPart,
            mtime_ms: 0,
            taken_ms: None,
            content: &content,
        },
        1,
    ));
    assert!(
        matches!(result, Err(EngineError::Server(ServerError::Rejected(_)))),
        "{result:?}"
    );
    // Every chunk was still sent once.
    let item = inbox.item();
    assert_eq!(inbox.puts.lock().unwrap().len(), item.chunks.len());
}

#[test]
fn a_video_past_the_batch_limit_is_refused_before_anything_is_sent() {
    let Setup { uploader, rng, .. } = setup();
    let content = noise(5000, 9);
    let photo_name = name("long.mov");
    let photo = Photo {
        name: &photo_name,
        kind: InboxKind::Video,
        mtime_ms: 0,
        taken_ms: None,
        content: &content,
    };
    // How many chunks this content makes, measured without a limit. The cuts depend on the
    // fresh file key, so every upload below starts from the same RNG state.
    let measure = FakeInbox::default();
    ready(uploader.upload(&measure, &mut rng.clone(), photo, 1)).unwrap();
    let chunks = measure.item().chunks.len();
    assert!(chunks > 2, "several chunks");
    let limits = |max_batch: usize| Limits {
        max_object: 16 * 1024 * 1024,
        max_commit: 4 * 1024 * 1024,
        max_batch: u32::try_from(max_batch).unwrap(),
    };

    // One over the limit: refused, the server never hears of it.
    let over = uploader.with_limits(limits(chunks - 1));
    let inbox = FakeInbox::default();
    let result = ready(over.upload(&inbox, &mut rng.clone(), photo, 2));
    assert!(
        matches!(
            result,
            Err(EngineError::PhotoTooLarge { chunks: c, max }) if c == chunks && max == chunks - 1
        ),
        "{result:?}"
    );
    assert!(inbox.items.lock().unwrap().is_empty());
    assert!(inbox.puts.lock().unwrap().is_empty());

    // Exactly at the limit: uploaded.
    let at = over.with_limits(limits(chunks));
    let inbox = FakeInbox::default();
    let uploaded = ready(at.upload(&inbox, &mut rng.clone(), photo, 3)).unwrap();
    assert_eq!(inbox.item().chunks.len(), chunks);
    assert!(uploaded.chunks_sent > 0);
}
