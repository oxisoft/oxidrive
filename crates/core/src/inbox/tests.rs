use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use oxisoft_drive_chunking::{ChunkKeys, seal_chunk};
use oxisoft_drive_crypto::keys::{AccountKemKey, CollectionKey, FileKey};
use oxisoft_drive_proto::api::{AppendResult, Commits, Head, Missing};
use oxisoft_drive_proto::{
    ChunkId, ChunkRef, Commit, DeviceId, InboxKind, InboxTarget, LeaseId, RecordKey, Seq,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::*;
use crate::model::RemoteNode;
use crate::remote::RemoteEntry;
use crate::traits::ServerError;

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

/// A claim reads chunks only; anything else is refused.
fn not_a_read() -> ServerError {
    ServerError::Rejected("a claim reads chunks only".into())
}

#[derive(Default)]
struct Chunks(Mutex<BTreeMap<[u8; 32], Vec<u8>>>);

impl ServerApi for Chunks {
    fn head(
        &self,
        _: CollectionId,
    ) -> impl Future<Output = Result<Option<Head>, ServerError>> + Send {
        std::future::ready(Err(not_a_read()))
    }
    fn commits_after(
        &self,
        _: CollectionId,
        _: Seq,
        _: u32,
    ) -> impl Future<Output = Result<Commits, ServerError>> + Send {
        std::future::ready(Err(not_a_read()))
    }
    fn append(
        &self,
        _: CollectionId,
        _: Option<Head>,
        _: Commit,
    ) -> impl Future<Output = Result<AppendResult, ServerError>> + Send {
        std::future::ready(Err(not_a_read()))
    }
    fn missing(
        &self,
        _: CollectionId,
        _: Vec<ChunkId>,
    ) -> impl Future<Output = Result<Missing, ServerError>> + Send {
        std::future::ready(Err(not_a_read()))
    }
    fn put_chunk(
        &self,
        _: CollectionId,
        _: LeaseId,
        _: ChunkId,
        _: Vec<u8>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        std::future::ready(Err(not_a_read()))
    }
    fn get_chunk(
        &self,
        _: CollectionId,
        id: ChunkId,
    ) -> impl Future<Output = Result<Vec<u8>, ServerError>> + Send {
        std::future::ready(
            self.0
                .lock()
                .unwrap()
                .get(id.0.as_bytes())
                .cloned()
                .ok_or_else(|| ServerError::Rejected("no such chunk".into())),
        )
    }
}

struct World {
    collection: CollectionId,
    keys: CollectionKeys,
    kem: BTreeMap<u32, AccountKemKey>,
    kem_public: oxisoft_drive_crypto::kem::KemPublicKey,
    server: Chunks,
    rng: ChaCha20Rng,
}

fn world(seed: u8) -> World {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let collection = CollectionId::random(&mut rng);
    let keys = CollectionKeys::new(epoch_one(seed));
    let account = AccountKemKey::generate(&mut rng);
    let kem_public = account.public_key();
    let kem = BTreeMap::from([(0, account)]);
    World {
        collection,
        keys,
        kem,
        kem_public,
        server: Chunks::default(),
        rng,
    }
}

/// The epoch 1 collection key of world `seed`, made again on demand (keys aren't `Clone`).
fn epoch_one(seed: u8) -> CollectionKey {
    CollectionKey::generate(&mut ChaCha20Rng::from_seed([seed ^ 0x55; 32]), 1)
}

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

fn version() -> Version {
    Version {
        device: DeviceId::from_bytes([7; 16]),
        counter: 1,
    }
}

impl World {
    /// Uploads `parts` as the content chunks of a new photo under `epoch` and seals an item.
    fn upload(&mut self, parts: &[&[u8]], epoch: u32) -> (InboxItem, FileKey) {
        let file_key = FileKey::generate(&mut self.rng);
        let chunk_keys = ChunkKeys::new(&file_key, epoch);
        let mut payload = InboxPayload::new(
            &file_key,
            name("IMG_1.jpg"),
            InboxKind::Photo,
            parts.iter().map(|part| part.len() as u64).sum(),
            11,
        );
        for part in parts {
            let sealed =
                seal_chunk(&chunk_keys, &mut self.rng, self.collection.as_bytes(), part).unwrap();
            let id = ChunkId(sealed.id);
            self.server
                .0
                .lock()
                .unwrap()
                .insert(*id.0.as_bytes(), sealed.object);
            payload.chunks.push(ChunkRef {
                id,
                len: u32::try_from(part.len()).unwrap(),
            });
        }
        let item = self.seal(&payload, epoch);
        (item, file_key)
    }

    fn seal(&mut self, payload: &InboxPayload, epoch: u32) -> InboxItem {
        let target = InboxTarget {
            account: AccountId::from_bytes([1; 16]),
            collection: self.collection,
            device: DeviceId::from_bytes([2; 16]),
            kem_epoch: 0,
            chunk_epoch: epoch,
        };
        InboxItem::seal(&target, &self.kem_public, payload, &mut self.rng, 5).unwrap()
    }

    fn claim(
        &self,
        remote: &RemoteState,
        item: &InboxItem,
        library: Option<NodeId>,
        taken: &BTreeSet<Name>,
    ) -> Result<Claim, EngineError> {
        ready(claim_item(
            &self.server,
            self.collection,
            &self.keys,
            remote,
            &self.kem,
            item,
            library,
            taken,
            version(),
        ))
    }
}

fn entry(parent: Option<NodeId>, text: &str, kind: RemoteKind) -> RemoteEntry {
    RemoteEntry {
        node: RemoteNode {
            parent,
            name: name(text),
            kind,
            version: version(),
        },
        file: None,
        key: None,
        key_gen: 0,
    }
}

fn folder(state: &mut RemoteState, node: NodeId) {
    state.apply(node, entry(None, "Photos", RemoteKind::Folder));
}

#[test]
fn a_current_epoch_item_becomes_a_file_record_in_the_library() {
    let mut world = world(1);
    let (item, file_key) = world.upload(&[b"first part", b"second"], 1);
    let library = NodeId::from_bytes([3; 16]);
    let mut remote = RemoteState::default();
    folder(&mut remote, library);

    let claim = world
        .claim(&remote, &item, Some(library), &BTreeSet::new())
        .unwrap();
    let Claim::Import { node, payload } = claim else {
        panic!("expected an import, got {claim:?}");
    };
    assert_eq!(node, item_node(&world.keys, &item).unwrap());
    assert_eq!(payload.parent, Some(library));
    assert_eq!(payload.name, name("IMG_1.jpg"));
    assert_eq!(payload.version, version());
    assert_eq!(payload.base, None);
    assert_eq!(payload.format, NODE_FORMAT);
    assert_eq!(payload.key, Some(RecordKey::file(&file_key)));
    let NodeKind::File(info) = &payload.kind else {
        panic!("a photo becomes a file");
    };
    assert_eq!(info.size, 16);
    assert_eq!(info.mtime_ms, 11);
    assert!(!info.executable);
    // The same hash a download (and a local scan) computes: collection IdKey over the content.
    let mut hasher = KeyedHasher::new(&world.keys.current().id());
    hasher.update(b"first partsecond");
    assert_eq!(info.content_hash, ContentHash(hasher.finalize()));
    assert_eq!(info.chunks.len(), 2);
}

#[test]
fn the_node_id_is_deterministic_and_keyed() {
    let mut world = world(2);
    let (item, _) = world.upload(&[b"x"], 1);
    let node = item_node(&world.keys, &item).unwrap();
    assert_eq!(node, item_node(&world.keys, &item).unwrap());
    // Another collection key (another IdKey) gives another node: the server can't predict it.
    let other = CollectionKeys::new(CollectionKey::generate(&mut world.rng, 1));
    assert_ne!(node, item_node(&other, &item).unwrap());
    // The chunk epoch's key is used, so a later rotation doesn't change the node.
    let mut rotated = CollectionKeys::new(CollectionKey::generate(&mut world.rng, 2));
    assert!(matches!(
        item_node(&rotated, &item),
        Err(EngineError::MissingKey { epoch: 1 })
    ));
    rotated.add(epoch_one(2));
    assert_eq!(item_node(&rotated, &item).unwrap(), node);
}

#[test]
fn a_replayed_item_is_never_imported_again_live_or_deleted() {
    let mut world = world(3);
    let (item, _) = world.upload(&[b"photo"], 1);
    let node = item_node(&world.keys, &item).unwrap();
    for kind in [
        RemoteKind::Deleted,
        RemoteKind::File {
            content: ContentHash(oxisoft_drive_crypto::hash::hash(b"photo")),
            size: 5,
        },
    ] {
        let mut remote = RemoteState::default();
        remote.apply(node, entry(None, "IMG_1.jpg", kind));
        assert_eq!(
            world.claim(&remote, &item, None, &BTreeSet::new()),
            Ok(Claim::AlreadyClaimed { node })
        );
    }
    // Even without the account KEM key: a replay is recognised before anything is opened.
    let mut remote = RemoteState::default();
    remote.apply(node, entry(None, "IMG_1.jpg", RemoteKind::Deleted));
    world.kem.clear();
    assert_eq!(
        world.claim(&remote, &item, None, &BTreeSet::new()),
        Ok(Claim::AlreadyClaimed { node })
    );
}

#[test]
fn an_item_of_an_older_epoch_needs_rechunking() {
    let mut world = world(4);
    let (item, _) = world.upload(&[b"old"], 1);
    world.keys.add(CollectionKey::generate(&mut world.rng, 2));
    let claim = world
        .claim(&RemoteState::default(), &item, None, &BTreeSet::new())
        .unwrap();
    let Claim::EpochMoved { node, payload } = claim else {
        panic!("expected a re-chunk, got {claim:?}");
    };
    assert_eq!(node, item_node(&world.keys, &item).unwrap());
    assert_eq!(payload.name, name("IMG_1.jpg"));
}

#[test]
fn refusals() {
    let mut world = world(5);
    let (item, _) = world.upload(&[b"abc"], 1);
    let remote = RemoteState::default();
    let none = BTreeSet::new();

    // Another collection's item.
    let mut moved = item.clone();
    moved.collection = CollectionId::random(&mut world.rng);
    assert_eq!(
        world.claim(&remote, &moved, None, &none),
        Err(ProtoError::Inconsistent("item collection").into())
    );
    // A KEM epoch this device lacks.
    let mut later = item.clone();
    later.kem_epoch = 3;
    assert_eq!(
        world.claim(&remote, &later, None, &none),
        Err(EngineError::MissingAccountKey { epoch: 3 })
    );
    // A tampered header no longer opens (AAD binds it).
    let mut tampered = item.clone();
    tampered.device = DeviceId::from_bytes([9; 16]);
    assert!(matches!(
        world.claim(&remote, &tampered, None, &none),
        Err(EngineError::Proto(_))
    ));
    // The library must be a live folder.
    let gone = NodeId::from_bytes([4; 16]);
    let mut deleted = RemoteState::default();
    deleted.apply(gone, entry(None, "Photos", RemoteKind::Deleted));
    for state in [&remote, &deleted] {
        assert_eq!(
            world.claim(state, &item, Some(gone), &none),
            Err(EngineError::MissingNodeKey { node: gone })
        );
    }
}

#[test]
fn content_that_disagrees_with_the_payload_is_refused() {
    // A chunk length that doesn't match the declared one.
    let mut world = world(6);
    let file_key = FileKey::generate(&mut world.rng);
    let chunk_keys = ChunkKeys::new(&file_key, 1);
    let sealed = seal_chunk(
        &chunk_keys,
        &mut world.rng,
        world.collection.as_bytes(),
        b"abcd",
    )
    .unwrap();
    let id = ChunkId(sealed.id);
    world
        .server
        .0
        .lock()
        .unwrap()
        .insert(*id.0.as_bytes(), sealed.object);
    let mut payload = InboxPayload::new(&file_key, name("a.jpg"), InboxKind::Photo, 4, 0);
    payload.chunks.push(ChunkRef { id, len: 3 });
    let item = world.seal(&payload, 1);
    let remote = RemoteState::default();
    let none = BTreeSet::new();
    assert_eq!(
        world.claim(&remote, &item, None, &none),
        Err(EngineError::ContentMismatch)
    );
    // A size that doesn't match the chunks.
    payload.chunks[0].len = 4;
    payload.size = 5;
    let item = world.seal(&payload, 1);
    assert_eq!(
        world.claim(&remote, &item, None, &none),
        Err(EngineError::ContentMismatch)
    );
    // A chunk sealed under another file key (another photo's chunk) doesn't open.
    payload.size = 4;
    let other = InboxPayload {
        key: RecordKey::file(&FileKey::generate(&mut world.rng)),
        ..payload.clone()
    };
    let item = world.seal(&other, 1);
    assert!(matches!(
        world.claim(&remote, &item, None, &none),
        Err(EngineError::Chunk(_))
    ));
    // A chunk object of another epoch.
    let keys2 = ChunkKeys::new(&file_key, 2);
    let sealed = seal_chunk(&keys2, &mut world.rng, world.collection.as_bytes(), b"abcd").unwrap();
    world
        .server
        .0
        .lock()
        .unwrap()
        .insert(*id.0.as_bytes(), sealed.object);
    let item = world.seal(&payload, 1);
    assert_eq!(
        world.claim(&remote, &item, None, &none),
        Err(EngineError::ContentMismatch)
    );
}

#[test]
fn a_taken_name_gets_a_photo_suffix() {
    let mut world = world(7);
    let (item, _) = world.upload(&[b"p"], 1);
    let mut remote = RemoteState::default();
    remote.apply(
        NodeId::from_bytes([5; 16]),
        entry(None, "IMG_1.jpg", RemoteKind::Folder),
    );
    // A deleted entry and an entry in another folder don't take the name.
    remote.apply(
        NodeId::from_bytes([6; 16]),
        entry(None, "IMG_1 (photo).jpg", RemoteKind::Deleted),
    );
    remote.apply(
        NodeId::from_bytes([8; 16]),
        entry(
            Some(NodeId::from_bytes([5; 16])),
            "IMG_1 (photo).jpg",
            RemoteKind::Folder,
        ),
    );
    let named = |taken: &BTreeSet<Name>| match world.claim(&remote, &item, None, taken).unwrap() {
        Claim::Import { payload, .. } => payload.name,
        other => panic!("expected an import, got {other:?}"),
    };
    assert_eq!(named(&BTreeSet::new()), name("IMG_1 (photo).jpg"));
    // Names of the same claim commit count too.
    let taken = BTreeSet::from([name("IMG_1 (photo).jpg")]);
    assert_eq!(named(&taken), name("IMG_1 (photo 2).jpg"));
}
