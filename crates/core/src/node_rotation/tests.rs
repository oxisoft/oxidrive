use std::collections::BTreeSet;

use oxisoft_drive_crypto::hash::Digest;
use oxisoft_drive_crypto::keys::CollectionKey;
use oxisoft_drive_proto::{
    ChunkId, ChunkRef, CollectionId, ContentHash, DeviceId, Name, NodeRecord, RecordContext,
};
use proptest::prelude::*;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::*;
use crate::model::RemoteNode;
use crate::remote::FileMeta;

fn id(n: u8) -> NodeId {
    NodeId::from_bytes([n; 16])
}

fn version(counter: u64) -> Version {
    Version {
        device: DeviceId::from_bytes([1; 16]),
        counter,
    }
}

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([4; 32])
}

/// Another seed than the tree's, or the "fresh" keys would repeat the tree's own.
fn rot_rng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([5; 32])
}

fn folder(parent: Option<u8>, n: u8, key_gen: u32, rng: &mut ChaCha20Rng) -> RemoteEntry {
    RemoteEntry {
        node: RemoteNode {
            parent: parent.map(id),
            name: Name::new(&format!("folder {n}")).unwrap(),
            kind: RemoteKind::Folder,
            version: version(u64::from(n)),
        },
        file: None,
        key: Some(RecordKey::new_folder(rng)),
        key_gen,
    }
}

fn file(parent: Option<u8>, n: u8, key_gen: u32, rng: &mut ChaCha20Rng) -> RemoteEntry {
    RemoteEntry {
        node: RemoteNode {
            parent: parent.map(id),
            name: Name::new(&format!("file {n}")).unwrap(),
            kind: RemoteKind::File {
                content: ContentHash(Digest::from_bytes([n; 32])),
                size: 4097,
            },
            version: version(u64::from(n)),
        },
        file: Some(FileMeta {
            chunks: vec![ChunkRef {
                id: ChunkId(Digest::from_bytes([n.wrapping_add(1); 32])),
                len: 4097,
            }],
            mtime_ms: 1_790_000_000_000,
            executable: n % 2 == 0,
            epoch: 1,
            content_key: None,
        }),
        key: Some(RecordKey::new_file(rng)),
        key_gen,
    }
}

fn deleted(parent: Option<u8>, n: u8, rng: &mut ChaCha20Rng) -> RemoteEntry {
    let mut entry = folder(parent, n, 0, rng);
    entry.node.kind = RemoteKind::Deleted;
    entry
}

/// root: folder 1 { folder 2 { file 3 }, file 4 }, file 5, deleted 6 { file 7 (orphan) }.
fn tree() -> RemoteState {
    let mut rng = rng();
    let mut state = RemoteState::default();
    state.apply(id(1), folder(None, 1, 0, &mut rng));
    state.apply(id(2), folder(Some(1), 2, 0, &mut rng));
    state.apply(id(3), file(Some(2), 3, 0, &mut rng));
    state.apply(id(4), file(Some(1), 4, 0, &mut rng));
    state.apply(id(5), file(None, 5, 0, &mut rng));
    state.apply(id(6), deleted(None, 6, &mut rng));
    state.apply(id(7), file(Some(6), 7, 0, &mut rng));
    state
}

fn counter() -> impl FnMut() -> Version {
    let mut n = 1000;
    move || {
        n += 1;
        version(n)
    }
}

/// Applies a committed batch the way `RemoteState::refresh` does.
fn commit(state: &mut RemoteState, batch: &[RotatedNode], epoch: u32) {
    for item in batch {
        state.apply(item.node, RemoteEntry::from_payload(&item.payload, epoch));
    }
}

/// Every node taken is safe to seal: its parent is the root, rotated already, or earlier in
/// the same batch.
fn assert_top_down(state: &RemoteState, batch: &[RotatedNode], epoch: u32) {
    let mut sealed_new: BTreeSet<NodeId> = BTreeSet::new();
    for item in batch {
        if let Some(parent) = item.payload.parent {
            let rotated = state.entries[&parent].key_gen >= epoch;
            assert!(
                rotated || sealed_new.contains(&parent),
                "{:?} before its parent",
                item.node
            );
        }
        sealed_new.insert(item.node);
    }
}

#[test]
fn nothing_is_pending_at_the_first_epoch_or_after_a_finished_rotation() {
    let state = tree();
    // Every key of the tree was made at epoch 0, where the collection started.
    assert!(!node_rotation_pending(&state, 0));
    assert_eq!(
        rotate_node_keys(&state, 0, 100, counter(), &mut rot_rng()),
        Vec::<RotatedNode>::new()
    );
    // 0 is an ordinary epoch: the first rotation (to 1) rewrites everything made at 0.
    assert!(node_rotation_pending(&state, 1));
    assert!(node_rotation_pending(&state, 2));
}

#[test]
fn a_full_rotation_gives_every_reachable_live_node_a_fresh_key() {
    let before = tree();
    let mut state = before.clone();
    let batch = rotate_node_keys(&state, 2, 100, counter(), &mut rot_rng());
    let nodes: Vec<NodeId> = batch.iter().map(|item| item.node).collect();
    // Parents first; the tombstone and the orphan under it are left alone.
    assert_eq!(nodes, vec![id(1), id(5), id(2), id(4), id(3)]);
    assert_top_down(&state, &batch, 2);
    let mut versions = BTreeSet::new();
    for item in &batch {
        let old = &before.entries[&item.node];
        let payload = &item.payload;
        assert_eq!(payload.format, NODE_FORMAT);
        assert_eq!(payload.key_gen, 2);
        assert_eq!(payload.parent, old.node.parent);
        assert_eq!(payload.name, old.node.name);
        assert_eq!(payload.base, Some(old.node.version));
        assert!(
            versions.insert(payload.version.counter),
            "versions are unique"
        );
        assert!(payload.version.counter > 1000);
        assert_ne!(
            payload
                .key
                .as_ref()
                .map(|key| *key.to_folder_key().to_record_bytes()),
            old.key
                .as_ref()
                .map(|key| *key.to_folder_key().to_record_bytes()),
            "fresh key"
        );
        // Folder key for a folder, file key for a file: sealing accepts it.
        assert!(matches!(
            (&payload.kind, &old.node.kind),
            (NodeKind::Folder, RemoteKind::Folder) | (NodeKind::File(_), RemoteKind::File { .. })
        ));
    }
    commit(&mut state, &batch, 2);
    assert!(!node_rotation_pending(&state, 2));
    assert_eq!(
        rotate_node_keys(&state, 2, 100, counter(), &mut rot_rng()),
        Vec::<RotatedNode>::new()
    );
    // Untouched.
    assert_eq!(state.entries[&id(6)], before.entries[&id(6)]);
    assert_eq!(state.entries[&id(7)], before.entries[&id(7)]);
}

#[test]
fn a_rotated_file_keeps_its_chunks_readable_under_the_old_key_and_epoch() {
    let before = tree();
    let mut state = before.clone();
    let batch = rotate_node_keys(&state, 2, 100, counter(), &mut rot_rng());
    commit(&mut state, &batch, 2);
    let old = &before.entries[&id(3)];
    let new = &state.entries[&id(3)];
    assert_eq!(new.node.kind, old.node.kind, "same content hash and size");
    let (old_meta, new_meta) = (old.file.as_ref().unwrap(), new.file.as_ref().unwrap());
    assert_eq!(new_meta.chunks, old_meta.chunks);
    assert_eq!(new_meta.mtime_ms, old_meta.mtime_ms);
    assert_eq!(new_meta.executable, old_meta.executable);
    // The chunks stay at epoch 1 under the old file key; the node itself has a new key.
    assert_eq!(new_meta.epoch, 1);
    let bytes = |key: &RecordKey| *key.to_file_key().to_record_bytes();
    assert_eq!(
        new_meta.content_key.as_ref().map(bytes),
        old.key.as_ref().map(bytes)
    );
    assert_ne!(new.key.as_ref().map(bytes), old.key.as_ref().map(bytes));

    // A second rotation before any upload keeps the original seal.
    let again = rotate_node_keys(&state, 3, 100, counter(), &mut rot_rng());
    commit(&mut state, &again, 3);
    let third = state.entries[&id(3)].file.as_ref().unwrap();
    assert_eq!(third.epoch, 1);
    assert_eq!(
        third.content_key.as_ref().map(bytes),
        old.key.as_ref().map(bytes)
    );
}

#[test]
fn nodes_already_at_the_epoch_are_skipped_and_their_children_still_rotate() {
    let mut rng = rng();
    let mut state = RemoteState::default();
    state.apply(id(1), folder(None, 1, 2, &mut rng));
    state.apply(id(2), file(Some(1), 2, 0, &mut rng));
    state.apply(id(3), file(None, 3, 5, &mut rng));
    let batch = rotate_node_keys(&state, 2, 100, counter(), &mut rng);
    assert_eq!(
        batch.iter().map(|item| item.node).collect::<Vec<_>>(),
        vec![id(2)]
    );
    assert_top_down(&state, &batch, 2);
}

#[test]
fn a_rotation_cut_at_any_limit_resumes_top_down_to_completion() {
    for limit in 1..=6 {
        let mut state = tree();
        let mut rounds = 0;
        loop {
            let batch = rotate_node_keys(&state, 2, limit, counter(), &mut rot_rng());
            if batch.is_empty() {
                break;
            }
            assert!(batch.len() <= limit);
            assert_top_down(&state, &batch, 2);
            commit(&mut state, &batch, 2);
            rounds += 1;
            assert!(rounds <= 5, "limit {limit} does not progress");
        }
        assert!(!node_rotation_pending(&state, 2));
    }
    assert_eq!(
        rotate_node_keys(&tree(), 2, 0, counter(), &mut rot_rng()),
        Vec::<RotatedNode>::new()
    );
}

// The property the rotation exists for: a rewritten child is sealed under its parent's NEW
// key, so the revoked device, holding every old key, opens none of the new records.
#[test]
fn old_keys_open_no_rewritten_record() {
    let before = tree();
    let mut rng = rng();
    let collection = CollectionId::from_bytes([3; 16]);
    let old_collection = CollectionKey::generate(&mut rng, 1);
    let new_collection = CollectionKey::generate(&mut rng, 2);
    let batch = rotate_node_keys(&before, 2, 100, counter(), &mut rng);
    let context = RecordContext {
        collection,
        seq: 9,
        epoch: 2,
    };
    let meta = new_collection.meta();
    let mut after = before.clone();
    for item in &batch {
        let parent_key = after
            .parent_key(item.payload.parent, &new_collection)
            .unwrap();
        let record = NodeRecord::seal(
            item.node,
            &item.payload,
            &meta,
            &parent_key,
            &mut rng,
            &context,
        )
        .unwrap();
        // A trusted device opens it with the new keys.
        assert_eq!(
            record.open(&meta, &parent_key, &context).unwrap(),
            item.payload
        );
        // The old parent key (root of the old epoch, or the folder's old key) opens nothing.
        let old_parent = before
            .parent_key(item.payload.parent, &old_collection)
            .unwrap();
        assert!(record.open(&meta, &old_parent, &context).is_err());
        assert!(
            record
                .open(&old_collection.meta(), &old_parent, &context)
                .is_err()
        );
        after.apply(item.node, RemoteEntry::from_payload(&item.payload, 2));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    // Random forests (each node's parent is an earlier folder or the root), random key_gens
    // and batch limits: every batch is top-down and the walk ends with nothing pending.
    #[test]
    fn random_trees_rotate_top_down(
        shape in proptest::collection::vec((any::<bool>(), 0usize..8, 0u32..4), 1..24),
        limit in 1usize..6,
    ) {
        let mut rng = rng();
        let mut state = RemoteState::default();
        let mut folders: Vec<u8> = Vec::new();
        for (i, (is_folder, parent, key_gen)) in shape.iter().enumerate() {
            let n = u8::try_from(i + 1).unwrap();
            let parent = (*parent < folders.len()).then(|| folders[*parent]);
            let entry = if *is_folder {
                folders.push(n);
                folder(parent, n, *key_gen, &mut rng)
            } else {
                file(parent, n, *key_gen, &mut rng)
            };
            state.apply(id(n), entry);
        }
        let mut rounds = 0;
        loop {
            let batch = rotate_node_keys(&state, 3, limit, counter(), &mut rng);
            if batch.is_empty() {
                break;
            }
            assert_top_down(&state, &batch, 3);
            commit(&mut state, &batch, 3);
            rounds += 1;
            prop_assert!(rounds <= shape.len());
        }
        prop_assert!(!node_rotation_pending(&state, 3));
        for entry in state.entries.values() {
            prop_assert!(entry.key_gen >= 3, "every node is reachable, so every node rotated");
        }
    }
}
