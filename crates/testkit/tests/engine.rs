//! The real engine, end to end, on in-memory file systems and a shared in-memory server.

#![cfg(test)]

use oxisoft_drive_core::{FsRules, RelPath};
use oxisoft_drive_testkit::{ServerFailure, ServerOp, UserAction, World};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

fn path(text: &str) -> RelPath {
    RelPath::parse(text).unwrap()
}

#[test]
fn files_and_folders_reach_another_device() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    let mut big = vec![0; 20_000];
    ChaCha20Rng::from_seed([5; 32]).fill_bytes(&mut big);
    a.fs.write(&path("notes.txt"), b"hello");
    a.fs.write(&path("docs/big.bin"), &big);
    a.fs.mkdir(&path("empty"));
    let report = a.sync().unwrap();
    assert_eq!(report.commits, 1, "{report:?}");
    b.sync().unwrap();
    assert_eq!(b.tree(), a.tree());
    assert_eq!(b.fs.content(&path("docs/big.bin")).unwrap(), big);
    // Nothing left to do on either side.
    assert_eq!(a.sync().unwrap().planned, 0);
    assert_eq!(b.sync().unwrap().planned, 0);
    // 20 000 random bytes in chunks of 64–1024 bytes, plus the small file.
    assert!(world.server.inner().chunk_count(world.collection) > 20);
    // Repetitive content deduplicates: 20 copies of one pattern add few chunks.
    let before = world.server.inner().chunk_count(world.collection);
    a.fs.write(&path("repeat.bin"), &big[..500].repeat(20));
    a.sync().unwrap();
    assert!(world.server.inner().chunk_count(world.collection) - before < 10);
}

#[test]
fn a_missing_marker_pauses_and_an_untrusted_device_is_refused() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    a.fs.write(&path("x"), b"1");
    a.fs.remove(&path(".oxidrive"));
    let report = a.sync().unwrap();
    assert_eq!(
        report.paused,
        Some(oxisoft_drive_core::Pause::MarkerMissing)
    );
    assert_eq!(report.commits, 0);

    // Device 2 isn't trusted (the world trusts 0 and 1): its commits are rejected on read.
    let mut stranger = world.device(2).unwrap();
    stranger.fs.write(&path("y"), b"2");
    stranger.sync().unwrap();
    let mut b = world.device(1).unwrap();
    assert!(b.sync().is_err());
}

#[test]
fn deletions_and_moves_propagate() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("gone.txt"), b"bye");
    a.fs.write(&path("folder/inner.txt"), b"in");
    a.fs.write(&path("moving.txt"), b"moves");
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(b.tree(), a.tree());

    b.fs.remove(&path("gone.txt"));
    b.fs.remove(&path("folder"));
    b.fs.move_entry(&path("moving.txt"), &path("moved.txt"));
    let report = b.sync().unwrap();
    assert_eq!(report.commits, 1, "{report:?}");
    let report = a.sync().unwrap();
    assert!(report.planned >= 3, "{report:?}");
    assert_eq!(a.tree(), b.tree());
    assert!(a.fs.content(&path("gone.txt")).is_none());
    assert_eq!(a.fs.content(&path("moved.txt")).unwrap(), b"moves");
}

/// The key of every live node a device knows (DR-121).
fn live_keys(
    device: &oxisoft_drive_testkit::Device,
) -> std::collections::BTreeMap<oxisoft_drive_proto::NodeId, oxisoft_drive_proto::RecordKey> {
    device
        .engine
        .state()
        .remote
        .iter()
        .filter(|(_, entry)| !matches!(entry.node.kind, oxisoft_drive_core::RemoteKind::Deleted))
        .map(|(node, entry)| (*node, entry.key.clone().expect("a live node has a key")))
        .collect()
}

/// A node keeps its own key across content edits, renames and moves, so nothing under a
/// moved folder is re-sealed and a moved file keeps its chunks (DR-121, docs/node-keys.md).
/// A node deleted and created anew gets a fresh key.
#[test]
fn a_node_keeps_its_key_across_edits_renames_and_moves() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("docs/2026/report.txt"), b"first draft");
    a.fs.write(&path("notes.txt"), b"notes");
    a.sync().unwrap();
    let before = live_keys(&a);
    assert_eq!(before.len(), 4, "docs, 2026, report.txt, notes.txt");
    b.sync().unwrap();
    assert_eq!(live_keys(&b), before);

    b.fs.write(&path("docs/2026/report.txt"), b"second draft, longer");
    b.fs.move_entry(&path("docs/2026"), &path("archive"));
    b.fs.move_entry(&path("notes.txt"), &path("docs/notes.txt"));
    b.sync().unwrap();
    a.sync().unwrap();
    assert_eq!(a.tree(), b.tree());
    assert_eq!(
        a.fs.content(&path("archive/report.txt")).unwrap(),
        b"second draft, longer"
    );
    assert_eq!(live_keys(&a), before);
    assert_eq!(live_keys(&b), before);

    a.fs.remove(&path("docs/notes.txt"));
    a.sync().unwrap();
    a.fs.write(&path("docs/notes.txt"), b"notes");
    a.sync().unwrap();
    let after = live_keys(&a);
    assert_eq!(after.len(), 4);
    let fresh: Vec<_> = after
        .iter()
        .filter(|(node, _)| !before.contains_key(node))
        .collect();
    assert_eq!(fresh.len(), 1, "the recreated file is a new node");
    assert!(
        before.values().all(|key| key != fresh[0].1),
        "with a new key"
    );
}

/// A pure remote move (content unchanged) records the remote version with the new place, so
/// the next sync has nothing to do and a later local edit uploads against the current version
/// without a conflict. DR-67: kills `record_move`'s guard mutant (keeping the old version).
#[test]
fn a_remote_move_adopts_the_remote_version() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("moving.txt"), b"moves");
    a.sync().unwrap();
    b.sync().unwrap();

    b.fs.move_entry(&path("moving.txt"), &path("moved.txt"));
    b.sync().unwrap();
    a.sync().unwrap();
    assert_eq!(a.fs.content(&path("moved.txt")).unwrap(), b"moves");
    let report = a.sync().unwrap();
    assert_eq!(report.planned, 0, "{report:?}");

    a.fs.write(&path("moved.txt"), b"edited");
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(b.tree(), a.tree());
    assert_eq!(b.fs.content(&path("moved.txt")).unwrap(), b"edited");
}

/// A device far behind reads the server's commits in pages of 256 and keeps reading while the
/// server says there are more, so one sync brings it fully up to date. DR-67: kills the
/// `!page.more` mutant in `RemoteState::refresh` (stopping after the first page).
#[test]
fn a_device_far_behind_reads_every_page_in_one_sync() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    for n in 0..260 {
        a.fs.write(&path(&format!("f{n}")), format!("file {n}").as_bytes());
        assert_eq!(a.sync().unwrap().commits, 1);
    }
    b.sync().unwrap();
    assert_eq!(b.tree(), a.tree());
}

/// The engine reads files in 1 MiB blocks (`READ_BLOCK`) and asks the server which chunks it
/// lacks once per 32 MiB of plaintext (`UPLOAD_BATCH_BYTES`). DR-67: pins both, and that a file
/// of whole blocks (end found by an empty read) is uploaded, not taken for a changed file.
#[test]
fn a_file_of_whole_read_blocks_is_read_in_blocks_and_asked_for_once() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    let mut data = vec![0; 2 * 1024 * 1024];
    ChaCha20Rng::from_seed([6; 32]).fill_bytes(&mut data);
    a.fs.write(&path("two-blocks.bin"), &data);
    let fs_before = a.fs.operations();
    let missing_before = world.server.calls(ServerOp::Missing);
    let report = a.sync().unwrap();
    assert_eq!(report.commits, 1, "{report:?}");
    assert_eq!(report.deferred, 0, "{report:?}");
    // Two full blocks and one empty read, plus a few stats: far fewer than 2 KiB blocks.
    assert!(
        a.fs.operations() - fs_before < 50,
        "{}",
        a.fs.operations() - fs_before
    );
    assert_eq!(world.server.calls(ServerOp::Missing) - missing_before, 1);
    b.sync().unwrap();
    assert_eq!(b.fs.content(&path("two-blocks.bin")).unwrap(), data);
}

/// Past 32 MiB the engine flushes a batch mid-file, and a chunk the file repeats is uploaded
/// once (DR-67: batch byte counting and the per-batch `sent` set).
#[test]
fn a_big_repetitive_file_flushes_twice_and_uploads_its_chunk_once() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let data = vec![0; 33 * 1024 * 1024];
    a.fs.write(&path("zeros.bin"), &data);
    let report = a.sync().unwrap();
    assert_eq!(report.commits, 1, "{report:?}");
    assert_eq!(world.server.calls(ServerOp::Missing), 2);
    // Zeros cut at the maximum chunk size: every chunk is the same one.
    assert_eq!(world.server.calls(ServerOp::PutChunk), 1);
}

/// A commit holds at most 1000 records (`MAX_RECORDS`): 1001 new files go out as two commits,
/// the first one full, and the index ends on the second head (DR-67: commit batching and the
/// head written after each batch).
#[test]
fn more_than_a_thousand_records_split_into_two_commits() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    for n in 0..1001 {
        a.fs.write(&path(&format!("f{n}")), b"x");
    }
    let report = a.sync().unwrap();
    assert_eq!(report.commits, 2, "{report:?}");
    let commits = world.server.inner().commits(world.collection);
    assert_eq!(commits.len(), 2);
    assert_eq!(commits[0].records.len(), 1000);
    assert_eq!(commits[1].records.len(), 1);
    let head = a.index.snapshot().head.unwrap();
    assert_eq!(head.seq, 2);
    assert_eq!(head.hash, commits[1].hash());
    b.sync().unwrap();
    assert_eq!(b.tree(), a.tree());
}

/// A commit holds at most 1 MiB of sealed records (`MAX_COMMIT_BYTES`): files with long chunk
/// lists fill it well before 1000 records, and the batch closes just under the limit.
#[test]
fn a_commit_closes_before_one_mebibyte_of_records() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let mut data = vec![0; 40_000];
    for n in 0..300 {
        rng.fill_bytes(&mut data);
        a.fs.write(&path(&format!("f{n}")), &data);
    }
    let report = a.sync().unwrap();
    let commits = world.server.inner().commits(world.collection);
    let sizes: Vec<(usize, usize)> = commits
        .iter()
        .map(|commit| {
            let records = commit.records().unwrap();
            (records.len(), records.iter().map(|r| r.sealed.len()).sum())
        })
        .collect();
    assert_eq!(report.commits, commits.len(), "{report:?}");
    assert!(commits.len() >= 2, "{sizes:?}");
    let per_record = sizes[0].1 / sizes[0].0;
    for (index, &(records, bytes)) in sizes.iter().enumerate() {
        assert!(bytes <= 1024 * 1024, "{sizes:?}");
        if index + 1 < sizes.len() {
            // Full: one more record of this size would not have fitted.
            assert!(bytes + per_record > 1024 * 1024 - per_record, "{sizes:?}");
            assert!(records < 1000, "{sizes:?}");
        }
    }
    assert_eq!(sizes.iter().map(|s| s.0).sum::<usize>(), 300, "{sizes:?}");
}

/// Debug output names the engine, its config and the synced head, but never secrets.
#[test]
fn debug_output_shows_head_and_config() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    a.fs.write(&path("x"), b"1");
    a.sync().unwrap();
    let text = format!("{:?}", a.engine);
    assert!(text.starts_with("Engine {"), "{text}");
    assert!(text.contains("config: EngineConfig {"), "{text}");
    assert!(text.contains("head: Some("), "{text}");
    assert!(text.contains("nodes: 1"), "{text}");
    assert!(text.contains("trusted: 2"), "{text}");
    assert!(!text.contains("signing_key"), "{text}");
}

/// On a case-insensitive folder a rename that only changes case is applied, even though the
/// new name "exists" (it is the same entry): DR-67, `local_step`'s `same_entry` check.
#[test]
fn a_case_only_rename_reaches_a_case_insensitive_device() {
    let rules = FsRules {
        case_insensitive: true,
        ..FsRules::default()
    };
    let world = World::new(rules, 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("Notes.txt"), b"n");
    a.fs.write(&path("Dir/inner.txt"), b"i");
    a.sync().unwrap();
    b.sync().unwrap();
    a.fs.move_entry(&path("Notes.txt"), &path("notes.txt"));
    a.fs.move_entry(&path("Dir"), &path("dir"));
    a.sync().unwrap();
    let report = b.sync().unwrap();
    assert_eq!(report.deferred, 0, "{report:?}");
    assert_eq!(b.tree(), a.tree());
    assert_eq!(b.sync().unwrap().planned, 0);
}

/// A deletion applied from the server leaves nothing behind in the index: the next sync has
/// nothing to plan (DR-67, `local_step`'s `DeleteLocal` index removal).
#[test]
fn a_remote_deletion_is_applied_once() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("gone.txt"), b"g");
    a.fs.write(&path("old/inner.txt"), b"i");
    a.fs.write(&path("kept.txt"), b"k");
    a.sync().unwrap();
    b.sync().unwrap();
    a.fs.remove(&path("gone.txt"));
    a.fs.remove(&path("old"));
    a.sync().unwrap();
    let report = b.sync().unwrap();
    assert!(report.planned > 0, "{report:?}");
    assert_eq!(b.tree(), a.tree());
    assert_eq!(b.fs.content(&path("gone.txt")), None);
    assert_eq!(b.sync().unwrap().planned, 0);
}

/// Device B's local file system operations while it applies renames made on device A.
fn rename_cost(rules: FsRules, renames: &[(&str, &str)]) -> usize {
    let world = World::new(rules, 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("Notes.txt"), b"n");
    a.fs.write(&path("Dir/inner.txt"), b"i");
    a.sync().unwrap();
    b.sync().unwrap();
    for (from, to) in renames {
        a.fs.move_entry(&path(from), &path(to));
    }
    a.sync().unwrap();
    let before = b.fs.operations();
    let report = b.sync().unwrap();
    assert_eq!(report.deferred, 0, "{report:?}");
    assert_eq!(b.tree(), a.tree());
    b.fs.operations() - before
}

/// A case-only rename on a case-insensitive device goes straight to `rename`: the target is
/// the same entry, so it is neither stat-checked nor treated as taken (DR-67, `local_step`'s
/// `same_entry` and pre-rename checks). A rename to a new name stats its target first, so it
/// costs more operations than the case-only one.
#[test]
fn a_case_only_rename_skips_the_target_check() {
    let rules = FsRules {
        case_insensitive: true,
        ..FsRules::default()
    };
    let case_only = rename_cost(rules, &[("Notes.txt", "notes.txt"), ("Dir", "dir")]);
    let new_name = rename_cost(rules, &[("Notes.txt", "Memo.txt"), ("Dir", "Box")]);
    assert!(case_only < new_name, "{case_only} vs {new_name}");
}

/// An `Appended` answer naming another head than the new commit's is not taken as success:
/// the sync tries again and the commit really lands (DR-67, `commit_uploads`' head guard).
#[test]
fn an_append_answer_with_a_foreign_head_is_not_trusted() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("first.txt"), b"1");
    a.sync().unwrap();
    a.fs.write(&path("second.txt"), b"2");
    world
        .server
        .fail_next(ServerOp::Append, ServerFailure::WrongHead);
    let appends = world.server.calls(ServerOp::Append);
    let report = a.sync().unwrap();
    assert_eq!(report.commits, 1, "{report:?}");
    assert_eq!(world.server.calls(ServerOp::Append) - appends, 2);
    b.sync().unwrap();
    assert_eq!(b.fs.content(&path("second.txt")).unwrap(), b"2");
    assert_eq!(b.tree(), a.tree());
    assert_eq!(a.sync().unwrap().planned, 0);
}

/// A file rewritten with the same size while it is being uploaded is not committed with a
/// stale stat: the sync leaves it out and the next one uploads the new bytes (DR-67: the
/// size/mtime/offset check after reading).
#[test]
fn a_same_size_rewrite_during_upload_waits_for_the_next_sync() {
    let plain = World::new(FsRules::default(), 1);
    let mut probe = plain.device(0).unwrap();
    probe.fs.write(&path("f.txt"), b"aaaa");
    let before = probe.fs.operations();
    probe.sync().unwrap();
    let total = probe.fs.operations() - before;
    for n in 0..total {
        let world = World::new(FsRules::default(), 1);
        let mut a = world.device(0).unwrap();
        let mut b = world.device(1).unwrap();
        a.fs.write(&path("f.txt"), b"aaaa");
        a.fs.act_after(n, UserAction::Write(path("f.txt"), b"bbbb".to_vec()));
        let report = a.sync().unwrap();
        if report.commits > 0 {
            continue;
        }
        b.sync().unwrap();
        assert_eq!(b.fs.content(&path("f.txt")), None);
        assert_eq!(a.sync().unwrap().commits, 1);
        b.sync().unwrap();
        assert_eq!(b.fs.content(&path("f.txt")).unwrap(), b"bbbb");
        return;
    }
    panic!("no rewrite point kept the upload for the next sync");
}

/// The keys and trusted devices of `world` after one collection key rotation (DR-124): every
/// device then holds epochs 0 and 1 and writes under 1.
fn rotated(
    world: &World,
) -> (
    oxisoft_drive_core::CollectionKeys,
    std::collections::BTreeMap<
        oxisoft_drive_proto::DeviceId,
        oxisoft_drive_crypto::sign::VerifyingKey,
    >,
) {
    use oxisoft_drive_crypto::keys::CollectionKey;
    let mut keys = oxisoft_drive_core::CollectionKeys::new(CollectionKey::generate(
        &mut ChaCha20Rng::from_seed([77; 32]),
        0,
    ));
    keys.add(CollectionKey::generate(
        &mut ChaCha20Rng::from_seed([78; 32]),
        1,
    ));
    let trusted = (0..=world.trusted)
        .map(|d| {
            let key = World::<oxisoft_drive_testkit::MemServer>::signing_key(d).verifying_key();
            (oxisoft_drive_proto::DeviceId::from_key(&key), key)
        })
        .collect();
    (keys, trusted)
}

#[test]
fn a_key_rotation_rewrites_every_record_and_old_chunks_stay_readable() {
    let world = World::new(FsRules::default(), 2);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    let mut big = vec![0; 5_000];
    ChaCha20Rng::from_seed([9; 32]).fill_bytes(&mut big);
    a.fs.write(&path("notes.txt"), b"hello");
    a.fs.write(&path("docs/deep/big.bin"), &big);
    a.fs.mkdir(&path("empty"));
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(b.tree(), a.tree());
    let before: Vec<_> = a.engine.state().remote.keys().copied().collect();
    assert!(
        a.engine
            .state()
            .remote
            .values()
            .all(|entry| entry.key_gen == 0)
    );

    // A revoke rotated the collection key: a finishes the node-key rotation on its next sync,
    // without touching a single local file.
    let (keys, trusted) = rotated(&world);
    a.engine.update_keys(keys, trusted);
    let report = a.sync().unwrap();
    assert_eq!(report.planned, 0, "{report:?}");
    assert!(report.commits >= 1, "{report:?}");
    assert_eq!(
        report.retries, 0,
        "a committed rotation is no lost race: {report:?}"
    );
    let state = a.engine.state();
    assert_eq!(state.remote.keys().copied().collect::<Vec<_>>(), before);
    for (node, entry) in &state.remote {
        assert_eq!(entry.key_gen, 1, "{node:?} not rotated");
        // The index follows the rewritten versions: no phantom remote edit.
        if let Some(base) = state.base.get(node) {
            assert_eq!(base.version, entry.node.version, "{node:?}");
        }
    }
    let file = state
        .remote
        .values()
        .find_map(|entry| entry.file.as_ref().filter(|meta| meta.chunks.len() > 1))
        .unwrap();
    assert!(
        file.content_key.is_some(),
        "rewritten file keeps its chunk key"
    );
    assert_eq!(
        file.epoch, 0,
        "chunks stay at the epoch they were sealed in"
    );
    // Finished: the next sync does nothing.
    let report = a.sync().unwrap();
    assert_eq!((report.planned, report.commits), (0, 0), "{report:?}");

    // b, given the new keys, sees the rewrites and keeps its files.
    let (keys, trusted) = rotated(&world);
    b.engine.update_keys(keys, trusted);
    let report = b.sync().unwrap();
    assert_eq!(
        report.commits, 0,
        "b has nothing left to rotate: {report:?}"
    );
    assert_eq!(b.tree(), a.tree());

    // A device joining after the rotation downloads the old chunks through the seal.
    let mut c = world.device(2).unwrap();
    let (keys, trusted) = rotated(&world);
    c.engine.update_keys(keys, trusted);
    c.sync().unwrap();
    assert_eq!(c.tree(), a.tree());
    assert_eq!(c.fs.content(&path("docs/deep/big.bin")).unwrap(), big);

    // The next edit uploads under the new key and epoch and drops the seal.
    c.fs.write(&path("docs/deep/big.bin"), b"rewritten after the rotation");
    c.sync().unwrap();
    a.sync().unwrap();
    assert_eq!(a.tree(), c.tree());
    let meta = a
        .engine
        .state()
        .remote
        .values()
        .find_map(|entry| {
            matches!(
                entry.node.kind,
                oxisoft_drive_core::RemoteKind::File { size: 28, .. }
            )
            .then_some(entry.file.as_ref()?)
        })
        .unwrap();
    assert_eq!((meta.epoch, meta.content_key.is_none()), (1, true));
}

#[test]
fn a_rotation_waits_for_a_pending_remote_edit_to_download() {
    // b edits a file; a rotates before it applied b's edit: the rewrite carries b's content,
    // and a's index stays behind, so a still downloads the edit.
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("shared.txt"), b"one");
    a.sync().unwrap();
    b.sync().unwrap();
    b.fs.write(&path("shared.txt"), b"two, from b");
    b.sync().unwrap();
    let (keys, trusted) = rotated(&world);
    a.engine.update_keys(keys, trusted);
    a.sync().unwrap();
    assert_eq!(a.fs.content(&path("shared.txt")).unwrap(), b"two, from b");
    assert!(
        a.engine
            .state()
            .remote
            .values()
            .all(|entry| entry.key_gen == 1)
    );
    let (keys, trusted) = rotated(&world);
    b.engine.update_keys(keys, trusted);
    b.sync().unwrap();
    assert_eq!(b.tree(), a.tree());
}

#[test]
fn a_full_server_pauses_uploads_keeps_them_queued_and_resumes() {
    use oxisoft_drive_core::ServerError;
    use oxisoft_drive_proto::api::StorageSource;

    // DR-134: a full account pauses content uploads without retries; the rest syncs.
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("old.txt"), b"old");
    a.sync().unwrap();
    b.sync().unwrap();

    world.server.set_full(Some(ServerError::QuotaExceeded));
    let mut big = vec![0; 5_000];
    ChaCha20Rng::from_seed([9; 32]).fill_bytes(&mut big);
    a.fs.write(&path("dir/big.bin"), &big);
    a.fs.write(&path("small.txt"), b"queued too");
    let report = a.sync().unwrap();
    assert_eq!(report.full, Some(StorageSource::Account), "{report:?}");
    assert_eq!(report.deferred, 2, "{report:?}");
    assert_eq!(a.engine.full(), Some(StorageSource::Account));
    // The new folder (no content) went through; the files did not.
    b.sync().unwrap();
    assert!(b.fs.content(&path("dir/big.bin")).is_none());
    assert!(b.tree().contains_key(&path("dir")), "{:?}", b.tree());

    // While full: no request storm, downloads and other changes still sync.
    let requests = |world: &World| {
        world.server.calls(ServerOp::Missing) + world.server.calls(ServerOp::PutChunk)
    };
    b.fs.move_entry(&path("old.txt"), &path("renamed.txt"));
    b.sync().unwrap();
    let before = requests(&world);
    for _ in 0..3 {
        let report = a.sync().unwrap();
        assert_eq!(report.full, Some(StorageSource::Account));
    }
    assert_eq!(requests(&world), before, "uploads retried while full");
    assert_eq!(a.fs.content(&path("renamed.txt")).unwrap(), b"old");
    assert_eq!(a.fs.content(&path("dir/big.bin")).unwrap(), big);
    // A rename of unchanged content needs no chunk and still goes through.
    a.fs.move_entry(&path("renamed.txt"), &path("dir/moved.txt"));
    assert_eq!(a.sync().unwrap().deferred, 2);
    b.sync().unwrap();
    assert_eq!(b.fs.content(&path("dir/moved.txt")).unwrap(), b"old");
    let before = requests(&world);

    // A resume while still full costs one refusal and pauses again.
    a.engine.resume_uploads();
    let report = a.sync().unwrap();
    assert_eq!(report.full, Some(StorageSource::Account));
    assert!(requests(&world) - before <= 2);

    // Space comes back (now as a full server, then freed): everything converges.
    world.server.set_full(Some(ServerError::StorageFull));
    a.engine.resume_uploads();
    assert_eq!(a.sync().unwrap().full, Some(StorageSource::Server));
    world.server.set_full(None);
    a.engine.resume_uploads();
    let report = a.sync().unwrap();
    assert_eq!(report.full, None, "{report:?}");
    assert_eq!(report.deferred, 0, "{report:?}");
    b.sync().unwrap();
    assert_eq!(b.tree(), a.tree());
    assert_eq!(b.fs.content(&path("dir/big.bin")).unwrap(), big);
}

#[test]
fn a_committed_local_delete_lifts_the_upload_pause() {
    use oxisoft_drive_core::ServerError;
    use oxisoft_drive_proto::api::StorageSource;

    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    a.fs.write(&path("old.txt"), b"old");
    a.sync().unwrap();
    world.server.set_full(Some(ServerError::QuotaExceeded));
    a.fs.write(&path("new.txt"), b"new");
    assert_eq!(a.sync().unwrap().full, Some(StorageSource::Account));
    a.fs.remove(&path("old.txt"));
    // The delete commits even while full; it may have freed space, so the pause lifts.
    let report = a.sync().unwrap();
    assert_eq!(report.full, None, "{report:?}");
    assert_eq!(report.deferred, 1, "{report:?}");
    // Still full: the next sync tries once and pauses again.
    assert_eq!(a.sync().unwrap().full, Some(StorageSource::Account));
}

/// The node of the live entry named `name` (unique in these tests).
fn node_named(device: &oxisoft_drive_testkit::Device, name: &str) -> oxisoft_drive_proto::NodeId {
    device
        .engine
        .state()
        .remote
        .iter()
        .find(|(_, entry)| {
            entry.node.name.as_str() == name
                && !matches!(entry.node.kind, oxisoft_drive_core::RemoteKind::Deleted)
        })
        .map(|(node, _)| *node)
        .expect("a live entry with that name")
}

/// `export_file` (the bridge's download, docs/ffi.md) streams a file's verified content from
/// the server without touching the synced folder or the index; folders, deleted and unknown
/// nodes are not found, and wrong chunks from the server fail it.
#[test]
fn export_streams_a_files_content_without_touching_the_folder() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut big = vec![0; 20_000];
    ChaCha20Rng::from_seed([9; 32]).fill_bytes(&mut big);
    a.fs.write(&path("docs/big.bin"), &big);
    a.fs.write(&path("gone.txt"), b"bye");
    a.fs.write(&path("empty.txt"), b"");
    a.sync().unwrap();
    let big_node = node_named(&a, "big.bin");
    let docs = node_named(&a, "docs");
    let gone = node_named(&a, "gone.txt");
    let empty = node_named(&a, "empty.txt");

    let mut out = Vec::new();
    let mut calls = 0;
    let written = oxisoft_drive_testkit::block_on(a.engine.export_file(big_node, |bytes| {
        calls += 1;
        out.extend_from_slice(bytes);
        Ok(())
    }))
    .unwrap();
    assert_eq!(out, big);
    assert_eq!(written, 20_000);
    assert!(calls > 1, "streamed chunk by chunk, not in one piece");

    let mut none = Vec::new();
    let written = oxisoft_drive_testkit::block_on(a.engine.export_file(empty, |bytes| {
        none.extend_from_slice(bytes);
        Ok(())
    }))
    .unwrap();
    assert_eq!((written, none.len()), (0, 0));

    // A sink error stops the export and comes back as it is.
    let failed = oxisoft_drive_testkit::block_on(a.engine.export_file(big_node, |_| {
        Err(oxisoft_drive_core::FsError::Io("disk full".into()))
    }));
    assert_eq!(
        failed,
        Err(oxisoft_drive_core::EngineError::Fs(
            oxisoft_drive_core::FsError::Io("disk full".into())
        ))
    );

    // Nothing in the folder or the index changed.
    assert_eq!(a.sync().unwrap().planned, 0);

    a.fs.remove(&path("gone.txt"));
    a.sync().unwrap();
    let not_found = Err(oxisoft_drive_core::EngineError::Fs(
        oxisoft_drive_core::FsError::NotFound,
    ));
    for node in [
        docs,
        gone,
        oxisoft_drive_proto::NodeId::from_bytes([0xee; 16]),
    ] {
        let result =
            oxisoft_drive_testkit::block_on(a.engine.export_file(node, |_| panic!("no content")));
        assert_eq!(result, not_found);
    }

    // A server serving other chunks: the export fails and the caller throws the output away.
    world.server.inner().swap_chunks(world.collection);
    let result = oxisoft_drive_testkit::block_on(a.engine.export_file(big_node, |_| Ok(())));
    assert!(result.is_err(), "{result:?}");
}

/// `import_file` (the bridge's upload, docs/ffi.md) adds a file to the collection from a
/// source without touching the importing device's folder; another device gets it on its next
/// sync. A missing or non-folder parent is not found, a taken name (by the folder's rules)
/// already exists, and a source error stops the import with nothing committed.
#[test]
fn import_adds_a_file_without_touching_the_folder() {
    use oxisoft_drive_core::{EngineError, FsError};
    let world = World::new(FsRules::default(), 2);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("docs/old.txt"), b"old");
    a.sync().unwrap();
    b.sync().unwrap();
    let docs = node_named(&a, "docs");
    let old = node_named(&a, "old.txt");
    let head = a.engine.state().head;

    let mut big = vec![0; 3_000_000];
    ChaCha20Rng::from_seed([7; 32]).fill_bytes(&mut big);
    let mut at = 0;
    let mut asks = 0;
    let node = oxisoft_drive_testkit::block_on(a.engine.import_file(
        Some(docs),
        oxisoft_drive_proto::Name::new("new.bin").unwrap(),
        1_700_000_000_000,
        false,
        |max| {
            asks += 1;
            let end = (at + max).min(big.len());
            let block = big[at..end].to_vec();
            at = end;
            Ok(block)
        },
    ))
    .unwrap();
    assert!(asks > 1, "read block by block");
    assert_ne!(a.engine.state().head, head);
    // The importing device's folder has no copy, and its index no entry for it.
    assert!(a.fs.content(&path("docs/new.bin")).is_none());
    assert!(!a.engine.state().base.contains_key(&node));

    let mut out = Vec::new();
    oxisoft_drive_testkit::block_on(a.engine.export_file(node, |bytes| {
        out.extend_from_slice(bytes);
        Ok(())
    }))
    .unwrap();
    assert_eq!(out, big);

    // Another device downloads it like any upload.
    b.sync().unwrap();
    assert_eq!(
        b.fs.content(&path("docs/new.bin")).as_deref(),
        Some(&big[..])
    );

    let head = a.engine.state().head;
    let one = |max: usize| -> Result<Vec<u8>, FsError> { Ok(b"x"[..1.min(max)].to_vec()) };
    for (parent, name, expected) in [
        (Some(docs), "new.bin", FsError::AlreadyExists),
        (Some(docs), "old.txt", FsError::AlreadyExists),
        (Some(old), "x.txt", FsError::NotFound),
        (
            Some(oxisoft_drive_proto::NodeId::from_bytes([0xee; 16])),
            "x.txt",
            FsError::NotFound,
        ),
    ] {
        let name = oxisoft_drive_proto::Name::new(name).unwrap();
        let result =
            oxisoft_drive_testkit::block_on(a.engine.import_file(parent, name, 0, false, one));
        assert_eq!(result, Err(EngineError::Fs(expected)));
    }
    let failed = oxisoft_drive_testkit::block_on(a.engine.import_file(
        None,
        oxisoft_drive_proto::Name::new("broken.txt").unwrap(),
        0,
        false,
        |_| Err(FsError::Io("unreadable".into())),
    ));
    assert_eq!(
        failed,
        Err(EngineError::Fs(FsError::Io("unreadable".into())))
    );
    assert_eq!(a.engine.state().head, head, "nothing committed");

    // At the root, and the name is then taken there.
    let root_file = oxisoft_drive_testkit::block_on(a.engine.import_file(
        None,
        oxisoft_drive_proto::Name::new("top.txt").unwrap(),
        0,
        true,
        one,
    ));
    assert!(root_file.is_ok());
    b.sync().unwrap();
    assert_eq!(b.fs.content(&path("top.txt")).as_deref(), Some(&b"x"[..]));
    a.sync().unwrap();
    assert_eq!(a.fs.content(&path("top.txt")).as_deref(), Some(&b"x"[..]));
    assert_eq!(
        a.fs.content(&path("docs/new.bin")).as_deref(),
        Some(&big[..]),
        "a's own folder gets the imports by the usual download"
    );
    // The committed node records the imported size, summed over every block (DR-153: a
    // surviving mutant showed nothing checked it).
    assert!(
        matches!(
            a.engine.state().remote.get(&node).map(|entry| &entry.node.kind),
            Some(oxisoft_drive_core::RemoteKind::File { size, .. }) if *size == big.len() as u64
        ),
        "imported size recorded"
    );
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the reader `import_file` takes is fallible"
)]
fn one_byte(max: usize) -> Result<Vec<u8>, oxisoft_drive_core::FsError> {
    Ok(b"x"[..1.min(max)].to_vec())
}

fn name(text: &str) -> oxisoft_drive_proto::Name {
    oxisoft_drive_proto::Name::new(text).unwrap()
}

/// `listing` (what the bridge's `list` answers from) is the replayed collection of the last
/// sync, without keys (DR-156: a `Default` listing survived).
#[test]
fn listing_shows_the_synced_entries_without_keys() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    a.fs.write(&path("docs/a.txt"), b"a");
    a.sync().unwrap();
    let listing = a.engine.listing();
    assert_eq!(listing.head, a.engine.state().head);
    assert!(listing.head.is_some());
    let mut names: Vec<&str> = listing
        .entries
        .values()
        .map(|entry| entry.node.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["a.txt", "docs"]);
}

/// An import reads the server's news first: a name another device took since this
/// device's last sync is already taken (DR-156: a no-op `refresh_remote` survived), and a
/// name taken only in ANOTHER folder is free (the `parent` check of `import_place`).
#[test]
fn an_import_checks_the_name_against_the_newest_remote_in_its_own_folder() {
    use oxisoft_drive_core::{EngineError, FsError};
    let world = World::new(FsRules::default(), 2);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("docs/old.txt"), b"old");
    a.sync().unwrap();
    b.sync().unwrap();
    b.fs.write(&path("fresh.txt"), b"from b");
    b.sync().unwrap();

    let taken = oxisoft_drive_testkit::block_on(a.engine.import_file(
        None,
        name("fresh.txt"),
        0,
        false,
        one_byte,
    ));
    assert_eq!(taken, Err(EngineError::Fs(FsError::AlreadyExists)));

    // docs/old.txt does not take the root's old.txt.
    let commits = world.server.calls(ServerOp::CommitsAfter);
    let appends = world.server.calls(ServerOp::Append);
    let node = oxisoft_drive_testkit::block_on(a.engine.import_file(
        None,
        name("old.txt"),
        0,
        false,
        one_byte,
    ))
    .unwrap();
    // No race: one refresh and one commit, never a second refresh before the first try.
    assert_eq!(world.server.calls(ServerOp::CommitsAfter) - commits, 1);
    assert_eq!(world.server.calls(ServerOp::Append) - appends, 1);
    b.sync().unwrap();
    assert_eq!(b.fs.content(&path("old.txt")).as_deref(), Some(&b"x"[..]));
    assert_eq!(
        b.fs.content(&path("docs/old.txt")).as_deref(),
        Some(&b"old"[..])
    );
    assert!(a.engine.state().remote.contains_key(&node));
}

/// An import whose first commit loses the race refreshes and checks the place again: a rival
/// that took the name makes it `AlreadyExists`, any other rival commit is merely retried
/// (DR-156: the retry branch's refresh + re-check was never exercised).
#[test]
fn an_import_that_loses_the_commit_race_checks_the_place_again() {
    use oxisoft_drive_core::{EngineError, FsError};
    use std::sync::{Arc, Mutex};

    let world = World::new(FsRules::default(), 2);
    let mut a = world.device(0).unwrap();
    let b = Arc::new(Mutex::new(world.device(1).unwrap()));
    a.sync().unwrap();

    for (import, rival, expected_ok) in [
        ("mine.txt", "other.txt", true),
        ("same.txt", "same.txt", false),
    ] {
        let appends = world.server.calls(ServerOp::Append);
        b.lock().unwrap().fs.write(&path(rival), b"from b");
        let inside = Arc::clone(&b);
        // Right before a's first append, b commits. a's import before that append: the
        // refresh (one CommitsAfter), then Missing + PutChunk for its one chunk.
        world.server.interleave_after(
            3,
            Box::new(move || {
                assert_eq!(inside.lock().unwrap().sync().unwrap().commits, 1);
            }),
        );
        let result = oxisoft_drive_testkit::block_on(a.engine.import_file(
            None,
            name(import),
            0,
            false,
            one_byte,
        ));
        world.server.cancel_failures();
        if expected_ok {
            assert!(result.is_ok(), "{result:?}");
        } else {
            assert_eq!(result, Err(EngineError::Fs(FsError::AlreadyExists)));
        }
        // b's commit, then a's lost first append (and its winning retry).
        assert_eq!(
            world.server.calls(ServerOp::Append) - appends,
            if expected_ok { 3 } else { 2 }
        );
    }
    a.sync().unwrap();
    let mut b = Arc::try_unwrap(b).unwrap().into_inner().unwrap();
    b.sync().unwrap();
    assert_eq!(a.tree(), b.tree());
    assert_eq!(b.fs.content(&path("mine.txt")).as_deref(), Some(&b"x"[..]));
    assert_eq!(
        b.fs.content(&path("same.txt")).as_deref(),
        Some(&b"from b"[..])
    );
    assert_eq!(
        b.fs.content(&path("other.txt")).as_deref(),
        Some(&b"from b"[..])
    );
}

/// An import into a full account pauses content uploads like a sync does; an import failing
/// for another server reason leaves an existing pause as it is (DR-156: the `full()` guard).
#[test]
fn an_import_into_a_full_account_pauses_uploads() {
    use oxisoft_drive_core::{EngineError, ServerError};
    use oxisoft_drive_proto::api::StorageSource;

    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    a.sync().unwrap();
    world.server.set_full(Some(ServerError::QuotaExceeded));
    assert_eq!(a.engine.full(), None);
    let result = oxisoft_drive_testkit::block_on(a.engine.import_file(
        None,
        name("big.txt"),
        0,
        false,
        one_byte,
    ));
    assert!(matches!(result, Err(EngineError::Server(_))), "{result:?}");
    assert_eq!(a.engine.full(), Some(StorageSource::Account));

    world.server.set_full(None);
    world
        .server
        .fail_next(ServerOp::Missing, ServerFailure::Unavailable);
    let result = oxisoft_drive_testkit::block_on(a.engine.import_file(
        None,
        name("big.txt"),
        0,
        false,
        one_byte,
    ));
    world.server.cancel_failures();
    assert!(matches!(result, Err(EngineError::Server(_))), "{result:?}");
    assert_eq!(a.engine.full(), Some(StorageSource::Account), "pause kept");
}

/// On a case-insensitive folder an import whose name differs from a live entry only in case
/// is taken, while a really different name is free (DR-156: `import_place`'s folded-name
/// comparison, `==` -> `!=` survived).
#[test]
fn an_import_on_a_case_insensitive_folder_compares_folded_names() {
    use oxisoft_drive_core::{EngineError, FsError};
    let rules = FsRules {
        case_insensitive: true,
        ..FsRules::default()
    };
    let world = World::new(rules, 1);
    let mut a = world.device(0).unwrap();
    a.fs.write(&path("Notes.txt"), b"n");
    a.sync().unwrap();

    let taken = oxisoft_drive_testkit::block_on(a.engine.import_file(
        None,
        name("NOTES.txt"),
        0,
        false,
        one_byte,
    ));
    assert_eq!(taken, Err(EngineError::Fs(FsError::AlreadyExists)));

    let node = oxisoft_drive_testkit::block_on(a.engine.import_file(
        None,
        name("other.txt"),
        0,
        false,
        one_byte,
    ))
    .unwrap();
    assert!(a.engine.state().remote.contains_key(&node));
}

/// A file moved and edited between two syncs (also what a new file taking a deleted file's
/// inode looks like, DR-153) carries its new content to the other device, not only the name.
#[test]
fn a_moved_and_edited_file_carries_its_new_content() {
    let world = World::new(FsRules::default(), 2);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("old.txt"), b"the old content, longer than the new");
    a.sync().unwrap();
    b.sync().unwrap();
    a.fs.move_entry(&path("old.txt"), &path("new.txt"));
    a.fs.write(&path("new.txt"), b"new bytes");
    a.sync().unwrap();
    b.sync().unwrap();
    a.sync().unwrap();
    assert_eq!(
        b.fs.content(&path("new.txt")).as_deref(),
        Some(&b"new bytes"[..])
    );
    assert!(b.fs.content(&path("old.txt")).is_none());
}
