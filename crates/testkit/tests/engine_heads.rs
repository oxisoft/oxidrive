//! The engine's head attestation pass (DR-136, `docs/head-attestations.md`): devices publish
//! their head after it moved and as a heartbeat, confirm each other's view, survive the honest
//! race with one extra refresh, and halt the collection on signed fork or withholding
//! evidence. A failed publish never fails the pass.

#![cfg(test)]

use oxisoft_drive_core::{ATTEST_EVERY_MS, Alarm, EngineError, FsRules, RelPath};
use oxisoft_drive_crypto::hash::Digest;
use oxisoft_drive_proto::{CommitHash, DEVICE_FORMAT, DeviceId, HeadAttestation, Signed};
use oxisoft_drive_testkit::{COLLECTION, Device, ServerFailure, ServerOp, World, block_on};

fn path(text: &str) -> RelPath {
    RelPath::parse(text).unwrap()
}

fn id(number: usize) -> DeviceId {
    DeviceId::from_key(
        &World::<oxisoft_drive_testkit::MemServer>::signing_key(number).verifying_key(),
    )
}

/// What the server stores as device `number`'s latest attestation: (seq, time).
fn stored(world: &World, number: usize) -> Option<(u64, u64)> {
    world
        .server
        .inner()
        .stored_attestations(COLLECTION)
        .iter()
        .filter_map(|signed| signed.decode_unverified().ok())
        .find(|stated| stated.device == id(number))
        .map(|stated| (stated.seq, stated.time_ms))
}

/// Posts an attestation signed by device `number` straight to the (unchecking) server.
fn forge(world: &World, number: usize, seq: u64, hash: CommitHash, time_ms: u64) {
    let signed = Signed::sign(
        &World::<oxisoft_drive_testkit::MemServer>::signing_key(number),
        &HeadAttestation {
            format: DEVICE_FORMAT,
            collection: COLLECTION,
            seq,
            hash,
            device: id(number),
            time_ms,
        },
    );
    block_on(oxisoft_drive_core::HeadAttestApi::attest(
        world.server.inner(),
        COLLECTION,
        &signed,
    ))
    .unwrap();
}

fn pass(device: &mut Device) -> Result<oxisoft_drive_core::HeadsReport, EngineError> {
    block_on(device.engine.attest_pass())
}

/// Two devices that both synced one commit.
fn synced() -> (World, Device, Device) {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    a.fs.write(&path("notes.txt"), b"hello");
    a.sync().unwrap();
    b.sync().unwrap();
    (world, a, b)
}

#[test]
fn devices_publish_and_confirm_each_other() {
    let (world, mut a, mut b) = synced();
    let first = pass(&mut a).unwrap();
    assert!(first.published, "{first:?}");
    assert_eq!(first.confirmed_ms, None, "nobody confirmed a yet");
    assert_eq!(stored(&world, 0).map(|(seq, _)| seq), Some(1));
    let now = oxisoft_drive_core::Clock::now_ms(&*world.clock);
    let seen = pass(&mut b).unwrap();
    assert_eq!(seen.confirmed_ms, Some(now), "{seen:?}");
    assert_eq!(seen.dropped, 0);
    assert!(pass(&mut a).unwrap().confirmed_ms.is_some());
}

#[test]
fn a_device_publishes_when_its_head_moves_or_the_heartbeat_is_due() {
    // Design §1: the heartbeat is every 15 minutes (pinned: the steps below follow the constant).
    assert_eq!(ATTEST_EVERY_MS, 15 * 60 * 1000);
    let (world, mut a, _b) = synced();
    assert!(pass(&mut a).unwrap().published);
    assert!(!pass(&mut a).unwrap().published, "not on every pass");
    world.clock.advance(ATTEST_EVERY_MS - 1);
    assert!(!pass(&mut a).unwrap().published);
    world.clock.advance(1);
    assert!(pass(&mut a).unwrap().published, "heartbeat");
    // A new commit moves the head: published at once.
    a.fs.write(&path("more.txt"), b"x");
    a.sync().unwrap();
    assert!(pass(&mut a).unwrap().published);
    assert_eq!(stored(&world, 0).map(|(seq, _)| seq), Some(2));
}

#[test]
fn a_failed_publish_is_reported_and_retried() {
    let (world, mut a, _b) = synced();
    world
        .server
        .fail_next(ServerOp::Attest, ServerFailure::Unavailable);
    let failed = pass(&mut a).unwrap();
    assert!(!failed.published);
    assert!(failed.publish_error.is_some());
    assert_eq!(stored(&world, 0), None);
    assert!(pass(&mut a).unwrap().published, "retried next pass");
}

#[test]
fn a_device_ahead_makes_one_more_refresh_and_raises_nothing() {
    let (_world, mut a, mut b) = synced();
    a.fs.write(&path("new.txt"), b"x");
    a.sync().unwrap();
    pass(&mut a).unwrap();
    // b hasn't fetched seq 2 yet: the honest race.
    let report = pass(&mut b).unwrap();
    assert!(report.refreshed, "{report:?}");
    assert!(report.confirmed_ms.is_some());
    assert_eq!(b.engine.state().head.map(|head| head.seq), Some(2));
    assert_eq!(b.engine.halted(), None);
}

#[test]
fn a_different_signed_hash_at_a_known_seq_halts_the_collection() {
    let (world, mut a, mut b) = synced();
    let other = CommitHash(Digest::from_bytes([7; 32]));
    forge(
        &world,
        0,
        1,
        other,
        oxisoft_drive_core::Clock::now_ms(&*world.clock),
    );
    let error = pass(&mut b).unwrap_err();
    let ours = b.engine.state().chain[&1];
    let alarm = Alarm::Fork {
        device: id(0),
        seq: 1,
        attested: other,
        ours,
    };
    assert_eq!(error, EngineError::Halted(alarm));
    assert_eq!(b.engine.halted(), Some(alarm));
    // Halted: nothing syncs, even a change on either side.
    a.fs.write(&path("after.txt"), b"x");
    a.sync().unwrap();
    b.fs.write(&path("local.txt"), b"y");
    assert_eq!(b.sync(), Err(EngineError::Halted(alarm)));
    assert_eq!(pass(&mut b).unwrap_err(), EngineError::Halted(alarm));
    assert!(b.fs.content(&path("after.txt")).is_none());
    assert_eq!(b.engine.state().head.map(|head| head.seq), Some(1));
    // The halt is stored: a restart doesn't lift it.
    world.reopen(&mut b).unwrap();
    assert_eq!(b.engine.halted(), Some(alarm));
    assert_eq!(b.sync(), Err(EngineError::Halted(alarm)));
    assert_eq!(pass(&mut b).unwrap_err(), EngineError::Halted(alarm));
    assert!(b.fs.content(&path("after.txt")).is_none());
    assert_eq!(b.index.snapshot().halted, Some(alarm));
}

#[test]
fn an_alarm_the_index_could_not_store_is_raised_again_after_a_restart() {
    let (world, _a, mut b) = synced();
    let ahead = CommitHash(Digest::from_bytes([8; 32]));
    forge(
        &world,
        0,
        5,
        ahead,
        oxisoft_drive_core::Clock::now_ms(&*world.clock),
    );
    let alarm = Alarm::Withheld {
        device: id(0),
        seq: 5,
        ours: Some(1),
    };
    // The refresh of the extra pass stores nothing new; the evidence + halt transaction fails.
    b.index.fail_next_applies(1);
    assert!(matches!(pass(&mut b), Err(EngineError::Index(_))));
    assert_eq!(b.index.snapshot().halted, None);
    world.reopen(&mut b).unwrap();
    assert_eq!(b.engine.halted(), None, "nothing stored, nothing halted");
    assert_eq!(pass(&mut b).unwrap_err(), EngineError::Halted(alarm));
    world.reopen(&mut b).unwrap();
    assert_eq!(b.engine.halted(), Some(alarm));
}

#[test]
fn a_signed_head_the_server_never_serves_is_withholding() {
    let (world, _a, mut b) = synced();
    let ahead = CommitHash(Digest::from_bytes([8; 32]));
    forge(
        &world,
        0,
        5,
        ahead,
        oxisoft_drive_core::Clock::now_ms(&*world.clock),
    );
    let error = pass(&mut b).unwrap_err();
    assert_eq!(
        error,
        EngineError::Halted(Alarm::Withheld {
            device: id(0),
            seq: 5,
            ours: Some(1),
        })
    );
}

#[test]
fn an_index_older_than_head_attestations_backfills_its_chain() {
    let (world, mut a, mut b) = synced();
    for name in ["two.txt", "three.txt"] {
        a.fs.write(&path(name), b"x");
        a.sync().unwrap();
    }
    b.sync().unwrap();
    let chain = b.engine.state().chain.clone();
    assert_eq!(chain.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
    b.index.forget_chain();
    world.reopen(&mut b).unwrap();
    assert!(b.engine.state().chain.is_empty());
    // a attests an older head honestly: b needs its own hash at seq 2 to compare.
    forge(
        &world,
        0,
        2,
        chain[&2],
        oxisoft_drive_core::Clock::now_ms(&*world.clock),
    );
    let report = pass(&mut b).unwrap();
    assert_eq!(report.backfilled, 3, "{report:?}");
    assert_eq!(b.engine.state().chain, chain);
    assert_eq!(b.index.snapshot().chain, chain);
    assert_eq!(b.engine.halted(), None);
    // The same older head with another hash is a fork, found through the backfilled chain.
    b.index.forget_chain();
    world.reopen(&mut b).unwrap();
    let other = CommitHash(Digest::from_bytes([6; 32]));
    forge(
        &world,
        0,
        2,
        other,
        oxisoft_drive_core::Clock::now_ms(&*world.clock) + 1,
    );
    assert_eq!(
        pass(&mut b).unwrap_err(),
        EngineError::Halted(Alarm::Fork {
            device: id(0),
            seq: 2,
            attested: other,
            ours: chain[&2],
        })
    );
}

#[test]
fn garbage_and_untrusted_attestations_raise_nothing() {
    let (world, _a, mut b) = synced();
    // Device 5 is not trusted (the world trusts 0 and 1).
    forge(&world, 5, 1, CommitHash(Digest::from_bytes([1; 32])), 1);
    let report = pass(&mut b).unwrap();
    assert_eq!(report.dropped, 1);
    assert_eq!(b.engine.halted(), None);
}

#[test]
fn a_device_with_its_whole_chain_fetches_no_commits_and_remembers_the_evidence() {
    let (world, mut a, mut b) = synced();
    pass(&mut a).unwrap();
    let before = world.server.calls(ServerOp::CommitsAfter);
    let report = pass(&mut b).unwrap();
    assert_eq!(report.backfilled, 0, "{report:?}");
    assert_eq!(
        world.server.calls(ServerOp::CommitsAfter),
        before,
        "nothing to backfill, no ahead device: no commit request"
    );
    // a's confirmation is kept (index and engine), so a server that later hides it can't
    // erase the evidence.
    assert_eq!(
        b.engine.state().attested.get(&id(0)).map(|held| held.seq),
        Some(1)
    );
    assert_eq!(
        b.index.snapshot().attested.get(&id(0)).map(|held| held.seq),
        Some(1)
    );
}

#[test]
fn a_backfill_asks_for_exactly_the_commits_below_its_anchor() {
    let (world, mut a, mut b) = synced();
    a.fs.write(&path("two.txt"), b"x");
    a.sync().unwrap();
    b.sync().unwrap();
    let chain = b.engine.state().chain.clone();
    // a moves on (seq 3) without b: the server holds more than b's anchor (its head, seq 2).
    a.fs.write(&path("three.txt"), b"x");
    a.sync().unwrap();
    b.index.forget_chain();
    world.reopen(&mut b).unwrap();
    forge(
        &world,
        0,
        1,
        chain[&1],
        oxisoft_drive_core::Clock::now_ms(&*world.clock),
    );
    let before = world.server.commit_limits().len();
    let report = pass(&mut b).unwrap();
    assert_eq!(report.backfilled, 2, "{report:?}");
    assert_eq!(
        world.server.commit_limits()[before..],
        [2],
        "one request for seq 1..=2, none past the anchor"
    );
}

#[test]
fn a_backfill_longer_than_a_page_fetches_every_page() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    let mut b = world.device(1).unwrap();
    for n in 0..300 {
        a.fs.write(&path("count.txt"), format!("{n}").as_bytes());
        a.sync().unwrap();
    }
    a.fs.write(&path("last.txt"), b"x");
    a.sync().unwrap();
    b.sync().unwrap();
    let chain = b.engine.state().chain.clone();
    assert_eq!(chain.len(), 301);
    b.index.forget_chain();
    world.reopen(&mut b).unwrap();
    forge(
        &world,
        0,
        5,
        chain[&5],
        oxisoft_drive_core::Clock::now_ms(&*world.clock),
    );
    let before = world.server.commit_limits().len();
    let report = pass(&mut b).unwrap();
    assert_eq!(report.backfilled, 301, "{report:?}");
    assert_eq!(b.engine.state().chain, chain);
    assert_eq!(world.server.commit_limits()[before..], [256, 45]);
}
