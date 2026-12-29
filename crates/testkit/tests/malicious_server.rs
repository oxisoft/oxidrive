//! A malicious server against three devices (DR-136, `docs/head-attestations.md`): freezing
//! or forking one victim is caught by the victim (and, for a fork, by the others) within one
//! attestation pass after an honest device attests past the split; the victim writes nothing
//! after the alarm; a server that also hides the attestations only lets the freshness age
//! grow; an honest server raises nothing.

#![cfg(test)]

use oxisoft_drive_core::{
    ATTEST_EVERY_MS, Alarm, Clock, EngineError, FsRules, HeadsReport, RelPath,
};
use oxisoft_drive_proto::DeviceId;
use oxisoft_drive_testkit::{COLLECTION, Device, MaliciousServer, World, block_on};

type Dev = Device<MaliciousServer>;

fn path(text: &str) -> RelPath {
    RelPath::parse(text).unwrap()
}

fn id(number: usize) -> DeviceId {
    DeviceId::from_key(&World::<MaliciousServer>::signing_key(number).verifying_key())
}

fn pass(device: &mut Dev) -> Result<HeadsReport, EngineError> {
    block_on(device.engine.attest_pass())
}

/// Three devices on one malicious server, device 2 the victim; all synced one commit and
/// attested it.
fn world() -> (World<MaliciousServer>, MaliciousServer, [Dev; 3]) {
    let server = MaliciousServer::new();
    let world = World::with_server(FsRules::default(), 2, server.clone());
    world.set_view(2, server.victim(id(2)));
    let mut devices = [0, 1, 2].map(|number| world.device(number).unwrap());
    devices[0].fs.write(&path("notes.txt"), b"hello");
    for device in &mut devices {
        device.sync().unwrap();
    }
    for device in &mut devices {
        pass(device).unwrap();
    }
    (world, server, devices)
}

#[test]
fn an_honest_server_raises_nothing() {
    let (world, _server, mut devices) = world();
    for round in 0..4 {
        for (number, device) in devices.iter_mut().enumerate() {
            device
                .fs
                .write(&path(&format!("d{number}-{round}.txt")), b"x");
            device.sync().unwrap();
            // Own and already-known heads are no garbage: a healthy pass logs no warning.
            assert_eq!(pass(device).unwrap().dropped, 0);
        }
        world.clock.advance(ATTEST_EVERY_MS);
    }
    for device in &mut devices {
        device.sync().unwrap();
        pass(device).unwrap();
    }
    let trees: Vec<_> = devices.iter().map(Dev::tree).collect();
    assert!(trees.windows(2).all(|pair| pair[0] == pair[1]));
    for device in &mut devices {
        assert_eq!(device.engine.halted(), None);
        assert!(pass(device).unwrap().confirmed_ms.is_some());
    }
}

#[test]
fn a_frozen_victim_raises_withholding_and_writes_nothing() {
    let (_world, server, [mut a, _b, mut c]) = world();
    server.freeze(COLLECTION);
    a.fs.write(&path("hidden.txt"), b"x");
    a.sync().unwrap();
    pass(&mut a).unwrap();
    // The victim sees "nothing new" from the server ...
    c.sync().unwrap();
    assert_eq!(c.engine.state().head.map(|head| head.seq), Some(1));
    // ... but a's signed head says seq 2 exists.
    let alarm = Alarm::Withheld {
        device: id(0),
        seq: 2,
        ours: Some(1),
    };
    assert_eq!(pass(&mut c).unwrap_err(), EngineError::Halted(alarm));
    c.fs.write(&path("local.txt"), b"y");
    assert_eq!(c.sync(), Err(EngineError::Halted(alarm)));
    assert_eq!(server.main().commits(COLLECTION).len(), 2, "nothing from c");
    assert!(c.fs.content(&path("hidden.txt")).is_none());
}

#[test]
fn a_frozen_victim_whose_evidence_is_hidden_sees_its_freshness_age_grow() {
    let (world, server, [mut a, mut b, mut c]) = world();
    let confirmed = pass(&mut c).unwrap().confirmed_ms.unwrap();
    server.freeze(COLLECTION);
    server.hide_attestations(true);
    for hour in 0..3 {
        a.fs.write(&path(&format!("hidden-{hour}.txt")), b"x");
        a.sync().unwrap();
        pass(&mut a).unwrap();
        b.sync().unwrap();
        pass(&mut b).unwrap();
        world.clock.advance(60 * 60 * 1000);
        c.sync().unwrap();
        let report = pass(&mut c).unwrap();
        // No evidence reaches c: no alarm, and nobody confirms its head any more.
        assert!(
            report.confirmed_ms.is_none_or(|ms| ms <= confirmed),
            "{report:?}"
        );
    }
    assert_eq!(c.engine.halted(), None);
    assert!(world.clock.now_ms() - confirmed >= 3 * 60 * 60 * 1000);
}

/// After the fork the victim and device a each commit a different seq 2 on their own chain.
fn forked() -> (MaliciousServer, Dev, Dev, Dev) {
    let (_world, server, [a, b, c]) = world();
    server.fork();
    (server, a, b, c)
}

fn commit(device: &mut Dev, name: &str) {
    device.fs.write(&path(name), name.as_bytes());
    device.sync().unwrap();
}

#[test]
fn a_forked_victim_raises_the_fork_once_an_honest_device_attests_past_it() {
    let (server, mut a, mut b, mut c) = forked();
    commit(&mut a, "main.txt");
    assert!(pass(&mut a).unwrap().published);
    commit(&mut c, "victim.txt");
    // Both chains verify on their own: seq 2 differs.
    let ours = c.engine.state().chain[&2];
    let theirs = a.engine.state().chain[&2];
    assert_ne!(ours, theirs);
    assert_eq!(server.branch().unwrap().commits(COLLECTION).len(), 2);
    let alarm = Alarm::Fork {
        device: id(0),
        seq: 2,
        attested: theirs,
        ours,
    };
    assert_eq!(pass(&mut c).unwrap_err(), EngineError::Halted(alarm));
    // Halted, it still published its verified head once; nothing more lands on its branch.
    assert_eq!(c.engine.last_published().map(|head| head.hash), Some(ours));
    c.fs.write(&path("after.txt"), b"z");
    assert_eq!(c.sync(), Err(EngineError::Halted(alarm)));
    assert_eq!(server.branch().unwrap().commits(COLLECTION).len(), 2);
    assert!(c.fs.content(&path("main.txt")).is_none());
    // That head is how the others learn about the fork.
    b.sync().unwrap();
    assert_eq!(b.engine.halted(), None);
    let seen = Alarm::Fork {
        device: id(2),
        seq: 2,
        attested: ours,
        ours: theirs,
    };
    assert_eq!(pass(&mut b).unwrap_err(), EngineError::Halted(seen));
    // Later passes of a halted device publish nothing more.
    for device in [&mut b, &mut c] {
        let before = device.engine.last_published();
        assert!(pass(device).is_err());
        assert_eq!(device.engine.last_published(), before);
    }
}

#[test]
fn the_others_raise_the_fork_when_the_victim_attests_its_branch_first() {
    let (_server, mut a, mut b, mut c) = forked();
    commit(&mut c, "victim.txt");
    assert!(
        pass(&mut c).unwrap().published,
        "nobody attested past seq 1 yet"
    );
    commit(&mut a, "main.txt");
    let ours = a.engine.state().chain[&2];
    let theirs = c.engine.state().chain[&2];
    let alarm = Alarm::Fork {
        device: id(2),
        seq: 2,
        attested: theirs,
        ours,
    };
    assert_eq!(pass(&mut a).unwrap_err(), EngineError::Halted(alarm));
    b.sync().unwrap();
    assert_eq!(pass(&mut b).unwrap_err(), EngineError::Halted(alarm));
    // Halted, a and b still published their head: the victim learns about the fork too.
    let Err(EngineError::Halted(Alarm::Fork {
        device,
        seq: 2,
        attested,
        ours: victims,
    })) = pass(&mut c)
    else {
        panic!("the victim must see the fork");
    };
    assert!(device == id(0) || device == id(1));
    assert_eq!((attested, victims), (ours, theirs));
    // a's local change stays on disk, uncommitted.
    a.fs.write(&path("later.txt"), b"l");
    assert_eq!(a.sync(), Err(EngineError::Halted(alarm)));
}
