//! A malicious server against the signed device list (DR-137, `docs/device-list.md` part 1):
//! the server serves one victim the account's list from before a revoke while everyone else
//! gets the real one. A victim that already followed the revoke refuses the old list, also
//! after a restart, and syncs nothing until the server serves a list it can accept. A victim
//! that never saw the newer list can't tell the old one is stale: that is withholding, which
//! the head attestations' freshness age shows (DR-136), not a rollback.

#![cfg(test)]

use oxisoft_drive_core::{AccountTrust, DeviceListError, DevicesApi, EngineError, FsRules};
use oxisoft_drive_proto::DeviceId;
use oxisoft_drive_proto::api::Devices;
use oxisoft_drive_testkit::{
    ACCOUNT, Device, MaliciousServer, ServiceServer, World, account_signing_key, block_on,
    http_server::device_key,
};

type Dev = Device<MaliciousServer>;

fn device(number: usize) -> DeviceId {
    DeviceId::from_key(&device_key(number).verifying_key())
}

/// The account's list naming devices 0 and 1, then the list after device 1's revoke.
fn lists() -> (Devices, Devices) {
    let service = ServiceServer::sqlite(1).unwrap();
    let before = block_on(DevicesApi::devices(&service)).unwrap();
    service.revoke(device(1)).unwrap();
    let after = block_on(DevicesApi::devices(&service)).unwrap();
    (before, after)
}

/// A malicious server serving the real list `after`, device 0 its victim, following the
/// account's list.
fn world(after: &Devices) -> (World<MaliciousServer>, MaliciousServer, Dev) {
    let server = MaliciousServer::new();
    server.main().set_devices(after.clone());
    let world =
        World::with_server(FsRules::default(), 1, server.clone()).with_account(AccountTrust {
            account: ACCOUNT,
            key: account_signing_key().verifying_key(),
        });
    world.set_view(0, server.victim(device(0)));
    let victim = world.device(0).unwrap();
    (world, server, victim)
}

fn refused_as_rollback(error: &EngineError) -> bool {
    matches!(error, EngineError::DeviceList(DeviceListError::List(_)))
}

#[test]
fn a_victim_that_followed_the_revoke_refuses_the_old_list() {
    let (before, after) = lists();
    let (world, server, mut victim) = world(&after);
    let report = victim.devices_pass().unwrap();
    assert_eq!((report.trusted, report.revoked), (1, 1));
    victim.sync().unwrap();

    // The server shows the victim the list in which device 1 is still trusted ...
    server.serve_victim_devices(Some(before));
    let refused = victim.devices_pass().unwrap_err();
    assert!(refused_as_rollback(&refused), "{refused:?}");
    assert_eq!(victim.sync().unwrap_err(), refused, "nothing syncs");
    assert!(victim.engine.revoked().contains_key(&device(1)), "map kept");
    // ... while everyone else still gets the real one.
    let honest = block_on(DevicesApi::devices(&server)).unwrap();
    assert_eq!(honest.list, after.list);

    // A restart does not forget the newer list: the old one is refused again.
    world.reopen(&mut victim).unwrap();
    assert!(victim.engine.revoked().contains_key(&device(1)));
    let again = victim.devices_pass().unwrap_err();
    assert!(refused_as_rollback(&again), "{again:?}");

    // The real list again: syncing resumes, nothing changed.
    server.serve_victim_devices(None);
    assert!(!victim.devices_pass().unwrap().changed);
    victim.sync().unwrap();
}

#[test]
fn a_victim_that_never_saw_the_revoke_cannot_tell_the_old_list_is_stale() {
    let (before, after) = lists();
    let (_world, server, mut victim) = world(&after);
    server.serve_victim_devices(Some(before.clone()));

    // Withholding, not a rollback: the list is genuine, just old.
    let report = victim.devices_pass().unwrap();
    assert_eq!((report.trusted, report.revoked), (2, 0));
    assert!(!victim.engine.revoked().contains_key(&device(1)));

    // Once the real list reaches it, the victim follows the revoke and never goes back.
    server.serve_victim_devices(None);
    let report = victim.devices_pass().unwrap();
    assert!(report.changed);
    assert_eq!((report.trusted, report.revoked), (1, 1));
    server.serve_victim_devices(Some(before));
    let refused = victim.devices_pass().unwrap_err();
    assert!(refused_as_rollback(&refused), "{refused:?}");
}
