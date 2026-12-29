//! The engine's device list pass (DR-137, `docs/device-list.md` part 1): a device follows the
//! account-signed list the server serves, remembers it across restarts, refuses an older one
//! (and then syncs nothing until a pass accepts a list), and still reads the commits a revoked
//! device made before its revoke.
//!
//! The lists come from the real service (signed by the test account); an in-memory server
//! serves whichever one a test picks, like a malicious server could.

#![cfg(test)]

use oxisoft_drive_core::{AccountTrust, DeviceListError, EngineError, FsRules, RelPath};
use oxisoft_drive_proto::api::Devices;
use oxisoft_drive_proto::{DeviceId, DeviceList, Signed};
use oxisoft_drive_testkit::{
    ACCOUNT, Device, MemServer, ServiceServer, World, account_signing_key, block_on,
    http_server::device_key,
};

fn path(text: &str) -> RelPath {
    RelPath::parse(text).unwrap()
}

fn device(number: usize) -> DeviceId {
    DeviceId::from_key(&device_key(number).verifying_key())
}

/// The account's list naming devices 0 and 1, then the list after device 1's revoke.
fn lists() -> (Devices, Devices) {
    let service = ServiceServer::sqlite(1).unwrap();
    let before = block_on(oxisoft_drive_core::DevicesApi::devices(&service)).unwrap();
    service.revoke(device(1)).unwrap();
    let after = block_on(oxisoft_drive_core::DevicesApi::devices(&service)).unwrap();
    (before, after)
}

/// The signed list the device remembers (its certificates are kept in list order).
fn remembered(device: &Device) -> Option<&Signed<DeviceList>> {
    device
        .engine
        .state()
        .devices
        .as_ref()
        .map(|devices| &devices.list)
}

fn world() -> World<MemServer> {
    World::new(FsRules::default(), 1).with_account(AccountTrust {
        account: ACCOUNT,
        key: account_signing_key().verifying_key(),
    })
}

#[test]
fn a_device_follows_and_remembers_the_signed_list() {
    let (before, after) = lists();
    let world = world();
    world.server.inner().set_devices(before.clone());
    let mut a = world.device(0).unwrap();

    let report = a.devices_pass().unwrap();
    assert!(report.changed);
    assert_eq!((report.trusted, report.revoked), (2, 0));
    assert_eq!(remembered(&a), Some(&before.list));
    let again = a.devices_pass().unwrap();
    assert!(!again.changed, "the same list is no change");
    assert_eq!(again.version, report.version);

    world.server.inner().set_devices(after.clone());
    let report = a.devices_pass().unwrap();
    assert!(report.changed);
    assert!(report.version > again.version);
    assert_eq!((report.trusted, report.revoked), (1, 1));
    assert!(a.engine.revoked().contains_key(&device(1)));
    assert_eq!(remembered(&a), Some(&after.list));

    // A restart follows the remembered list before any pass.
    world.reopen(&mut a).unwrap();
    assert!(a.engine.revoked().contains_key(&device(1)));
    a.sync().unwrap();
}

#[test]
fn an_older_list_is_refused_and_stops_syncing() {
    let (before, after) = lists();
    let world = world();
    world.server.inner().set_devices(after.clone());
    let mut a = world.device(0).unwrap();
    a.devices_pass().unwrap();
    a.sync().unwrap();

    // The server rolls the list back to one in which device 1 is still trusted.
    world.server.inner().set_devices(before);
    let refused = a.devices_pass().unwrap_err();
    assert!(
        matches!(refused, EngineError::DeviceList(DeviceListError::List(_))),
        "{refused:?}"
    );
    assert_eq!(remembered(&a), Some(&after.list), "kept");
    assert!(a.engine.revoked().contains_key(&device(1)), "map kept");
    assert_eq!(a.sync().unwrap_err(), refused, "nothing syncs");

    // An honest list again: syncing resumes.
    world.server.inner().set_devices(after);
    assert!(!a.devices_pass().unwrap().changed);
    a.sync().unwrap();
}

#[test]
fn a_revoked_devices_earlier_commits_still_reach_a_new_device() {
    let (_, after) = lists();
    let world = world();
    let mut b = world.device(1).unwrap();
    b.fs.write(&path("from-b.txt"), b"written before the revoke");
    b.sync().unwrap();

    // Device 1 is revoked; a new device trusts only what the list says.
    world.server.inner().set_devices(after);
    let mut c = world.device(2).unwrap();
    let report = c.devices_pass().unwrap();
    assert_eq!((report.trusted, report.revoked), (1, 1));
    c.sync().unwrap();
    assert_eq!(
        c.tree().get(&path("from-b.txt")),
        Some(&Some(b"written before the revoke".to_vec()))
    );
}

#[test]
fn a_pass_needs_the_account_key() {
    let world = World::new(FsRules::default(), 1);
    let mut a = world.device(0).unwrap();
    assert_eq!(a.devices_pass().unwrap_err(), EngineError::NoAccountKey);
    a.sync().unwrap();
}

#[test]
fn a_server_failure_fails_the_pass_but_not_syncing() {
    let (before, _) = lists();
    let world = world();
    let mut a = world.device(0).unwrap();
    // The memory server has no list yet: NotFound.
    assert!(matches!(
        a.devices_pass().unwrap_err(),
        EngineError::Server(_)
    ));
    a.sync().unwrap();
    world.server.inner().set_devices(before);
    a.devices_pass().unwrap();
}
