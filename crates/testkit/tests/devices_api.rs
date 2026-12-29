//! Core's [`DevicesApi`] on the in-memory servers and the real service (DR-137): the memory
//! server serves whatever list it was given, [`Flaky`] injects failures, and the real service
//! serves an account-signed list that [`verify_devices`] accepts, before and after a revoke,
//! with the revoked device's certificate still given.
//!
//! [`ServiceServer`] runs each call on its own runtime and hands back a ready future, so these
//! are plain tests that poll it once (the in-memory servers answer at once too).

use oxisoft_drive_core::{DevicesApi, DevicesInput, ServerError, verify_devices};
use oxisoft_drive_proto::DeviceId;
use oxisoft_drive_testkit::http_server::device_key;
use oxisoft_drive_testkit::{
    ACCOUNT, Flaky, MemServer, ServerFailure, ServerOp, ServiceServer, account_signing_key,
};

/// The output of a future that is ready at once.
#[expect(clippy::panic, reason = "a pending call is a test failure")]
fn now<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("a test server call is ready at once"),
    }
}

fn device(number: usize) -> DeviceId {
    DeviceId::from_key(&device_key(number).verifying_key())
}

#[test]
fn the_memory_server_serves_what_it_was_given() {
    let server = MemServer::new();
    assert_eq!(now(server.devices()), Err(ServerError::NotFound));
    let real = ServiceServer::sqlite(1).unwrap();
    let given = now(real.devices()).unwrap();
    server.set_devices(given.clone());
    assert_eq!(now(server.devices()), Ok(given));
}

#[test]
fn flaky_fails_the_call_on_demand() {
    let real = ServiceServer::sqlite(1).unwrap();
    let given = now(real.devices()).unwrap();
    let server = Flaky::new(MemServer::new());
    server.inner().set_devices(given.clone());
    server.fail_next(ServerOp::Devices, ServerFailure::Unavailable);
    assert!(matches!(
        now(server.devices()),
        Err(ServerError::Unavailable(_))
    ));
    assert_eq!(now(server.devices()), Ok(given));
    assert_eq!(server.calls(ServerOp::Devices), 2);
}

#[test]
fn the_service_serves_a_list_that_verifies_before_and_after_a_revoke() {
    let server = ServiceServer::sqlite(1).unwrap();
    let account_key = account_signing_key().verifying_key();
    let first = now(server.devices()).unwrap();
    let verified = verify_devices(DevicesInput {
        account: ACCOUNT,
        account_key: &account_key,
        fetched: &first,
        remembered: None,
    })
    .unwrap();
    assert!(verified.changed);
    assert!(verified.trusted.contains_key(&device(0)));
    assert!(verified.trusted.contains_key(&device(1)));
    assert!(verified.revoked.is_empty());

    server.revoke(device(1)).unwrap();
    let second = now(server.devices()).unwrap();
    let verified = verify_devices(DevicesInput {
        account: ACCOUNT,
        account_key: &account_key,
        fetched: &second,
        remembered: Some(&first),
    })
    .unwrap();
    assert!(verified.changed);
    assert!(verified.trusted.contains_key(&device(0)));
    assert!(!verified.trusted.contains_key(&device(1)));
    // The revoked device's key stays known: its old commits must still verify.
    assert_eq!(
        verified.revoked.get(&device(1)),
        Some(&device_key(1).verifying_key())
    );
    // Its certificate is given by the service itself, not only kept from the first list.
    let fresh = verify_devices(DevicesInput {
        account: ACCOUNT,
        account_key: &account_key,
        fetched: &second,
        remembered: None,
    })
    .unwrap();
    assert_eq!(fresh.revoked, verified.revoked);

    // The old list given again after the revoke: a rollback, refused.
    assert!(
        verify_devices(DevicesInput {
            account: ACCOUNT,
            account_key: &account_key,
            fetched: &first,
            remembered: Some(&verified.remember),
        })
        .is_err()
    );
}
