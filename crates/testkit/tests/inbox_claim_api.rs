//! Core's [`InboxClaimApi`] on the real service (DR-123): the claiming side lists nothing
//! while the inbox is empty, a delete of an unknown item is `NotFound`, and a collection the
//! account doesn't own is refused rather than listed.
//!
//! [`ServiceServer`] runs each call on its own runtime and hands back a ready future, so these
//! are plain tests that poll it once.

use oxisoft_drive_core::{InboxClaimApi, ServerError};
use oxisoft_drive_proto::{CollectionId, InboxItemId};
use oxisoft_drive_testkit::COLLECTION;
use oxisoft_drive_testkit::ServiceServer;

/// The output of a future that is ready at once.
#[expect(
    clippy::panic,
    reason = "a pending ServiceServer call is a test failure"
)]
fn now<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("a ServiceServer call is ready at once"),
    }
}

#[test]
fn an_empty_inbox_lists_nothing_and_deletes_nothing() {
    let server = ServiceServer::sqlite(1).unwrap();
    let listed = now(server.inbox_items(COLLECTION, None, 50)).unwrap();
    assert_eq!(listed.items, Vec::new());
    let after = Some((1_000, InboxItemId::from_bytes([0xff; 16])));
    assert_eq!(
        now(server.inbox_items(COLLECTION, after, 50))
            .unwrap()
            .items,
        Vec::new()
    );
    assert_eq!(
        now(server.delete_inbox_item(COLLECTION, InboxItemId::from_bytes([7; 16]))),
        Err(ServerError::NotFound)
    );
}

#[test]
fn another_collection_is_not_listed() {
    let server = ServiceServer::sqlite(1).unwrap();
    let foreign = CollectionId::from_bytes([0x42; 16]);
    assert!(now(server.inbox_items(foreign, None, 50)).is_err());
    assert!(now(server.delete_inbox_item(foreign, InboxItemId::from_bytes([7; 16]))).is_err());
}
