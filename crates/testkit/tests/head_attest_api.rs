//! Core's [`HeadAttestApi`] on the in-memory servers and the real service (DR-136): the
//! latest attestation per device is kept and served, [`Flaky`] injects failures into both
//! calls, and the service refuses a forged attestation.
//!
//! [`ServiceServer`] runs each call on its own runtime and hands back a ready future, so these
//! are plain tests that poll it once (the in-memory servers answer at once too).

use oxisoft_drive_core::{HeadAttestApi, ServerError};
use oxisoft_drive_crypto::hash::Digest;
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::{
    CollectionId, CommitHash, DEVICE_FORMAT, DeviceId, HeadAttestation, Signed,
};
use oxisoft_drive_testkit::http_server::device_key;
use oxisoft_drive_testkit::{COLLECTION, Flaky, MemServer, ServerFailure, ServerOp, ServiceServer};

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

fn attestation(key: &SigningKey, device: DeviceId, seq: u64) -> Signed<HeadAttestation> {
    Signed::sign(
        key,
        &HeadAttestation {
            format: DEVICE_FORMAT,
            collection: COLLECTION,
            seq,
            hash: CommitHash(Digest::from_bytes(
                [u8::try_from(seq).unwrap_or(u8::MAX); 32],
            )),
            device,
            time_ms: 1_000 + seq,
        },
    )
}

/// Who attests which seq, sorted; `None` if one doesn't decode.
fn seqs(list: &[Signed<HeadAttestation>]) -> Option<Vec<(DeviceId, u64)>> {
    let mut seen = list
        .iter()
        .map(|signed| {
            let stated = signed.decode_unverified().ok()?;
            Some((stated.device, stated.seq))
        })
        .collect::<Option<Vec<_>>>()?;
    seen.sort();
    Some(seen)
}

fn sorted(mut list: Vec<(DeviceId, u64)>) -> Vec<(DeviceId, u64)> {
    list.sort();
    list
}

#[test]
fn the_memory_server_keeps_the_latest_per_device_unchecked() {
    let server = MemServer::new();
    assert_eq!(now(server.attestations(COLLECTION)), Ok(Vec::new()));
    now(server.attest(COLLECTION, &attestation(&device_key(0), device(0), 2))).unwrap();
    now(server.attest(COLLECTION, &attestation(&device_key(1), device(1), 3))).unwrap();
    // The latest post wins, even an older seq: a dumb server, the reader decides.
    now(server.attest(COLLECTION, &attestation(&device_key(1), device(1), 1))).unwrap();
    // Nothing is checked: a signature by the wrong key is stored as given.
    now(server.attest(COLLECTION, &attestation(&device_key(0), device(2), 9))).unwrap();
    assert_eq!(
        seqs(&now(server.attestations(COLLECTION)).unwrap()),
        Some(sorted(vec![(device(0), 2), (device(1), 1), (device(2), 9)]))
    );
    assert_eq!(server.stored_attestations(COLLECTION).len(), 3);
    // Per collection.
    let other = CollectionId::from_bytes([0x42; 16]);
    assert_eq!(now(server.attestations(other)), Ok(Vec::new()));
}

#[test]
fn flaky_fails_both_calls_on_demand() {
    let server = Flaky::new(MemServer::new());
    let first = attestation(&device_key(0), device(0), 1);
    server.fail_next(ServerOp::Attest, ServerFailure::Unavailable);
    assert!(matches!(
        now(server.attest(COLLECTION, &first)),
        Err(ServerError::Unavailable(_))
    ));
    assert_eq!(server.inner().stored_attestations(COLLECTION), Vec::new());
    // A lost answer: stored, yet the device sees a failure.
    server.fail_next(ServerOp::Attest, ServerFailure::LostResponse);
    assert!(matches!(
        now(server.attest(COLLECTION, &first)),
        Err(ServerError::Unavailable(_))
    ));
    assert_eq!(
        server.inner().stored_attestations(COLLECTION),
        vec![first.clone()]
    );
    server.fail_next(ServerOp::Attestations, ServerFailure::Unavailable);
    assert!(matches!(
        now(server.attestations(COLLECTION)),
        Err(ServerError::Unavailable(_))
    ));
    assert_eq!(now(server.attestations(COLLECTION)), Ok(vec![first]));
    assert_eq!(server.calls(ServerOp::Attest), 2);
    assert_eq!(server.calls(ServerOp::Attestations), 2);
}

#[test]
fn the_service_checks_the_signature_and_keeps_the_latest() {
    let server = ServiceServer::sqlite(1).unwrap();
    assert_eq!(now(server.attestations(COLLECTION)), Ok(Vec::new()));
    now(server.attest(COLLECTION, &attestation(&device_key(0), device(0), 2))).unwrap();
    now(server.attest(COLLECTION, &attestation(&device_key(1), device(1), 3))).unwrap();
    now(server.attest(COLLECTION, &attestation(&device_key(1), device(1), 4))).unwrap();
    assert_eq!(
        seqs(&now(server.attestations(COLLECTION)).unwrap()),
        Some(sorted(vec![(device(0), 2), (device(1), 4)]))
    );
    // Signed by another device's key: refused, nothing changes.
    assert!(matches!(
        now(server.attest(COLLECTION, &attestation(&device_key(0), device(1), 7))),
        Err(ServerError::Rejected(_))
    ));
    // A device without a certificate: refused.
    assert!(now(server.attest(COLLECTION, &attestation(&device_key(5), device(5), 1))).is_err());
    assert_eq!(
        seqs(&now(server.attestations(COLLECTION)).unwrap()),
        Some(sorted(vec![(device(0), 2), (device(1), 4)]))
    );
    // A collection the account doesn't own.
    let foreign = CollectionId::from_bytes([0x42; 16]);
    assert!(now(server.attestations(foreign)).is_err());
}
