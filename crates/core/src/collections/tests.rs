use oxisoft_drive_chunking::ChunkParams;
use oxisoft_drive_crypto::aead;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::*;

const AAD: &[u8] = b"test";

struct World {
    rng: ChaCha20Rng,
    account: AccountId,
    keys: Vec<AccountKey>,
}

fn world(seed: u64, epochs: u32) -> World {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let account = AccountId::random(&mut rng);
    let keys = (0..epochs)
        .map(|epoch| AccountKey::generate(&mut rng, epoch))
        .collect();
    World { rng, account, keys }
}

fn info(new: &NewCollection) -> CollectionInfo {
    CollectionInfo {
        id: new.request.id,
        keys: vec![new.request.key.clone()],
        config: new.request.config.clone(),
        retention_days: 30,
        usage: 0,
        head: None,
    }
}

/// True if `a` and `b` are the same key: what one seals the other opens.
fn same(rng: &mut ChaCha20Rng, a: &CollectionKey, b: &CollectionKey) -> bool {
    let sealed = aead::seal(&a.meta(), rng, AAD, b"x").unwrap();
    aead::open(&b.meta(), AAD, &sealed).is_ok_and(|plain| plain.as_slice() == b"x")
}

/// An envelope of `collection` at `epoch` holding `key`, wrapped with `with`.
fn envelope_of(
    w: &mut World,
    collection: CollectionId,
    epoch: u32,
    key: &CollectionKey,
    with: usize,
) -> Envelope {
    let mut envelope = Envelope {
        kind: EnvelopeKind::CollectionKey,
        epoch,
        device: None,
        collection: Some(collection),
        wrapped: Vec::new(),
    };
    envelope.wrapped = w.keys[with]
        .wrap(&mut w.rng, &envelope.aad(w.account), key)
        .unwrap();
    envelope
}

#[test]
fn create_then_open_round_trip() {
    let mut w = world(1, 1);
    let mut config = CollectionConfig::new("Photos");
    config.chunk_params = ChunkParams::new(64 * 1024, 256 * 1024, 1024 * 1024).unwrap();
    let new = create_collection(&mut w.rng, w.account, &w.keys, &config).unwrap();
    assert_eq!(new.request.key.kind, EnvelopeKind::CollectionKey);
    assert_eq!(new.request.key.collection, Some(new.request.id));
    assert_eq!(new.request.key.device, None);
    assert_eq!(new.request.key.epoch, 0);
    assert_eq!(new.key.epoch(), 0);
    assert!(format!("{new:?}").contains("NewCollection"));

    let opened = open_collection(&info(&new), w.account, &w.keys).unwrap();
    assert_eq!(opened.id, new.request.id);
    assert_eq!(opened.config, config);
    assert_eq!(opened.retention_days, 30);
    assert_eq!(opened.head, None);
    assert!(same(&mut w.rng, opened.keys.current(), &new.key));
}

#[test]
fn create_uses_the_newest_epoch_and_older_devices_cannot_open_it() {
    let mut w = world(2, 3);
    // Not sorted: epochs 2, 1, 0.
    w.keys.swap(0, 2);
    let new =
        create_collection(&mut w.rng, w.account, &w.keys, &CollectionConfig::new("A")).unwrap();
    assert_eq!(new.request.key.epoch, 2);
    assert_eq!(new.key.epoch(), 2);
    let opened = open_collection(&info(&new), w.account, &w.keys).unwrap();
    assert!(same(&mut w.rng, opened.keys.current(), &new.key));
    assert_eq!(
        open_collection(&info(&new), w.account, &w.keys[1..]).unwrap_err(),
        CollectionError::MissingAccountKey(2)
    );
}

#[test]
fn no_account_key() {
    let mut w = world(3, 1);
    assert_eq!(
        create_collection(&mut w.rng, w.account, &[], &CollectionConfig::new("A")).unwrap_err(),
        CollectionError::NoAccountKey
    );
}

#[test]
fn opens_every_epoch_and_a_config_sealed_under_an_older_meta_key() {
    let mut w = world(4, 2);
    let new = create_collection(
        &mut w.rng,
        w.account,
        &w.keys[..1],
        &CollectionConfig::new("Docs"),
    )
    .unwrap();
    let id = new.request.id;
    let newer = CollectionKey::generate(&mut w.rng, 1);
    let mut listed = info(&new);
    listed.keys.push(envelope_of(&mut w, id, 1, &newer, 1));
    let opened = open_collection(&listed, w.account, &w.keys).unwrap();
    assert_eq!(opened.config.name, "Docs");
    assert!(same(&mut w.rng, opened.keys.current(), &newer));
    assert!(same(&mut w.rng, opened.keys.get(0).unwrap(), &new.key));
}

#[test]
fn refuses_bad_envelopes() {
    let mut w = world(5, 2);
    let new =
        create_collection(&mut w.rng, w.account, &w.keys, &CollectionConfig::new("A")).unwrap();
    let id = new.request.id;
    let check = |listed: &CollectionInfo, w: &World, expected: CollectionError| {
        assert_eq!(
            open_collection(listed, w.account, &w.keys).unwrap_err(),
            expected
        );
    };

    let mut none = info(&new);
    none.keys.clear();
    check(&none, &w, CollectionError::NoKey);

    for change in 0..3 {
        let mut listed = info(&new);
        let envelope = &mut listed.keys[0];
        match change {
            0 => envelope.kind = EnvelopeKind::AccountSigningKey,
            1 => envelope.collection = Some(CollectionId::from_bytes([9; 16])),
            _ => envelope.device = Some(oxisoft_drive_proto::DeviceId::from_bytes([9; 16])),
        }
        check(&listed, &w, CollectionError::Envelope);
    }

    // The same changes with the key re-wrapped under the changed envelope's own AAD: the unwrap
    // would succeed, so each field check must refuse it on its own (DR-151 mutants).
    for change in 0..3 {
        let mut listed = info(&new);
        let envelope = &mut listed.keys[0];
        match change {
            0 => envelope.kind = EnvelopeKind::AccountSigningKey,
            1 => envelope.collection = Some(CollectionId::from_bytes([9; 16])),
            _ => envelope.device = Some(oxisoft_drive_proto::DeviceId::from_bytes([9; 16])),
        }
        envelope.wrapped = w.keys[1]
            .wrap(&mut w.rng, &envelope.aad(w.account), &new.key)
            .unwrap();
        check(&listed, &w, CollectionError::Envelope);
    }

    let mut damaged = info(&new);
    damaged.keys[0].wrapped[0] ^= 1;
    check(&damaged, &w, CollectionError::Envelope);

    // Relabelled to another epoch: the AAD no longer matches.
    let mut relabelled = info(&new);
    relabelled.keys[0].epoch = 0;
    check(&relabelled, &w, CollectionError::Envelope);

    // A key of epoch 0 wrapped as epoch 1 (with the epoch 1 account key).
    let wrong_epoch = CollectionKey::generate(&mut w.rng, 0);
    let mut mismatched = info(&new);
    mismatched.keys[0] = envelope_of(&mut w, id, 1, &wrong_epoch, 1);
    check(&mismatched, &w, CollectionError::Envelope);

    let mut twice = info(&new);
    twice.keys.push(twice.keys[0].clone());
    check(&twice, &w, CollectionError::DuplicateEpoch(1));

    // Another account's id in the AAD.
    let stranger = AccountId::from_bytes([7; 16]);
    assert_eq!(
        open_collection(&info(&new), stranger, &w.keys).unwrap_err(),
        CollectionError::Envelope
    );
}

#[test]
fn refuses_a_moved_or_foreign_config() {
    let mut w = world(6, 1);
    let a = create_collection(&mut w.rng, w.account, &w.keys, &CollectionConfig::new("A")).unwrap();
    let b = create_collection(&mut w.rng, w.account, &w.keys, &CollectionConfig::new("B")).unwrap();
    // The server swaps B's config into A.
    let mut moved = info(&a);
    moved.config.clone_from(&b.request.config);
    assert!(matches!(
        open_collection(&moved, w.account, &w.keys).unwrap_err(),
        CollectionError::Config(ProtoError::Crypto(_))
    ));
    // A config sealed with another account's key.
    let other = world(7, 1);
    let foreign = CollectionConfig::new("X")
        .seal(&other.keys[0].meta(), &mut w.rng, w.account, a.request.id)
        .unwrap();
    let mut listed = info(&a);
    listed.config = foreign;
    assert!(matches!(
        open_collection(&listed, w.account, &w.keys).unwrap_err(),
        CollectionError::Config(ProtoError::Crypto(_))
    ));
    // Garbage config: still a crypto failure, never a panic.
    listed.config = vec![1, 2, 3];
    assert!(matches!(
        open_collection(&listed, w.account, &w.keys).unwrap_err(),
        CollectionError::Config(_)
    ));
}
