//! Core's sans-I/O collection create/open against the real service (DR-113): the request
//! [`create_collection`] builds is accepted by `create_collection_with_key`, and the entry the
//! service then lists opens with [`open_collection`] to the same key and config. A renamed
//! config (`PATCH`) opens to the new name; a taken ID and a foreign envelope are refused.

use oxisoft_drive_core::{
    NewAccount, NewCollection, SignupInput, create_collection, new_account, open_collection,
};
use oxisoft_drive_crypto::aead;
use oxisoft_drive_crypto::keys::{CollectionKey, DeviceIdentity};
use oxisoft_drive_proto::api::{CollectionInfo, PatchCollection};
use oxisoft_drive_proto::{AccountId, CollectionConfig, EnvelopeKind};
use oxisoft_drive_server::ServiceError;
use oxisoft_drive_server_sqlite::SqliteStore;
use oxisoft_drive_testkit::ServiceServer;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

struct World {
    real: ServiceServer<SqliteStore>,
    rng: ChaCha20Rng,
    new: NewAccount,
    account: AccountId,
}

#[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
fn world(seed: u64) -> World {
    let real = ServiceServer::sqlite(1).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let device = DeviceIdentity::generate(&mut rng);
    let invite = real.run(real.service().create_invite(DAY_MS, "")).unwrap();
    let new = new_account(
        &mut rng,
        &SignupInput {
            invite: &invite,
            device: &device,
            device_name: "laptop",
            now_ms: 1_700_000_000_000,
        },
    )
    .unwrap();
    let account = real
        .run(real.service().create_account_by_invite(&new.request))
        .unwrap();
    World {
        real,
        rng,
        new,
        account,
    }
}

#[expect(clippy::unwrap_used, reason = "test helper: fixed valid inputs")]
fn create(w: &mut World, name: &str) -> NewCollection {
    create_collection(
        &mut w.rng,
        w.account,
        std::slice::from_ref(&w.new.account_key),
        &CollectionConfig::new(name),
    )
    .unwrap()
}

#[expect(clippy::unwrap_used, reason = "test helper")]
fn listed(w: &World, new: &NewCollection) -> CollectionInfo {
    w.real
        .run(w.real.service().collections(w.account))
        .unwrap()
        .into_iter()
        .find(|info| info.id == new.request.id)
        .unwrap()
}

#[expect(clippy::unwrap_used, reason = "test helper")]
fn same(rng: &mut ChaCha20Rng, a: &CollectionKey, b: &CollectionKey) -> bool {
    let sealed = aead::seal(&a.meta(), rng, b"t", b"x").unwrap();
    aead::open(&b.meta(), b"t", &sealed).is_ok()
}

#[test]
fn a_core_collection_is_accepted_listed_and_opened() {
    let mut w = world(115);
    let new = create(&mut w, "Photos");
    w.real
        .run(
            w.real
                .service()
                .create_collection_with_key(w.account, &new.request),
        )
        .unwrap();

    let info = listed(&w, &new);
    assert_eq!(info.keys.len(), 1);
    let keys = std::slice::from_ref(&w.new.account_key);
    let opened = open_collection(&info, w.account, keys).unwrap();
    assert_eq!(opened.config, CollectionConfig::new("Photos"));
    assert!(same(&mut w.rng, opened.keys.current(), &new.key));
    assert_eq!(opened.head, None);

    // Renamed: the sealed config is replaced, the key stays.
    let renamed = CollectionConfig::new("Holiday photos")
        .seal(
            &w.new.account_key.meta(),
            &mut w.rng,
            w.account,
            new.request.id,
        )
        .unwrap();
    w.real
        .run(w.real.service().patch_collection(
            w.account,
            new.request.id,
            &PatchCollection {
                retention_days: None,
                config: Some(renamed),
            },
        ))
        .unwrap();
    let opened = open_collection(&listed(&w, &new), w.account, keys).unwrap();
    assert_eq!(opened.config.name, "Holiday photos");
    assert!(same(&mut w.rng, opened.keys.current(), &new.key));
}

#[test]
fn a_taken_id_and_a_foreign_envelope_are_refused() {
    let mut w = world(116);
    let first = create(&mut w, "A");
    w.real
        .run(
            w.real
                .service()
                .create_collection_with_key(w.account, &first.request),
        )
        .unwrap();
    assert!(matches!(
        w.real.run(
            w.real
                .service()
                .create_collection_with_key(w.account, &first.request)
        ),
        Err(ServiceError::Conflict(_))
    ));

    let mut foreign = create(&mut w, "B");
    foreign.request.key.kind = EnvelopeKind::AccountSigningKey;
    assert!(matches!(
        w.real.run(
            w.real
                .service()
                .create_collection_with_key(w.account, &foreign.request)
        ),
        Err(ServiceError::Invalid(_))
    ));
    let names: Vec<_> = w
        .real
        .run(w.real.service().collections(w.account))
        .unwrap()
        .iter()
        .map(|info| {
            open_collection(info, w.account, std::slice::from_ref(&w.new.account_key))
                .unwrap()
                .config
                .name
        })
        .collect();
    assert_eq!(names, ["A"]);
}
