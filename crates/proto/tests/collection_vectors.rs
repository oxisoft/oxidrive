//! Frozen format vector of the sealed collection configuration (DR-113, approved by Alex in
//! DR-139; engineering standards §2, requirement N4).
//!
//! Built from its own seeded RNG, so it never moves with the other vectors. A failure means
//! the plaintext encoding, the associated data or the sealing changed: that needs a new
//! [`COLLECTION_CONFIG_FORMAT`], not an updated constant.

use std::fmt::Write as _;

use oxisoft_drive_chunking::ChunkParams;
use oxisoft_drive_crypto::keys::AccountKey;
use oxisoft_drive_crypto::{aead, hash};
use oxisoft_drive_proto::{
    AccountId, COLLECTION_CONFIG_FORMAT, CollectionConfig, CollectionId, ProtoError,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn outputs() -> Result<Vec<(&'static str, String)>, ProtoError> {
    let mut rng = ChaCha20Rng::from_seed([0x13; 32]);
    let account = AccountId::random(&mut rng);
    let collection = CollectionId::random(&mut rng);
    let meta = AccountKey::generate(&mut rng, 0).meta();
    let config = CollectionConfig::new("Photos");
    assert_eq!(config.chunk_params, ChunkParams::DEFAULT);
    let sealed = config.seal(&meta, &mut rng, account, collection)?;

    // The associated data is spelled out here, so a change to it fails this test too.
    let aad = [
        b"oxidrive collection config".as_slice(),
        account.as_bytes(),
        collection.as_bytes(),
    ]
    .concat();
    let plaintext = aead::open(&meta, &aad, &sealed)?;
    assert_eq!(
        CollectionConfig::open(&sealed, &meta, account, collection)?,
        config
    );
    assert_eq!(COLLECTION_CONFIG_FORMAT, 1);

    Ok(vec![
        ("plaintext", hex(&plaintext)),
        ("sealed", hex(hash::hash(&sealed).as_bytes())),
    ])
}

const FROZEN: [(&str, &str); 2] = [
    // {0: 1, 1: "Photos", 2: [262144, 1048576, 4194304]}
    (
        "plaintext",
        "a30001016650686f746f7302831a000400001a001000001a00400000",
    ),
    (
        "sealed",
        "eb816ada2b5bde89f55a09e5e6403a303b8b0f4ab1e6c2c16ed99febaf2c84cd",
    ),
];

#[test]
fn collection_config_format_is_frozen() -> Result<(), ProtoError> {
    let outputs = outputs()?;
    let frozen: Vec<(&str, String)> = FROZEN
        .iter()
        .map(|(name, value)| (*name, (*value).to_owned()))
        .collect();
    assert_eq!(outputs, frozen);
    Ok(())
}
