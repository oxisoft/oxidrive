//! Fixed seeds on every push (decision M3: about 30 seconds of work in all), split so the
//! test runner spreads them over cores, plus seeds that once failed. Longer searches run with
//! `cargo xtask sim --runs K`.

#![cfg(test)]

use oxisoft_drive_sim::{Backend, Config, run, run_on};

const CONFIG: Config = Config {
    epochs: 4,
    ticks: 60,
};

const SHORT: Config = Config {
    epochs: 1,
    ticks: 40,
};

/// Seeds that once failed, with what they found (all fixed in the engine unless noted).
const REGRESSIONS: [(u64, Config, &str); 17] = [
    (
        3,
        CONFIG,
        "move recorded the remote content before its download",
    ),
    (
        8,
        CONFIG,
        "a download recorded a pending local rename as synced",
    ),
    (74, CONFIG, "a version number reused after a lost answer"),
    (
        117,
        SHORT,
        "memory ahead of the index after a failed transaction",
    ),
    (
        125,
        SHORT,
        "a folder moved away during a download failed the sync",
    ),
    (
        196,
        SHORT,
        "memory ahead of the index after a failed transaction",
    ),
    (
        254,
        SHORT,
        "memory ahead of the index after a failed transaction",
    ),
    (896, CONFIG, "a commit with two entries at one place"),
    (
        1243,
        CONFIG,
        "an index place differing from the remote at the same version",
    ),
    (
        2577,
        CONFIG,
        "test file system: case of parent folders (testkit)",
    ),
    (2666, CONFIG, "an adopted file edited after the scan"),
    (5859, CONFIG, "a temporary name uploaded after a crash"),
    (
        9877,
        CONFIG,
        "an edit with the synced size and time looked unchanged",
    ),
    (
        18698,
        CONFIG,
        "a folder replaced by a file while it was removed (trait contract)",
    ),
    (
        24352,
        CONFIG,
        "a conflict copy named after a temporary name, looping",
    ),
    (
        1_798_815_814_885_091,
        CONFIG,
        "no device confirmed current in a collection without commits (sim check)",
    ),
    (
        1_798_876_046_448_028,
        CONFIG,
        "a move uploaded with an edit made while the remote edit's download ran",
    ),
];

fn seeds(range: std::ops::Range<u64>) {
    for seed in range {
        if let Err(failure) = run(seed, CONFIG) {
            panic!("{failure}");
        }
    }
}

#[test]
fn seeds_0_to_10() {
    seeds(0..10);
}

#[test]
fn seeds_10_to_20() {
    seeds(10..20);
}

#[test]
fn seeds_20_to_30() {
    seeds(20..30);
}

#[test]
fn seeds_30_to_40() {
    seeds(30..40);
}

#[test]
fn seeds_40_to_50() {
    seeds(40..50);
}

#[test]
fn seeds_50_to_60() {
    seeds(50..60);
}

#[test]
fn seeds_60_to_70() {
    seeds(60..70);
}

#[test]
fn seeds_70_to_80() {
    seeds(70..80);
}

#[test]
fn regressions() {
    for (seed, config, found) in REGRESSIONS {
        if let Err(failure) = run(seed, config) {
            panic!("regression ({found}): {failure}");
        }
    }
}

/// The fixed seeds really rotate keys (DR-124): rotations happen, lagging devices run into
/// the newer keys and fetch them, and rotation runs while syncs fail and devices crash.
#[test]
fn seeds_rotate_keys_under_faults() {
    let (mut rotations, mut fetches, mut runs_with_both) = (0, 0, 0);
    for seed in 0..10 {
        let summary = run(seed, CONFIG).unwrap_or_else(|failure| panic!("{failure}"));
        rotations += summary.rotations;
        fetches += summary.key_fetches;
        if summary.rotations > 0 && summary.faults > 0 && summary.crashes > 0 {
            runs_with_both += 1;
        }
    }
    assert!(rotations >= 10, "{rotations} rotations in 10 seeds");
    assert!(fetches >= 5, "{fetches} key fetches in 10 seeds");
    assert!(
        runs_with_both >= 5,
        "{runs_with_both} runs rotated under faults"
    );
}

/// The fixed seeds really fill the server up (DR-134): devices pause their uploads while it
/// is full, and every run still converges with nothing lost (the SQLite, HTTP and PostgreSQL
/// seeds below run the same episodes on the real server).
#[test]
fn seeds_fill_the_disk() {
    let (mut episodes, mut paused) = (0, 0);
    for seed in 0..10 {
        let summary = run(seed, CONFIG).unwrap_or_else(|failure| panic!("{failure}"));
        episodes += summary.full_episodes;
        paused += summary.full_syncs;
    }
    assert!(episodes >= 10, "{episodes} disk-full episodes in 10 seeds");
    assert!(paused >= 10, "{paused} paused syncs in 10 seeds");
}

/// Seeds on the real server with SQLite (server storage H3). The server records every
/// rotation, so lagging devices also meet its epoch gate (DR-124): a commit under the old
/// keys is refused with `KeyEpochMoved`, the device fetches the new keys and retries.
#[test]
fn seeds_on_sqlite() {
    let (mut refusals, mut revokes, mut revoked_refusals, mut blind) = (0, 0, 0, 0);
    for seed in 0..10 {
        match run_on(seed, CONFIG, Backend::Sqlite) {
            Ok(summary) => {
                refusals += summary.epoch_refusals;
                revokes += summary.revokes;
                revoked_refusals += summary.revoked_refusals;
                blind += summary.revoked_blind;
            }
            Err(failure) => panic!("{failure}"),
        }
    }
    assert!(
        refusals >= 1,
        "the epoch gate never refused a commit in 10 seeds"
    );
    assert!(revokes >= 1, "no device was revoked in 10 seeds");
    assert!(
        revoked_refusals >= 1,
        "the server never refused a revoked device's sync in 10 seeds"
    );
    assert!(
        blind >= 1,
        "no revoked device met a record it can't open in 10 seeds"
    );
}

/// Seeds on the real server over HTTP, through the client (client foundation B5).
#[test]
fn seeds_over_http() {
    for seed in 0..10 {
        if let Err(failure) = run_on(seed, CONFIG, Backend::Http) {
            panic!("{failure}");
        }
    }
}

/// Seeds on the real server with PostgreSQL (server storage H3). Needs
/// `OXIDRIVE_TEST_POSTGRES_URL`; fails without it rather than skipping (server crate G3).
#[test]
fn seeds_on_postgres() {
    let url = std::env::var("OXIDRIVE_TEST_POSTGRES_URL")
        .expect("OXIDRIVE_TEST_POSTGRES_URL must point at a PostgreSQL server for this test");
    for seed in 0..10 {
        if let Err(failure) = run_on(seed, CONFIG, Backend::Postgres(&url)) {
            panic!("{failure}");
        }
    }
}
