//! The deterministic simulator (docs `simulator.md`): 2–4 devices share one collection
//! through long random timelines of user edits, syncs in random order, syncs interrupted by
//! another device's sync or by the user, injected failures, crashes, clock jumps and offline
//! stretches. A run is reproducible from its seed alone.
//!
//! A run is a series of epochs. Each epoch is a number of random actions, then every device
//! syncs until nothing is left to do, and the invariants are checked:
//!
//! 1. **Convergence:** every device holds the same tree, and a brand-new device syncing from
//!    scratch gets it too, which also verifies the whole commit chain.
//! 2. **No data loss:** every content a user wrote survives, unless a user removed it or a
//!    clean sync had taken it to the server before (after which deleting it is legitimate).
//! 3. **No foreign content:** every file holds something a user wrote.
//! 4. **Nothing stuck:** nothing is deferred once devices are quiet, and no temporary or
//!    staging names are left behind.
//!
//! After every sync, the device's view of the remote tree must also never hold two live
//! entries at the same place: honest devices don't commit such a tree. Its node keys
//! (DR-121) are checked too: every live node has its own key, no two nodes share one (so no
//! two files share a chunk key space), and once devices are quiet every device, the fresh
//! one included, holds the same key for every node. That every record opens with its
//! parent's key is checked by every replay, the fresh device's above all. (A node keeping
//! its key across edits and moves is tested in testkit `engine.rs`: here a deleted node a
//! device brings back rightly gets a fresh key, which a timeline check can't tell apart.)
//!
//! **Key rotations (DR-124):** in about half the epochs, at a random tick, the collection key
//! rotates, as after a device revoke. Each device picks up the new key at once or lags: it
//! keeps syncing under the old epoch until a record it can't open (missing key) or the
//! server's epoch gate makes it fetch the new keys, as the client does, or until it restarts.
//! Rotation then runs inside ordinary syncs, so it meets edits on other devices, interleaved
//! syncs, injected failures and crashes half way. Once quiet, 5. **rotation complete:** every
//! live node on every device, the fresh one included, carries the current epoch's key.
//! Rotations draw from their own random stream, so the timeline of every older seed stays
//! the same. On the real server (SQLite, PostgreSQL) each rotation is also recorded as a new
//! key epoch, as `PUT /v1/keys` does, so its epoch gate refuses a lagging device's commit
//! under the old keys (`KeyEpochMoved`) and the device fetches the new ones and retries; the
//! summary counts those refusals.
//!
//! **Disk full (DR-134):** in about half the epochs, at a random tick, the server fills up
//! (the account quota or the server's disk, drawn per episode): it refuses `missing` when a
//! chunk is missing and every `put_chunk`, as the real server does. Devices pause their
//! content uploads and keep the files queued; folders, deletes, downloads and renames keep
//! syncing. **Bounded requests:** a plain sync of a device already paused while the server
//! is full has at most one chunk request refused (a committed delete lifts the pause, the
//! next upload is refused once more), never a storm; renames of unchanged content still
//! check their chunks, which the server has. Space returns at a later tick or before the
//! epoch settles; each device then resumes at once (the `Storage` event) or only at the
//! settle (a missed event, caught by the client's slow re-check). The usual invariants then
//! prove nothing queued was lost and everything converged. Episodes draw from their own
//! random stream, so older seeds keep their timelines.
//!
//! **Revokes (DR-124, real server only):** every other rotation on the real server first
//! revokes a random live device (while two stay live) with a new account-signed device list.
//! The revoked device takes no part any more and never gets a newer key; what only it held
//! and the server didn't is legitimately lost. Now and then it edits and syncs anyway, with
//! the keys from before its revoke (it must meet records it can't open: "blind") or, every
//! other time, with the current keys as if stolen, so the server's device gate alone has to
//! refuse its commit. A commit it lands fails the run at once, and its edits never count as
//! written, so content leaking to the others fails invariant 3. Settling and the invariants
//! cover the live devices only.
//!
//! **Head attestations (DR-136):** once quiet, every live device runs two attestation passes
//! (publish its signed head, check the others'), as the daemon does after each sync. 6. **An
//! honest server raises no alarm:** no fork or withholding alarm, nothing fetched counted as
//! garbage (a revoked device's last head aside), no failed publish, and with two or more live
//! devices each is confirmed current by another (once the collection has commits: without a
//! head there is nothing to attest). The passes draw nothing from the random
//! streams, so older seeds keep their timelines. Over HTTP one session carries every device,
//! and the server rightly takes only that device's own attestation, so the check is skipped
//! there; a malicious server is the testkit's `malicious_server.rs`.

mod devices;
mod http;
mod inbox;
mod malicious;

pub use devices::{DevicesSummary, run_devices};
pub use http::HttpBackend;
pub use inbox::{InboxSummary, run_inbox};
pub use malicious::{Episode, MaliciousSummary, run_malicious};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use oxisoft_drive_core::ServerApi;
use oxisoft_drive_core::{
    EngineError, FileSystem, FsError, FsRules, HeadAttestApi, HeadsReport, RelPath, RemoteKind,
    ServerError, SyncReport,
};
use oxisoft_drive_proto::api::Head;
use oxisoft_drive_proto::{DeviceId, Name, NodeId, RecordKey};
use oxisoft_drive_testkit::{
    Device, MemFs, MemServer, ServerFailure, ServiceServer, Tree, World, block_on, collection_keys,
    contents, trusted_keys,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

/// How long a run is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Epochs, each ending with all devices syncing until quiet and the invariant checks.
    pub epochs: usize,
    /// Random actions per epoch.
    pub ticks: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            epochs: 4,
            ticks: 60,
        }
    }
}

/// What a run did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    /// Devices in the world (drawn from the seed).
    pub devices: usize,
    /// Whether the file systems ignore case (drawn from the seed).
    pub case_insensitive: bool,
    /// User edits.
    pub edits: usize,
    /// Syncs that ran without injected failures.
    pub syncs: usize,
    /// Syncs interrupted by another device's sync or a user edit.
    pub interleavings: usize,
    /// Syncs with an injected failure.
    pub faults: usize,
    /// Crash-restarts.
    pub crashes: usize,
    /// Commits appended.
    pub commits: usize,
    /// Commit races lost and retried.
    pub retries: usize,
    /// Conflicts resolved by keeping both versions.
    pub conflicts: usize,
    /// Collection key rotations.
    pub rotations: usize,
    /// Times a lagging device fetched the newer keys after a sync ran into them.
    pub key_fetches: usize,
    /// Of those, fetches after the server's epoch gate refused a commit under the old keys
    /// (real server only: the in-memory one has no gate).
    pub epoch_refusals: usize,
    /// Devices revoked (real server only: the others keep no device list).
    pub revokes: usize,
    /// Syncs of a revoked device the server refused.
    pub revoked_refusals: usize,
    /// Syncs of a revoked device that met a record under a key epoch from its revoke on,
    /// which it can't open.
    pub revoked_blind: usize,
    /// Times the server filled up (DR-134).
    pub full_episodes: usize,
    /// Syncs that ended with content uploads paused because the server was full.
    pub full_syncs: usize,
    /// Attestation passes once quiet (DR-136; none over HTTP).
    pub attest_passes: usize,
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} devices{}, {} edits, {} syncs, {} interleaved, {} faults, {} crashes, \
             {} commits, {} retries, {} conflicts, {} rotations, {} key fetches \
             ({} after an epoch refusal), {} revokes ({} refused syncs, {} blind), \
             {} full episodes ({} paused syncs), {} attestation passes",
            self.devices,
            if self.case_insensitive {
                " (case-insensitive)"
            } else {
                ""
            },
            self.edits,
            self.syncs,
            self.interleavings,
            self.faults,
            self.crashes,
            self.commits,
            self.retries,
            self.conflicts,
            self.rotations,
            self.key_fetches,
            self.epoch_refusals,
            self.revokes,
            self.revoked_refusals,
            self.revoked_blind,
            self.full_episodes,
            self.full_syncs,
            self.attest_passes
        )
    }
}

/// A failed run: what broke, when, and everything that happened before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The seed that reproduces it.
    pub seed: u64,
    /// The run's length.
    pub config: Config,
    /// The action it failed at (0 before the first).
    pub tick: usize,
    /// What went wrong.
    pub message: String,
    /// Every action so far, one line each.
    pub trace: Vec<String>,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "simulation seed {} failed at tick {}: {}",
            self.seed, self.tick, self.message
        )?;
        writeln!(
            f,
            "replay: cargo xtask sim --seed {} --epochs {} --ticks {}",
            self.seed, self.config.epochs, self.config.ticks
        )?;
        for line in &self.trace {
            writeln!(f, "  {line}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Failure {}

/// Which server the devices sync with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend<'a> {
    /// The in-memory test server (fastest; the default).
    Memory,
    /// The real server's rules on SQLite.
    Sqlite,
    /// The real server's rules on PostgreSQL: a new database on the server at this URL.
    Postgres(&'a str),
    /// The real server started in process on SQLite, over HTTP with the client's
    /// `HttpServer` (client foundation B5).
    Http,
}

/// Runs one simulation on the in-memory server.
///
/// # Errors
///
/// The first broken invariant or unexpected error, with the trace leading up to it. A panic
/// inside the engine is reported the same way, without a trace.
pub fn run(seed: u64, config: Config) -> Result<Summary, Failure> {
    run_on(seed, config, Backend::Memory)
}

/// Runs one simulation on the given server.
///
/// # Errors
///
/// As [`run`], and if the server can't be set up.
pub fn run_on(seed: u64, config: Config, backend: Backend<'_>) -> Result<Summary, Failure> {
    match backend {
        Backend::Memory => guarded(
            seed,
            config,
            |_| Ok(MemServer::new()),
            no_gate,
            None,
            Some(attest),
        ),
        Backend::Sqlite => guarded(
            seed,
            config,
            |trusted| ServiceServer::sqlite(trusted).map_err(|error| error.to_string()),
            service_rotated,
            Some(service_revoke),
            Some(attest),
        ),
        Backend::Postgres(url) => guarded(
            seed,
            config,
            |trusted| ServiceServer::postgres(url, trusted).map_err(|error| error.to_string()),
            service_rotated,
            Some(service_revoke),
            Some(attest),
        ),
        Backend::Http => guarded(seed, config, HttpBackend::start, no_gate, None, None),
    }
}

/// Tells the server about a key rotation to an epoch, so its epoch gate refuses commits
/// under older ones; servers without a gate need nothing.
type Rotated<S> = fn(&S, u32) -> Result<(), String>;

#[expect(
    clippy::unnecessary_wraps,
    reason = "a Rotated hook: the in-memory and HTTP servers have no epoch gate yet"
)]
const fn no_gate<S>(_: &S, _: u32) -> Result<(), String> {
    Ok(())
}

/// The real server records the new key epoch (DR-124): lagging devices now meet
/// `KeyEpochMoved` on commit, not only a record they can't open.
fn service_rotated<M: oxisoft_drive_server_store::MetaStore>(
    server: &ServiceServer<M>,
    epoch: u32,
) -> Result<(), String> {
    server.rotate_keys(epoch).map_err(|error| error.to_string())
}

/// Revokes a device (by its number) on the server, so it refuses that device's commits from
/// then on; only servers that keep a device list can.
type Revoke<S> = fn(&S, usize) -> Result<(), String>;

/// The real server takes a new account-signed device list without the device (DR-124).
fn service_revoke<M: oxisoft_drive_server_store::MetaStore>(
    server: &ServiceServer<M>,
    number: usize,
) -> Result<(), String> {
    let key = World::<MemServer>::signing_key(number).verifying_key();
    server
        .revoke(DeviceId::from_key(&key))
        .map_err(|error| error.to_string())
}

/// One attestation pass of a device (DR-136), on servers that keep attestations for every
/// device, with the head it has published since (`None` = the collection has no commits: a
/// pass that didn't fail to publish leaves every head published).
type Attest<S> = fn(&mut Device<S>) -> Result<(HeadsReport, Option<Head>), EngineError>;

fn attest<S: HeadAttestApi>(
    device: &mut Device<S>,
) -> Result<(HeadsReport, Option<Head>), EngineError> {
    let report = block_on(device.engine.attest_pass())?;
    Ok((report, device.engine.last_published()))
}

/// Runs a simulation, turning a panic into a [`Failure`].
fn guarded<S: ServerApi + 'static>(
    seed: u64,
    config: Config,
    server: impl FnOnce(usize) -> Result<S, String>,
    rotated: Rotated<S>,
    revoke: Option<Revoke<S>>,
    attest: Option<Attest<S>>,
) -> Result<Summary, Failure> {
    panic::catch_unwind(AssertUnwindSafe(|| {
        Sim::new(seed, config, server, rotated, revoke, attest)?.run()
    }))
    .unwrap_or_else(|payload| {
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_owned())
            })
            .unwrap_or_default();
        Err(Failure {
            seed,
            config,
            tick: 0,
            message: format!("panicked: {message}"),
            trace: Vec::new(),
        })
    })
}

type Shared<S> = Arc<Mutex<Device<S>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A user edit and the contents it added and removed.
#[derive(Debug, Default)]
struct Edit {
    description: String,
    added: BTreeSet<Vec<u8>>,
    removed: BTreeSet<Vec<u8>>,
}

/// What happened inside an interleaving hook.
#[derive(Debug)]
struct Interleaved {
    edit: Option<Edit>,
    sync: Option<Result<SyncReport, String>>,
    /// Why the other device fetched newer keys, if it did.
    fetched: Option<String>,
    counter: u64,
}

struct Sim<S> {
    seed: u64,
    config: Config,
    world: World<S>,
    rng: ChaCha20Rng,
    /// Draws the key rotations, apart from `rng` so older seeds keep their timelines.
    rotation_rng: ChaCha20Rng,
    /// Draws the disk-full episodes, apart from `rng` for the same reason.
    full_rng: ChaCha20Rng,
    /// Why the server refuses new content right now, while it is full.
    full: Option<ServerError>,
    /// Records a rotation on the server.
    rotated: Rotated<S>,
    /// Revokes a device on the server, where the server can.
    revoke: Option<Revoke<S>>,
    /// Runs an attestation pass, where the server takes every device's attestation.
    attest: Option<Attest<S>>,
    devices: Vec<Shared<S>>,
    /// Devices the account revoked: they take no part any more, keep the keys they had and
    /// now and then try to commit, which the server must refuse.
    revoked: Vec<bool>,
    /// For each revoked device, the first key epoch it never got.
    revoke_epoch: Vec<u32>,
    /// Devices still on the keys from before the last rotation.
    lagging: Vec<bool>,
    /// The tick until which each device is offline.
    offline_until: Vec<usize>,
    tick: usize,
    /// Numbers every written content, so each is unique.
    counter: u64,
    /// Every content a user ever wrote.
    written: BTreeSet<Vec<u8>>,
    /// Contents that must survive: written, not removed by a user, not yet taken to the
    /// server by a clean sync.
    dirty: BTreeSet<Vec<u8>>,
    trace: Vec<String>,
    summary: Summary,
}

impl<S: ServerApi + 'static> Sim<S> {
    /// A world of 2–4 devices (drawn from the seed) on the server `server` makes for that
    /// many trusted devices.
    fn new(
        seed: u64,
        config: Config,
        server: impl FnOnce(usize) -> Result<S, String>,
        rotated: Rotated<S>,
        revoke: Option<Revoke<S>>,
        attest: Option<Attest<S>>,
    ) -> Result<Self, Failure> {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let count = 2 + usize::try_from(rng.next_u64() % 3).unwrap_or(0);
        let rules = FsRules {
            case_insensitive: rng.next_u64() % 2 == 1,
            windows_names: false,
        };
        let server = server(count - 1).map_err(|message| Failure {
            seed,
            config,
            tick: 0,
            message: format!("server setup: {message}"),
            trace: Vec::new(),
        })?;
        let mut sim = Self {
            seed,
            config,
            // Devices 0..count commit; the fresh device checking convergence doesn't.
            world: World::with_server(rules, count - 1, server),
            rng,
            rotation_rng: ChaCha20Rng::seed_from_u64(seed ^ 0x6b65_795f_726f_7461),
            full_rng: ChaCha20Rng::seed_from_u64(seed ^ 0x6469_736b_5f66_756c),
            full: None,
            rotated,
            revoke,
            attest,
            devices: Vec::new(),
            revoked: vec![false; count],
            revoke_epoch: vec![0; count],
            lagging: vec![false; count],
            offline_until: vec![0; count],
            tick: 0,
            counter: 0,
            written: BTreeSet::new(),
            dirty: BTreeSet::new(),
            trace: Vec::new(),
            summary: Summary {
                devices: count,
                case_insensitive: rules.case_insensitive,
                ..Summary::default()
            },
        };
        for number in 0..count {
            let device = sim
                .world
                .device(number)
                .map_err(|error| sim.fail(format!("device {number} didn't start: {error}")))?;
            sim.devices.push(Arc::new(Mutex::new(device)));
        }
        Ok(sim)
    }

    fn run(mut self) -> Result<Summary, Failure> {
        for epoch in 0..self.config.epochs {
            let ticks = self.config.ticks as u64;
            let rotate_at = (ticks > 0 && self.rotation_rng.next_u64() % 2 == 0)
                .then(|| self.rotation_rng.next_u64() % ticks);
            let full_from = (ticks > 0 && self.full_rng.next_u64() % 2 == 0)
                .then(|| self.full_rng.next_u64() % ticks);
            // Space returns at a later tick, or (at `ticks`) only before the settle.
            let full_until =
                full_from.map(|from| from + 1 + self.full_rng.next_u64() % (ticks - from));
            for at in 0..ticks {
                if rotate_at == Some(at) {
                    self.rotate()?;
                }
                if full_from == Some(at) {
                    self.fill_up();
                }
                if full_until == Some(at) {
                    self.free_space();
                }
                self.tick += 1;
                self.step()?;
                self.revoked_tries()?;
            }
            if self.full.is_some() {
                self.free_space();
            }
            self.settle(epoch)?;
        }
        Ok(self.summary)
    }

    fn fail(&self, message: impl Into<String>) -> Failure {
        Failure {
            seed: self.seed,
            config: self.config,
            tick: self.tick,
            message: message.into(),
            trace: self.trace.clone(),
        }
    }

    fn log(&mut self, line: impl fmt::Display) {
        self.trace.push(format!("t{} {line}", self.tick));
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.rng.next_u64() % bound
    }

    fn below_usize(&mut self, bound: usize) -> usize {
        usize::try_from(self.below(bound as u64)).unwrap_or(0)
    }

    fn online(&self) -> Vec<usize> {
        (0..self.devices.len())
            .filter(|&d| !self.revoked[d] && self.offline_until[d] <= self.tick)
            .collect()
    }

    fn online_device(&mut self) -> Option<usize> {
        let online = self.online();
        if online.is_empty() {
            return None;
        }
        let index = self.below_usize(online.len());
        Some(online[index])
    }

    fn fs(&self, d: usize) -> Arc<MemFs> {
        Arc::clone(&lock(&self.devices[d]).fs)
    }

    fn step(&mut self) -> Result<(), Failure> {
        let elapsed = 1 + self.below(5_000);
        self.world.clock.advance(elapsed);
        match self.below(100) {
            0..35 => {
                self.user_edit();
                Ok(())
            }
            35..60 => self.sync(),
            60..72 => self.interleaved_sync(),
            72..82 => self.faulty_sync(),
            82..88 => {
                let d = self.below_usize(self.devices.len());
                if self.revoked[d] {
                    return Ok(());
                }
                self.crash(d)
            }
            88..94 => {
                self.clock_jump();
                Ok(())
            }
            _ => {
                self.go_offline();
                Ok(())
            }
        }
    }

    /// The collection key rotates (a device was revoked); each device takes the new keys now
    /// or lags behind.
    fn rotate(&mut self) -> Result<(), Failure> {
        let revoked = self.maybe_revoke()?;
        let epochs = self.world.rotate();
        if let Some(r) = revoked {
            self.revoke_epoch[r] = epochs - 1;
        }
        (self.rotated)(self.world.server.inner(), epochs - 1)
            .map_err(|error| self.fail(format!("the server refused the rotation: {error}")))?;
        self.summary.rotations += 1;
        let mut lagging = Vec::new();
        for d in 0..self.devices.len() {
            if self.revoked[d] {
                // Draws all the same, so the other devices' choices don't shift.
                let _ = self.rotation_rng.next_u64();
                continue;
            }
            if self.rotation_rng.next_u64() % 2 == 0 {
                let (keys, trusted) = self.world.keys();
                lock(&self.devices[d]).engine.update_keys(keys, trusted);
                self.lagging[d] = false;
            } else {
                self.lagging[d] = true;
                lagging.push(format!("d{d}"));
            }
        }
        self.log(format_args!(
            "key rotation to epoch {}{}, lagging: {}",
            epochs - 1,
            revoked.map_or_else(String::new, |r| format!(" revoking d{r}")),
            if lagging.is_empty() {
                "none".to_owned()
            } else {
                lagging.join(" ")
            }
        ));
        Ok(())
    }

    /// On a server that keeps a device list, every other rotation revokes a live device first,
    /// as long as two stay live. What it hadn't committed is legitimately lost.
    fn maybe_revoke(&mut self) -> Result<Option<usize>, Failure> {
        let Some(revoke) = self.revoke else {
            return Ok(None);
        };
        let live: Vec<usize> = (0..self.devices.len())
            .filter(|&d| !self.revoked[d])
            .collect();
        if live.len() < 3 || self.rotation_rng.next_u64() % 2 != 0 {
            return Ok(None);
        }
        let index = self.rotation_rng.next_u64() % live.len() as u64;
        let r = live[usize::try_from(index).unwrap_or(0)];
        // What the server holds now, as a device joining now would see it.
        let mut reader = self
            .world
            .device(self.devices.len())
            .map_err(|error| self.fail(format!("a reader device didn't start: {error}")))?;
        reader
            .sync()
            .map_err(|error| self.fail(format!("a reader device failed to sync: {error}")))?;
        let mut kept = contents(&reader.tree());
        for &d in live.iter().filter(|&&d| d != r) {
            kept.extend(contents(&self.fs(d).tree()));
        }
        for content in contents(&self.fs(r).tree()) {
            if !kept.contains(&content) {
                self.dirty.remove(&content);
            }
        }
        revoke(self.world.server.inner(), r)
            .map_err(|error| self.fail(format!("the server refused to revoke d{r}: {error}")))?;
        self.revoked[r] = true;
        self.lagging[r] = true;
        self.summary.revokes += 1;
        Ok(Some(r))
    }

    /// Now and then a revoked device edits and syncs with the keys it kept, or, every other
    /// time, with the current keys as if it had stolen them, so the server's device gate
    /// alone has to stop it: the server must take none of its commits. Its edits never count
    /// as written, so one slipping through would show up on the other devices as content
    /// nobody wrote.
    fn revoked_tries(&mut self) -> Result<(), Failure> {
        for d in 0..self.devices.len() {
            if !self.revoked[d] || self.rotation_rng.next_u64() % 8 != 0 {
                continue;
            }
            let fs = self.fs(d);
            let mut rng = ChaCha20Rng::seed_from_u64(self.rotation_rng.next_u64());
            let edit = edit(&fs, &mut rng, &mut self.counter);
            let stolen = self.rotation_rng.next_u64() % 2 == 0;
            let result = {
                let mut device = lock(&self.devices[d]);
                // Otherwise the keys from before its revoke, and no key fetch: a revoked
                // device gets no newer keys.
                let keys = if stolen {
                    self.world.keys().0
                } else {
                    collection_keys(self.revoke_epoch[d])
                };
                device
                    .engine
                    .update_keys(keys, trusted_keys(self.world.trusted));
                device.sync()
            };
            match result {
                Ok(report) if report.commits > 0 => {
                    return Err(self.fail(format!(
                        "the server took {} commits from revoked d{d}",
                        report.commits
                    )));
                }
                Ok(report) => self.log(format_args!(
                    "revoked d{d} user: {}, sync{}: {}",
                    edit.description,
                    if stolen { " with stolen keys" } else { "" },
                    brief(&report)
                )),
                Err(error) => {
                    self.log(format_args!(
                        "revoked d{d} user: {}, sync{}: {error}",
                        edit.description,
                        if stolen { " with stolen keys" } else { "" }
                    ));
                    match error {
                        EngineError::Server(ServerError::Rejected(_)) => {
                            self.summary.revoked_refusals += 1;
                        }
                        EngineError::MissingKey { epoch } => {
                            if epoch >= self.revoke_epoch[d] {
                                self.summary.revoked_blind += 1;
                            }
                        }
                        other => {
                            return Err(
                                self.fail(format!("revoked d{d} sync failed otherwise: {other}"))
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Device `d` syncs; one that runs into newer keys fetches them and syncs again.
    fn sync_device(&mut self, d: usize) -> Result<SyncReport, String> {
        let (epochs, trusted) = (self.world.epochs(), self.world.trusted);
        let (result, fetched) = sync_fetching_keys(&mut lock(&self.devices[d]), epochs, trusted);
        self.fetched(d, fetched);
        result
    }

    fn fetched(&mut self, d: usize, fetched: Option<String>) {
        if let Some(why) = fetched {
            self.summary.key_fetches += 1;
            if why == EngineError::Server(ServerError::KeyEpochMoved).to_string() {
                self.summary.epoch_refusals += 1;
            }
            self.lagging[d] = false;
            self.log(format_args!("d{d} fetches the newer keys ({why})"));
        }
    }

    fn record_edit(&mut self, d: usize, edit: &Edit) {
        self.summary.edits += 1;
        self.log(format_args!("d{d} user: {}", edit.description));
        self.written.extend(edit.added.iter().cloned());
        self.dirty.extend(edit.added.iter().cloned());
        for content in &edit.removed {
            self.dirty.remove(content);
        }
    }

    fn user_edit(&mut self) {
        let d = self.below_usize(self.devices.len());
        if self.revoked[d] {
            return;
        }
        let fs = self.fs(d);
        let edit = edit(&fs, &mut self.rng, &mut self.counter);
        self.record_edit(d, &edit);
    }

    /// Checks a sync that ran without injected failures. After a clean one (nothing
    /// deferred, no user edit during it), everything on the device is on the server.
    fn checked(
        &mut self,
        d: usize,
        what: &str,
        result: Result<SyncReport, String>,
        clean: bool,
    ) -> Result<SyncReport, Failure> {
        let report = match result {
            Ok(report) => report,
            Err(error) => {
                self.log(format_args!("d{d} {what}: error {error}"));
                return Err(self.fail(format!("d{d} {what} failed: {error}")));
            }
        };
        self.log(format_args!("d{d} {what}: {}", brief(&report)));
        self.summary.syncs += 1;
        self.count(&report);
        if let Some(pause) = &report.paused {
            return Err(self.fail(format!("d{d} {what} paused: {pause:?}")));
        }
        self.check_remote(d)?;
        if clean && report.deferred == 0 {
            for content in contents(&self.fs(d).tree()) {
                self.dirty.remove(&content);
            }
        }
        Ok(report)
    }

    /// No two live remote entries share a place (by folded name where case is ignored), and
    /// the node keys hold up (see the crate docs).
    fn check_remote(&self, d: usize) -> Result<(), Failure> {
        let mut live: Vec<(NodeId, Option<RecordKey>)> = Vec::new();
        {
            let device = lock(&self.devices[d]);
            let mut places: BTreeMap<(Option<NodeId>, String), NodeId> = BTreeMap::new();
            for (node, entry) in &device.engine.state().remote {
                if matches!(entry.node.kind, RemoteKind::Deleted) {
                    continue;
                }
                live.push((*node, entry.key.clone()));
                let name = RelPath::root().join(entry.node.name.clone());
                let key = if self.summary.case_insensitive {
                    name.fold_case()
                } else {
                    name.to_string()
                };
                if let Some(other) = places.insert((entry.node.parent, key), *node) {
                    return Err(self.fail(format!(
                        "d{d} sees {other:?} and {node:?} both named {name} in {:?}",
                        entry.node.parent
                    )));
                }
            }
        }
        self.check_keys(d, live)
    }

    /// Every live node has a key, and a key of its own.
    fn check_keys(&self, d: usize, live: Vec<(NodeId, Option<RecordKey>)>) -> Result<(), Failure> {
        let mut seen: Vec<(NodeId, RecordKey)> = Vec::with_capacity(live.len());
        for (node, key) in live {
            let Some(key) = key else {
                return Err(self.fail(format!("d{d}: live {node:?} has no key")));
            };
            if let Some((other, _)) = seen.iter().find(|(_, k)| *k == key) {
                return Err(self.fail(format!("d{d}: {other:?} and {node:?} share a key")));
            }
            seen.push((node, key));
        }
        Ok(())
    }

    /// What every device's index says about the paths where two trees differ.
    fn explain(&self, left: &Tree, right: &Tree) -> String {
        let paths: BTreeSet<&RelPath> = left
            .keys()
            .chain(right.keys())
            .filter(|path| left.get(*path) != right.get(*path))
            .take(4)
            .collect();
        let mut out = String::new();
        for (d, device) in self.devices.iter().enumerate() {
            let device = lock(device);
            let state = device.engine.state();
            for (node, entry) in &state.base {
                if !paths.contains(&entry.path) {
                    continue;
                }
                let remote = state.remote.get(node).map(|remote| &remote.node);
                let _ = write!(
                    out,
                    "\n  d{d} index: {} is {node:?} {:?} {:?}; remote: {:?}",
                    entry.path, entry.kind, entry.version, remote
                );
            }
        }
        out
    }

    /// The server fills up: the account quota or its disk.
    fn fill_up(&mut self) {
        let full = if self.full_rng.next_u64() % 2 == 0 {
            ServerError::QuotaExceeded
        } else {
            ServerError::StorageFull
        };
        self.log(format_args!("server full: {full}"));
        self.world.server.set_full(Some(full.clone()));
        self.full = Some(full);
        self.summary.full_episodes += 1;
    }

    /// Space returns. Each paused device hears it at once (the `Storage` event) or misses it
    /// and resumes only at the settle, as the client's slow re-check would.
    fn free_space(&mut self) {
        self.world.server.set_full(None);
        self.full = None;
        let mut heard = Vec::new();
        for (d, device) in self.devices.iter().enumerate() {
            let mut device = lock(device);
            if device.engine.full().is_some() && self.full_rng.next_u64() % 3 != 0 {
                device.engine.resume_uploads();
                heard.push(d);
            }
        }
        self.log(format_args!(
            "server has space again; resumed at once: {heard:?}"
        ));
    }

    fn count(&mut self, report: &SyncReport) {
        if report.full.is_some() {
            self.summary.full_syncs += 1;
        }
        self.summary.commits += report.commits;
        self.summary.retries += report.retries;
        self.summary.conflicts += report.conflicts.len();
    }

    fn sync(&mut self) -> Result<(), Failure> {
        let Some(d) = self.online_device() else {
            return Ok(());
        };
        // While the server is full, a device whose uploads are paused must not keep asking.
        let paused = self.full.is_some() && lock(&self.devices[d]).engine.full().is_some();
        let before = self.world.server.full_refusals();
        let result = self.sync_device(d);
        let refused = self.world.server.full_refusals() - before;
        if paused && refused > 1 {
            return Err(self.fail(format!(
                "d{d} had {refused} chunk requests refused while its uploads were paused"
            )));
        }
        self.checked(d, "sync", result, true).map(drop)
    }

    /// A sync during which, at a random server operation, another device syncs, the user of
    /// the syncing device edits, or both.
    fn interleaved_sync(&mut self) -> Result<(), Failure> {
        let Some(a) = self.online_device() else {
            return Ok(());
        };
        let others: Vec<usize> = self.online().into_iter().filter(|&b| b != a).collect();
        let other = if others.is_empty() || self.below(4) == 0 {
            None
        } else {
            let index = self.below_usize(others.len());
            Some(others[index])
        };
        let user_edits = other.is_none() || self.below(3) == 0;
        let at = self.below_usize(12);

        let fs = self.fs(a);
        let other_device = other.map(|b| Arc::clone(&self.devices[b]));
        let mut rng = ChaCha20Rng::seed_from_u64(self.rng.next_u64());
        let mut counter = self.counter;
        let slot: Arc<Mutex<Option<Interleaved>>> = Arc::default();
        let out = Arc::clone(&slot);
        let (epochs, trusted) = (self.world.epochs(), self.world.trusted);
        self.world.server.interleave_after(
            at,
            Box::new(move || {
                let edit = user_edits.then(|| edit(&fs, &mut rng, &mut counter));
                let (sync, fetched) = other_device.map_or((None, None), |device| {
                    let (result, fetched) = sync_fetching_keys(&mut lock(&device), epochs, trusted);
                    (Some(result), fetched)
                });
                *lock(&out) = Some(Interleaved {
                    edit,
                    sync,
                    fetched,
                    counter,
                });
            }),
        );
        let result = self.sync_device(a);
        self.world.server.cancel_failures();

        let fired = lock(&slot).take();
        let mut clean = true;
        if let Some(inside) = fired {
            self.summary.interleavings += 1;
            self.counter = inside.counter;
            self.log(format_args!(
                "d{a} sync interrupted before server operation {at}"
            ));
            if let Some(edit) = &inside.edit {
                clean = false;
                self.record_edit(a, edit);
            }
            if let Some(b) = other {
                self.fetched(b, inside.fetched);
            }
            if let (Some(b), Some(result)) = (other, inside.sync) {
                self.checked(b, "sync inside", result, true)?;
            }
        }
        self.checked(a, "interrupted sync", result, clean).map(drop)
    }

    /// A sync with a failure injected at a random file system, server or index operation,
    /// then often a crash-restart.
    fn faulty_sync(&mut self) -> Result<(), Failure> {
        let Some(d) = self.online_device() else {
            return Ok(());
        };
        let (fs, index) = {
            let device = lock(&self.devices[d]);
            (Arc::clone(&device.fs), Arc::clone(&device.index))
        };
        let failure = match self.below(3) {
            0 => {
                let at = self.below_usize(40);
                fs.fail_after(at, FsError::Io("injected failure".into()));
                format!("file system operation {at}")
            }
            1 => {
                let at = self.below_usize(15);
                let kind = match self.below(3) {
                    0 => ServerFailure::Unavailable,
                    1 => ServerFailure::LostResponse,
                    _ => ServerFailure::Conflict,
                };
                self.world.server.fail_after(at, kind);
                format!("server operation {at} ({kind:?})")
            }
            _ => {
                let at = self.below_usize(6);
                index.fail_apply_after(at);
                format!("index transaction {at}")
            }
        };
        let result = lock(&self.devices[d]).sync();
        fs.cancel_failures();
        self.world.server.cancel_failures();
        index.cancel_failures();
        self.summary.faults += 1;
        match result {
            Ok(report) => {
                self.log(format_args!(
                    "d{d} sync, failing at {failure}: {}",
                    brief(&report)
                ));
                self.count(&report);
                if let Some(pause) = &report.paused {
                    return Err(self.fail(format!("d{d} faulty sync paused: {pause:?}")));
                }
            }
            Err(error) => self.log(format_args!("d{d} sync, failing at {failure}: {error}")),
        }
        self.check_remote(d)?;
        if self.below(2) == 0 {
            self.crash(d)?;
        }
        Ok(())
    }

    fn crash(&mut self, d: usize) -> Result<(), Failure> {
        self.summary.crashes += 1;
        self.log(format_args!("d{d} crashes and restarts"));
        let device = Arc::clone(&self.devices[d]);
        let reopened = self.world.reopen(&mut lock(&device));
        // A restarted device unwraps the keys there are now.
        self.lagging[d] = false;
        reopened.map_err(|error| self.fail(format!("d{d} didn't restart: {error}")))
    }

    fn clock_jump(&mut self) {
        const HOUR: u64 = 3_600_000;
        let now = oxisoft_drive_core::Clock::now_ms(&*self.world.clock);
        if self.below(2) == 0 {
            let jump = self.below(30 * 24 * HOUR);
            self.world.clock.set(now + jump);
            self.log(format_args!("clock jumps {jump} ms forward"));
        } else {
            let jump = self.below(48 * HOUR);
            self.world.clock.set(now.saturating_sub(jump));
            self.log(format_args!("clock jumps {jump} ms back"));
        }
    }

    fn go_offline(&mut self) {
        let d = self.below_usize(self.devices.len());
        let ticks = 5 + self.below_usize(40);
        if self.revoked[d] {
            return;
        }
        self.offline_until[d] = self.tick + ticks;
        self.log(format_args!("d{d} goes offline for {ticks} ticks"));
    }

    /// Every device syncs until none has anything left to do; then the invariants.
    fn settle(&mut self, epoch: usize) -> Result<(), Failure> {
        self.offline_until.fill(0);
        // A lagging device that never ran into the newer keys fetches them now, as the client
        // does on its periodic key check.
        // A device that missed the space coming back finds out by its slow re-check.
        for device in &self.devices {
            lock(device).engine.resume_uploads();
        }
        for d in 0..self.devices.len() {
            if self.lagging[d] && !self.revoked[d] {
                let (keys, trusted) = self.world.keys();
                lock(&self.devices[d]).engine.update_keys(keys, trusted);
                self.fetched(d, Some("periodic key check".to_owned()));
            }
        }
        let expected = self.dirty.clone();
        let mut quiet = false;
        for _ in 0..16 {
            let mut work = 0;
            for d in 0..self.devices.len() {
                if self.revoked[d] {
                    continue;
                }
                let result = self.sync_device(d);
                let report = self.checked(d, "settling sync", result, true)?;
                work += report.planned + report.deferred;
            }
            if work == 0 {
                quiet = true;
                break;
            }
        }
        if !quiet {
            return Err(self.fail("devices did not settle"));
        }
        let live: Vec<usize> = (0..self.devices.len())
            .filter(|&d| !self.revoked[d])
            .collect();
        let reference = live[0];
        let first = lock(&self.devices[reference]).tree();
        for &d in &live[1..] {
            let tree = lock(&self.devices[d]).tree();
            if tree != first {
                return Err(self.fail(format!(
                    "device {d} differs from device {reference}: {}{}",
                    difference(&first, &tree),
                    self.explain(&first, &tree)
                )));
            }
        }
        let mut fresh = self
            .world
            .device(self.devices.len())
            .map_err(|error| self.fail(format!("a new device didn't start: {error}")))?;
        fresh
            .sync()
            .map_err(|error| self.fail(format!("a new device failed to sync: {error}")))?;
        let tree = fresh.tree();
        if tree != first {
            return Err(self.fail(format!(
                "a new device differs from device {reference}: {}",
                difference(&first, &tree)
            )));
        }
        self.check_settled_keys(&live, &fresh)?;
        self.check_attestations(&live)?;
        if let Some(leftover) = first.keys().find(|path| {
            path.to_string()
                .split('/')
                .any(|name| name.starts_with(".oxidrive"))
        }) {
            return Err(self.fail(format!("left behind: {leftover}")));
        }
        let present = contents(&first);
        let lost: Vec<u64> = expected.difference(&present).map(|c| number(c)).collect();
        if !lost.is_empty() {
            return Err(self.fail(format!("lost contents {lost:?}")));
        }
        let foreign: Vec<u64> = present
            .difference(&self.written)
            .map(|c| number(c))
            .collect();
        if !foreign.is_empty() {
            return Err(self.fail(format!("contents nobody wrote {foreign:?}")));
        }
        self.dirty.clear();
        self.log(format_args!(
            "epoch {epoch} settled: {} entries",
            first.len()
        ));
        Ok(())
    }

    /// Once quiet, on an honest server: two attestation passes of every live device raise no
    /// alarm (invariant 6, DR-136).
    fn check_attestations(&mut self, live: &[usize]) -> Result<(), Failure> {
        let Some(attest) = self.attest else {
            return Ok(());
        };
        for round in 0..2 {
            let mut heads: Vec<Option<Head>> = Vec::with_capacity(live.len());
            for &d in live {
                let result = attest(&mut lock(&self.devices[d]));
                let (report, head) = result.map_err(|error| {
                    self.fail(format!("d{d} attestation pass {round} failed: {error}"))
                })?;
                if let Some(error) = &report.publish_error {
                    return Err(self.fail(format!("d{d} failed to publish its head: {error}")));
                }
                // A revoked device's last head stays on the server, signed by a device the
                // others no longer trust.
                if report.dropped > 0 && self.summary.revokes == 0 {
                    return Err(self.fail(format!(
                        "d{d} dropped {} attestations from an honest server",
                        report.dropped
                    )));
                }
                // A collection without commits has no head (DR-155): nothing to attest,
                // nobody to confirm it. Once quiet, every live device holds the same head.
                if heads.first().is_some_and(|first| *first != head) {
                    return Err(self.fail(format!(
                        "d{d} holds another head than d{} once quiet",
                        live[0]
                    )));
                }
                if round == 1 && live.len() > 1 && head.is_some() && report.confirmed_ms.is_none() {
                    return Err(self.fail(format!(
                        "d{d} was not confirmed current by any other device"
                    )));
                }
                heads.push(head);
                self.summary.attest_passes += 1;
            }
        }
        Ok(())
    }

    /// Once quiet: every live device and the fresh one hold the same node keys, all under
    /// the current key epoch (invariant 5).
    fn check_settled_keys(&self, live: &[usize], fresh: &Device<S>) -> Result<(), Failure> {
        let reference = live[0];
        let keys = live_keys(&lock(&self.devices[reference]));
        for &d in &live[1..] {
            if live_keys(&lock(&self.devices[d])) != keys {
                return Err(self.fail(format!(
                    "device {d} holds other node keys than device {reference}"
                )));
            }
        }
        if live_keys(fresh) != keys {
            return Err(self.fail(format!(
                "a new device holds other node keys than device {reference}"
            )));
        }
        let key_epoch = self.world.epochs() - 1;
        for d in live.iter().copied().chain([self.devices.len()]) {
            let stale = if d == self.devices.len() {
                stale_node(fresh, key_epoch)
            } else {
                stale_node(&lock(&self.devices[d]), key_epoch)
            };
            if let Some((node, key_gen)) = stale {
                return Err(self.fail(format!(
                    "rotation incomplete: d{d} sees live {node:?} at key epoch {key_gen}, not {key_epoch}"
                )));
            }
        }
        Ok(())
    }
}

/// One sync; if it runs into keys this device lacks (a record of a newer epoch, or the
/// server's epoch gate), the device fetches the current keys, as the client does, and syncs
/// again. Returns why it fetched, if it did.
fn sync_fetching_keys<S: ServerApi>(
    device: &mut Device<S>,
    epochs: u32,
    trusted: usize,
) -> (Result<SyncReport, String>, Option<String>) {
    match device.sync() {
        Err(
            error @ (EngineError::MissingKey { .. }
            | EngineError::Server(ServerError::KeyEpochMoved)),
        ) => {
            device
                .engine
                .update_keys(collection_keys(epochs), trusted_keys(trusted));
            let result = device.sync().map_err(|e| e.to_string());
            (result, Some(error.to_string()))
        }
        other => (other.map_err(|e| e.to_string()), None),
    }
}

/// A live node whose record is not yet under epoch `epoch`'s keys, with its key epoch.
fn stale_node<S: ServerApi>(device: &Device<S>, epoch: u32) -> Option<(NodeId, u32)> {
    device
        .engine
        .state()
        .remote
        .iter()
        .find(|(_, entry)| {
            !matches!(entry.node.kind, RemoteKind::Deleted) && entry.key_gen != epoch
        })
        .map(|(node, entry)| (*node, entry.key_gen))
}

/// The key of every live node a device knows.
fn live_keys<S: ServerApi>(device: &Device<S>) -> BTreeMap<NodeId, Option<RecordKey>> {
    device
        .engine
        .state()
        .remote
        .iter()
        .filter(|(_, entry)| !matches!(entry.node.kind, RemoteKind::Deleted))
        .map(|(node, entry)| (*node, entry.key.clone()))
        .collect()
}

fn brief(report: &SyncReport) -> String {
    format!(
        "planned {}, commits {}, retries {}, conflicts {}, deferred {}{}",
        report.planned,
        report.commits,
        report.retries,
        report.conflicts.len(),
        report.deferred,
        report.full.map_or_else(String::new, |source| format!(
            ", uploads paused ({source:?} full)"
        ))
    )
}

/// A content's number (its first eight bytes).
fn number(content: &[u8]) -> u64 {
    content
        .get(..8)
        .and_then(|bytes| bytes.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

/// The paths where two trees differ, with content numbers (`-` for a folder, `none` for
/// missing).
fn difference(left: &Tree, right: &Tree) -> String {
    let paths: BTreeSet<&RelPath> = left.keys().chain(right.keys()).collect();
    let show = |entry: Option<&Option<Vec<u8>>>| match entry {
        None => "none".to_owned(),
        Some(None) => "-".to_owned(),
        Some(Some(content)) => format!("#{}", number(content)),
    };
    paths
        .into_iter()
        .filter(|path| left.get(*path) != right.get(*path))
        .take(10)
        .map(|path| {
            format!(
                "{path}: {} vs {}",
                show(left.get(path)),
                show(right.get(path))
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Names that collide, differ only in case, and nest.
const NAMES: [&str; 6] = ["a", "b", "c.txt", "d.txt", "e", "A"];

fn pick<T: Clone>(rng: &mut ChaCha20Rng, items: &[T]) -> Option<T> {
    if items.is_empty() {
        return None;
    }
    let index = usize::try_from(rng.next_u64() % items.len() as u64).unwrap_or(0);
    items.get(index).cloned()
}

fn random_name(rng: &mut ChaCha20Rng) -> Option<Name> {
    Name::new(pick(rng, &NAMES)?).ok()
}

/// A unique content: its number, then random bytes (often several chunks).
fn content(rng: &mut ChaCha20Rng, counter: &mut u64) -> Vec<u8> {
    *counter += 1;
    let mut bytes = counter.to_le_bytes().to_vec();
    let extra = usize::try_from(rng.next_u32() % 3000).unwrap_or(0);
    let mut noise = vec![0; extra];
    rng.fill_bytes(&mut noise);
    bytes.extend(noise);
    bytes
}

/// One random user edit: a new file, a changed file, a new folder, a deletion or a move.
fn edit(fs: &MemFs, rng: &mut ChaCha20Rng, counter: &mut u64) -> Edit {
    let tree = fs.tree();
    let before = contents(&tree);
    let folders: Vec<RelPath> = std::iter::once(RelPath::root())
        .chain(
            tree.iter()
                .filter(|(_, c)| c.is_none())
                .map(|(p, _)| p.clone()),
        )
        .collect();
    let files: Vec<RelPath> = tree
        .iter()
        .filter(|(_, c)| c.is_some())
        .map(|(p, _)| p.clone())
        .collect();
    let all: Vec<RelPath> = tree.keys().cloned().collect();
    let exists = |candidate: &RelPath| {
        tree.keys().any(|p| {
            p == candidate
                || (fs.rules().case_insensitive && p.fold_case() == candidate.fold_case())
        })
    };
    let new_path = |rng: &mut ChaCha20Rng| {
        let folder = pick(rng, &folders)?;
        let path = folder.join(random_name(rng)?);
        (!exists(&path)).then_some(path)
    };
    let description = match rng.next_u32() % 10 {
        0..=2 => new_path(rng).map(|path| {
            let bytes = content(rng, counter);
            fs.write(&path, &bytes);
            format!("write new {path} #{}", number(&bytes))
        }),
        3..=4 => pick(rng, &files).map(|path| {
            let bytes = content(rng, counter);
            fs.write(&path, &bytes);
            format!("change {path} to #{}", number(&bytes))
        }),
        5 => new_path(rng).map(|path| {
            fs.mkdir(&path);
            format!("mkdir {path}")
        }),
        6 => pick(rng, &all).map(|path| {
            fs.remove(&path);
            format!("remove {path}")
        }),
        _ => pick(rng, &all).and_then(|path| {
            let target = new_path(rng)?;
            (!target.starts_with(&path)).then(|| {
                fs.move_entry(&path, &target);
                format!("move {path} to {target}")
            })
        }),
    };
    let after = contents(&fs.tree());
    Edit {
        description: description.unwrap_or_else(|| "nothing".to_owned()),
        added: after.difference(&before).cloned().collect(),
        removed: before.difference(&after).cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_reproduces_its_run() {
        let config = Config {
            epochs: 2,
            ticks: 30,
        };
        let first = run(5, config).unwrap();
        assert_eq!(run(5, config).unwrap(), first);
        assert!(first.syncs > 0 && first.edits > 0);
    }

    #[test]
    fn failures_and_summaries_read_well() {
        let failure = Failure {
            seed: 3,
            config: Config::default(),
            tick: 7,
            message: "lost contents [4]".into(),
            trace: vec!["t1 d0 user: mkdir a".into()],
        };
        let text = failure.to_string();
        assert!(text.contains("seed 3 failed at tick 7: lost contents [4]"));
        assert!(text.contains("cargo xtask sim --seed 3 --epochs 4 --ticks 60"));
        assert!(text.contains("  t1 d0 user: mkdir a"));
        let summary = Summary {
            devices: 3,
            case_insensitive: true,
            ..Summary::default()
        };
        assert!(
            summary
                .to_string()
                .starts_with("3 devices (case-insensitive), 0 edits")
        );
    }

    #[test]
    fn differences_name_paths_and_contents() {
        let path = |text: &str| RelPath::parse(text).unwrap();
        let mut content = 9u64.to_le_bytes().to_vec();
        content.push(1);
        let left: Tree = [(path("x"), Some(content)), (path("f"), None)].into();
        let right: Tree = [(path("f"), None)].into();
        assert_eq!(difference(&left, &right), "x: #9 vs none");
        assert_eq!(number(b"short"), 0);
    }
}
