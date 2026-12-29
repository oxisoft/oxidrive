//! The device list simulator (DR-137, `docs/device-list.md` part 1): three devices of one
//! account sync through a [`MaliciousServer`] while the account revokes one of them; later the
//! server serves a victim (never the revoked device) the signed list from before the revoke
//! for a while, then the real one again. Devices edit, sync, run device list passes, crash and
//! meet injected server failures. Reproducible from its seed alone, on the in-memory server.
//!
//! Invariants, checked after every action:
//!
//! 1. **No rollback:** no device ever accepts a list older than one it accepted before, and a
//!    victim that followed the revoke refuses the old list on every fault-free pass, as a
//!    refused list (`DeviceListError::List`).
//! 2. **Refused means stopped:** after a refusal the victim's syncs fail with the same error
//!    until a pass accepts a list again; across a crash it still distrusts the revoked device.
//! 3. **No false refusal:** an honest device, and the victim outside the old-list window,
//!    never gets a device list error.
//! 4. **The revoke holds:** once a device accepted the newer list, the revoked device is never
//!    trusted again and its key is kept for the chain only.
//!
//! At the end the server is honest again: every live device's fault-free pass accepts the
//! newer list, they sync without errors (the revoked device's earlier commits included) and
//! hold the same tree.

use std::fmt;
use std::sync::Arc;

use oxisoft_drive_core::{
    AccountTrust, DeviceListError, DevicesApi, EngineError, FsRules, RelPath,
};
use oxisoft_drive_proto::DeviceId;
use oxisoft_drive_proto::api::Devices;
use oxisoft_drive_testkit::{
    ACCOUNT, Device, Flaky, MaliciousServer, ServerFailure, ServerOp, ServiceServer, World,
    account_signing_key, block_on,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

use crate::{Config, Failure};

/// The devices of a run.
const DEVICES: usize = 3;

/// What a device list run did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicesSummary {
    /// The revoked device.
    pub revoked: usize,
    /// The device served the old list.
    pub victim: usize,
    /// The action the revoke happened at.
    pub revoke_at: usize,
    /// The action the server started serving the victim the old list at.
    pub rollback_at: usize,
    /// The action it served the real list again at.
    pub restore_at: usize,
    /// Whether the victim had accepted the newer list before the old one came.
    pub followed: bool,
    /// Syncs (failed ones included).
    pub syncs: usize,
    /// Device list passes (failed ones included).
    pub passes: usize,
    /// Passes the victim refused.
    pub refusals: usize,
    /// Injected server failures.
    pub faults: usize,
    /// Crashes and restarts.
    pub crashes: usize,
}

impl fmt::Display for DevicesSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "device {} revoked at action {}, old list to device {} from {} to {} ({}): {} syncs, \
             {} passes, {} refused, {} faults, {} crashes",
            self.revoked,
            self.revoke_at,
            self.victim,
            self.rollback_at,
            self.restore_at,
            if self.followed {
                "had followed"
            } else {
                "had not followed"
            },
            self.syncs,
            self.passes,
            self.refusals,
            self.faults,
            self.crashes
        )
    }
}

type Dev = Device<MaliciousServer>;

fn id(number: usize) -> DeviceId {
    DeviceId::from_key(&World::<MaliciousServer>::signing_key(number).verifying_key())
}

/// Where the run is on its timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Every device trusted.
    Before,
    /// The revoke happened, the server is honest.
    Revoked,
    /// The victim gets the list from before the revoke.
    OldList,
    /// The server is honest again.
    Restored,
}

struct Sim {
    seed: u64,
    config: Config,
    tick: usize,
    trace: Vec<String>,
    rng: ChaCha20Rng,
    world: World<MaliciousServer>,
    server: MaliciousServer,
    views: Vec<Arc<Flaky<MaliciousServer>>>,
    devices: Vec<Dev>,
    summary: DevicesSummary,
    phase: Phase,
    before: Devices,
    after: Devices,
    after_version: u64,
    /// The highest list version each device accepted.
    known: [u64; DEVICES],
    /// The victim refused the last list it was served (engine state until a pass accepts one
    /// or it restarts).
    refusing: Option<EngineError>,
    counter: u64,
}

fn setup_failure(seed: u64, config: Config, message: impl fmt::Display) -> Failure {
    Failure {
        seed,
        config,
        tick: 0,
        message: format!("setup: {message}"),
        trace: Vec::new(),
    }
}

/// The account's list naming every device, then the list after `revoked`'s revoke.
fn lists(revoked: usize) -> Result<(Devices, Devices), String> {
    let service = ServiceServer::sqlite(DEVICES - 1).map_err(|error| error.to_string())?;
    let before = block_on(DevicesApi::devices(&service)).map_err(|error| error.to_string())?;
    service
        .revoke(id(revoked))
        .map_err(|error| error.to_string())?;
    let after = block_on(DevicesApi::devices(&service)).map_err(|error| error.to_string())?;
    Ok((before, after))
}

/// Runs the device list simulation for `seed`.
///
/// # Errors
///
/// The first broken invariant, with the trace that led to it.
pub fn run_devices(seed: u64, config: Config) -> Result<DevicesSummary, Failure> {
    // Its own stream, apart from the other simulators' for the same seed.
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0x6465_7669_6365_6c73);
    let draw = |rng: &mut ChaCha20Rng, bound: usize| {
        usize::try_from(rng.next_u64() % bound.max(1) as u64).unwrap_or(0)
    };
    let revoked = draw(&mut rng, DEVICES);
    let victim = (revoked + 1 + draw(&mut rng, DEVICES - 1)) % DEVICES;
    let steps = config.epochs.saturating_mul(config.ticks).max(8);
    let quarter = (steps / 4).max(1);
    let revoke_at = quarter + draw(&mut rng, quarter);
    // One run in three withholds the revoke from the victim from the start: it never follows
    // the newer list before the old one comes (withholding, not a rollback).
    let rollback_at = if draw(&mut rng, 3) == 0 {
        revoke_at
    } else {
        revoke_at + 1 + draw(&mut rng, quarter)
    };
    let restore_at = (rollback_at + 1 + draw(&mut rng, quarter)).min(steps);
    let (before, after) = lists(revoked).map_err(|error| setup_failure(seed, config, error))?;
    let after_version = after
        .list
        .decode_unverified()
        .map_err(|error| setup_failure(seed, config, error))?
        .version;
    let server = MaliciousServer::new();
    server.main().set_devices(before.clone());
    let world = World::with_server(FsRules::default(), DEVICES - 1, server.clone()).with_account(
        AccountTrust {
            account: ACCOUNT,
            key: account_signing_key().verifying_key(),
        },
    );
    let views = (0..DEVICES)
        .map(|number| {
            let view = if number == victim {
                server.victim(id(number))
            } else {
                server.clone()
            };
            world.set_view(number, view)
        })
        .collect();
    let mut sim = Sim {
        seed,
        config,
        tick: 0,
        trace: Vec::new(),
        rng,
        world,
        server,
        views,
        devices: Vec::new(),
        summary: DevicesSummary {
            revoked,
            victim,
            revoke_at,
            rollback_at,
            restore_at,
            followed: false,
            syncs: 0,
            passes: 0,
            refusals: 0,
            faults: 0,
            crashes: 0,
        },
        phase: Phase::Before,
        before,
        after,
        after_version,
        known: [0; DEVICES],
        refusing: None,
        counter: 0,
    };
    for number in 0..DEVICES {
        let device = sim
            .world
            .device(number)
            .map_err(|error| sim.fail(format!("device {number} won't open: {error}")))?;
        sim.devices.push(device);
    }
    for d in 0..DEVICES {
        sim.pass(d, true)?;
    }
    for tick in 1..=steps {
        sim.tick = tick;
        if tick == revoke_at {
            sim.revoke();
        }
        if tick == rollback_at {
            sim.roll_back();
        }
        if tick == restore_at {
            sim.restore();
        }
        sim.step()?;
    }
    sim.finish()?;
    Ok(sim.summary)
}

impl Sim {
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
        self.trace.push(format!("{:>4} {line}", self.tick));
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.rng.next_u64() % bound.max(1) as u64).unwrap_or(0)
    }

    fn victim(&self) -> usize {
        self.summary.victim
    }

    fn revoked(&self) -> usize {
        self.summary.revoked
    }

    /// The devices still acting: the revoked one stops at its revoke.
    fn live(&self) -> Vec<usize> {
        (0..DEVICES)
            .filter(|d| self.phase == Phase::Before || *d != self.revoked())
            .collect()
    }

    fn revoke(&mut self) {
        self.server.main().set_devices(self.after.clone());
        self.phase = Phase::Revoked;
        self.log(format!("account: revokes d{}", self.revoked()));
    }

    fn roll_back(&mut self) {
        self.server.serve_victim_devices(Some(self.before.clone()));
        self.phase = Phase::OldList;
        let victim = self.victim();
        self.summary.followed = self.known[victim] >= self.after_version;
        self.log(format!(
            "server: old list to d{victim} (followed {})",
            self.summary.followed
        ));
    }

    fn restore(&mut self) {
        if self.phase == Phase::OldList {
            self.server.serve_victim_devices(None);
            self.phase = Phase::Restored;
            self.log("server: real list again");
        }
    }

    fn step(&mut self) -> Result<(), Failure> {
        let roll = self.below(100);
        let live = self.live();
        let d = live[self.below(live.len())];
        if roll < 10 {
            let failure = match self.below(2) {
                0 => ServerFailure::Unavailable,
                _ => ServerFailure::LostResponse,
            };
            let ops = [
                ServerOp::Append,
                ServerOp::CommitsAfter,
                ServerOp::Head,
                ServerOp::Devices,
            ];
            let op = ops[self.below(ops.len())];
            self.views[d].fail_next(op, failure);
            self.summary.faults += 1;
            self.log(format!("fault: d{d} next {op:?} {failure:?}"));
        } else if roll < 15 {
            self.crash(d)?;
        } else if roll < 55 {
            self.counter += 1;
            let name = format!("d{d}-{}.txt", self.counter % 7);
            let path = RelPath::parse(&name).map_err(|error| self.fail(format!("{error}")))?;
            self.devices[d]
                .fs
                .write(&path, format!("{} {}", d, self.counter).as_bytes());
            self.sync(d, false)?;
        } else if roll < 65 && self.phase == Phase::OldList {
            let victim = self.victim();
            self.pass(victim, true)?;
        } else {
            self.pass(d, false)?;
        }
        Ok(())
    }

    fn crash(&mut self, d: usize) -> Result<(), Failure> {
        self.world
            .reopen(&mut self.devices[d])
            .map_err(|error| self.fail(format!("d{d} won't reopen: {error}")))?;
        self.summary.crashes += 1;
        self.log(format!("crash: d{d}"));
        if d == self.victim() {
            // The refusal lives in the engine; the remembered list survives in the index.
            self.refusing = None;
        }
        self.check_revoke_held(d, "after a restart")
    }

    /// Invariant 4 for `d`: once it knows the newer list, the revoked device stays revoked.
    fn check_revoke_held(&self, d: usize, when: &str) -> Result<(), Failure> {
        if self.known[d] >= self.after_version
            && !self.devices[d]
                .engine
                .revoked()
                .contains_key(&id(self.revoked()))
        {
            return Err(self.fail(format!(
                "invariant 4: d{d} knows list v{} yet no longer holds d{} as revoked {when}",
                self.known[d],
                self.revoked()
            )));
        }
        Ok(())
    }

    fn is_refused_list(error: &EngineError) -> bool {
        matches!(error, EngineError::DeviceList(DeviceListError::List(_)))
    }

    /// Whether the victim is in the window where it must refuse the served list.
    fn victim_must_refuse(&self) -> bool {
        self.phase == Phase::OldList && self.known[self.victim()] >= self.after_version
    }

    fn sync(&mut self, d: usize, checked: bool) -> Result<(), Failure> {
        if checked {
            self.views[d].cancel_failures();
        }
        self.summary.syncs += 1;
        let result = self.devices[d].sync();
        match &result {
            Ok(_) => self.log(format!("sync: d{d} ok")),
            Err(error) => self.log(format!("sync: d{d} {error}")),
        }
        if d == self.victim()
            && let Some(refused) = self.refusing.clone()
        {
            return match result {
                Err(error) if error == refused => Ok(()),
                other => Err(self.fail(format!(
                    "invariant 2: the victim d{d} refused its list ({refused}) yet synced: \
                     {other:?}"
                ))),
            };
        }
        match result {
            Err(EngineError::DeviceList(error)) => Err(self.fail(format!(
                "invariant 3: d{d} sync failed on the device list: {error}"
            ))),
            Err(error) if checked => {
                Err(self.fail(format!("checked sync of d{d} failed: {error}")))
            }
            _ => Ok(()),
        }
    }

    /// One device list pass of `d`; `checked` = fault-free (failures cancelled first).
    fn pass(&mut self, d: usize, checked: bool) -> Result<(), Failure> {
        if checked {
            self.views[d].cancel_failures();
        }
        self.summary.passes += 1;
        let must_refuse = d == self.victim() && self.victim_must_refuse();
        let result = self.devices[d].devices_pass();
        match result {
            Ok(report) => {
                self.log(format!(
                    "pass: d{d} ok v{} changed {} trusted {} revoked {}",
                    report.version, report.changed, report.trusted, report.revoked
                ));
                if must_refuse {
                    return Err(self.fail(format!(
                        "invariant 1: the victim d{d} accepted v{} after following v{}",
                        report.version, self.known[d]
                    )));
                }
                if report.version < self.known[d] {
                    return Err(self.fail(format!(
                        "invariant 1: d{d} accepted v{} after v{}",
                        report.version, self.known[d]
                    )));
                }
                self.known[d] = report.version;
                if d == self.victim() {
                    self.refusing = None;
                }
                if report.version >= self.after_version
                    && (report.trusted != DEVICES - 1
                        || self.devices[d]
                            .engine
                            .revoked()
                            .get(&id(self.revoked()))
                            .is_none())
                {
                    return Err(self.fail(format!(
                        "invariant 4: d{d} accepted v{} but trusts {} devices, revoked map {:?}",
                        report.version,
                        report.trusted,
                        self.devices[d].engine.revoked().keys().collect::<Vec<_>>()
                    )));
                }
                Ok(())
            }
            Err(error) => {
                self.log(format!("pass: d{d} {error}"));
                if Self::is_refused_list(&error) && must_refuse {
                    self.summary.refusals += 1;
                    self.refusing = Some(error);
                    return self.check_revoke_held(d, "after refusing the old list");
                }
                if must_refuse && checked {
                    return Err(self.fail(format!(
                        "invariant 1: the victim d{d}'s checked pass failed otherwise: {error}"
                    )));
                }
                if let EngineError::DeviceList(inner) = &error {
                    return Err(self.fail(format!(
                        "invariant 3: d{d} refused a list it should accept: {inner}"
                    )));
                }
                if checked {
                    return Err(self.fail(format!("checked pass of d{d} failed: {error}")));
                }
                Ok(())
            }
        }
    }

    fn finish(&mut self) -> Result<(), Failure> {
        self.tick += 1;
        self.log("finish");
        self.restore();
        if self.phase != Phase::Restored {
            self.phase = Phase::Restored;
        }
        for view in &self.views {
            view.cancel_failures();
        }
        let live = self.live();
        for &d in &live {
            self.pass(d, true)?;
            if self.known[d] != self.after_version {
                return Err(self.fail(format!(
                    "d{d} ends on v{}, not the newer list v{}",
                    self.known[d], self.after_version
                )));
            }
        }
        for _ in 0..3 {
            for &d in &live {
                self.sync(d, true)?;
            }
        }
        if let [first, rest @ ..] = live.as_slice() {
            let tree = self.devices[*first].tree();
            for d in rest {
                if self.devices[*d].tree() != tree {
                    return Err(self.fail(format!("d{first} and d{d} differ at the end")));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_case_passes_on_some_seeds() {
        let (mut followed, mut not_followed, mut refused) = (0, 0, 0);
        for seed in 0..30 {
            let summary = run_devices(seed, Config::default()).unwrap_or_else(|failure| {
                panic!("{failure}");
            });
            if summary.followed {
                followed += 1;
            } else {
                not_followed += 1;
            }
            if summary.refusals > 0 {
                refused += 1;
            }
        }
        assert!(
            followed > 0 && not_followed > 0,
            "{followed} / {not_followed}"
        );
        assert!(refused > 0, "no run refused the old list");
    }

    /// A longer search for the daily stress job (`cargo xtask stress`).
    #[test]
    #[ignore = "long: about 200 device list runs, daily stress job"]
    fn many_seeds() {
        for seed in 1000..1200 {
            if let Err(failure) = run_devices(seed, Config::default()) {
                panic!("{failure}");
            }
        }
    }

    #[test]
    fn a_seed_reproduces_its_run() {
        let config = Config {
            epochs: 2,
            ticks: 30,
        };
        assert_eq!(run_devices(5, config), run_devices(5, config));
    }
}
