//! The malicious server simulator (DR-136, `docs/head-attestations.md`): three devices sync
//! through a [`MaliciousServer`] that at a random moment freezes or forks one random victim
//! (optionally hiding the attestations between the victim and the others), or stays honest,
//! while the devices edit, sync, run attestation passes, crash and meet injected server
//! failures. Reproducible from its seed alone, on the in-memory server.
//!
//! Invariants, checked after every action:
//!
//! 1. **Caught in one pass:** once an honest device has published a head past the split, the
//!    victim's next fault-free attestation pass raises an alarm (frozen: withheld; forked:
//!    fork or withheld). With the attestations hidden it never does.
//! 2. **No false alarm:** an honest device never raises an alarm, except a fork alarm naming
//!    the forked victim (the victim attested its branch first: a different hash, or a seq
//!    above theirs, which reads as withheld). Nobody raises one before the
//!    split or on an honest server.
//! 3. **Halted stays halted:** after its alarm the victim's syncs fail with the same alarm,
//!    across crashes, and nothing more lands on its chain.
//! 4. **Hidden evidence shows as age:** with the attestations hidden, nobody confirms the
//!    victim's head after the split.
//!
//! At the end an honest device commits and attests once more, and the victim must be halted
//! (unless the evidence is hidden or the server was honest, or the others caught the fork
//! before any honest head past the split: a halted device publishes only the head it already
//! had, so the victim then has nothing to compare); the honest devices that are not halted
//! hold the same tree.

use std::fmt;
use std::sync::Arc;

use oxisoft_drive_core::{ATTEST_EVERY_MS, Alarm, EngineError, FsRules, HeadsReport, RelPath};
use oxisoft_drive_proto::DeviceId;
use oxisoft_drive_testkit::{
    COLLECTION, Device, Flaky, MaliciousServer, ServerFailure, ServerOp, World, block_on,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

use crate::{Config, Failure};

/// The devices of a run.
const DEVICES: usize = 3;

/// What the server does to its victim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Episode {
    /// Nothing.
    Honest,
    /// Serves the victim no commit after the split, refuses its commits.
    Freeze,
    /// Freezes it and hides the attestations between it and the others.
    FreezeHidden,
    /// Serves the victim its own copy of the server from the split on.
    Fork,
}

/// What a malicious run did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaliciousSummary {
    /// The episode.
    pub episode: Episode,
    /// The victim's device number.
    pub victim: usize,
    /// The action the episode started at.
    pub split_at: usize,
    /// Syncs (failed ones included).
    pub syncs: usize,
    /// Attestation passes (failed ones included).
    pub passes: usize,
    /// Injected server failures.
    pub faults: usize,
    /// Crashes and restarts.
    pub crashes: usize,
    /// The victim's alarm, if it raised one.
    pub alarm: Option<Alarm>,
    /// Honest devices halted by a fork alarm naming the victim.
    pub honest_halted: usize,
}

impl fmt::Display for MaliciousSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let alarm = match self.alarm {
            None => "no alarm",
            Some(Alarm::Fork { .. }) => "fork alarm",
            Some(Alarm::Withheld { .. }) => "withheld alarm",
        };
        write!(
            f,
            "{:?} on device {} at action {}: {} syncs, {} passes, {} faults, {} crashes, \
             {alarm}, {} honest halted",
            self.episode,
            self.victim,
            self.split_at,
            self.syncs,
            self.passes,
            self.faults,
            self.crashes,
            self.honest_halted
        )
    }
}

type Dev = Device<MaliciousServer>;

fn id(number: usize) -> DeviceId {
    DeviceId::from_key(&World::<MaliciousServer>::signing_key(number).verifying_key())
}

/// The split: what the server did and the main head's seq at that moment.
#[derive(Debug, Clone, Copy)]
struct Split {
    seq: u64,
    /// The victim's confirmation time just before (hidden evidence: never newer after).
    confirmed: Option<u64>,
}

struct Malicious {
    seed: u64,
    config: Config,
    tick: usize,
    trace: Vec<String>,
    rng: ChaCha20Rng,
    world: World<MaliciousServer>,
    server: MaliciousServer,
    views: Vec<Arc<Flaky<MaliciousServer>>>,
    devices: Vec<Dev>,
    summary: MaliciousSummary,
    split: Option<Split>,
    /// An honest device published a head past the split: the victim's next pass must alarm.
    due: bool,
    /// The victim's last confirmation time (before the split).
    confirmed: Option<u64>,
    /// The victim's chain length on its server when it raised its alarm.
    halted_len: Option<usize>,
    counter: u64,
}

/// Runs the malicious server simulation for `seed`.
///
/// # Errors
///
/// The first broken invariant, with the trace that led to it.
pub fn run_malicious(seed: u64, config: Config) -> Result<MaliciousSummary, Failure> {
    // Its own stream, apart from the sync simulator's for the same seed.
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0x6d61_6c69_6369_6f75);
    let victim = usize::try_from(rng.next_u64() % DEVICES as u64).unwrap_or(0);
    let episode = match rng.next_u64() % 4 {
        0 => Episode::Honest,
        1 => Episode::Freeze,
        2 => Episode::FreezeHidden,
        _ => Episode::Fork,
    };
    let steps = config.epochs.saturating_mul(config.ticks).max(4);
    let low = steps / 4;
    let split_at = low + usize::try_from(rng.next_u64() % (steps / 4).max(1) as u64).unwrap_or(0);
    let server = MaliciousServer::new();
    let world = World::with_server(FsRules::default(), DEVICES - 1, server.clone());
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
    let mut sim = Malicious {
        seed,
        config,
        tick: 0,
        trace: Vec::new(),
        rng,
        world,
        server,
        views,
        devices: Vec::new(),
        summary: MaliciousSummary {
            episode,
            victim,
            split_at,
            syncs: 0,
            passes: 0,
            faults: 0,
            crashes: 0,
            alarm: None,
            honest_halted: 0,
        },
        split: None,
        due: false,
        confirmed: None,
        halted_len: None,
        counter: 0,
    };
    for number in 0..DEVICES {
        let device = sim
            .world
            .device(number)
            .map_err(|error| sim.fail(format!("device {number} won't open: {error}")))?;
        sim.devices.push(device);
    }
    for tick in 1..=steps {
        sim.tick = tick;
        if tick == split_at {
            sim.start_episode();
        }
        sim.step()?;
        sim.check_halted()?;
    }
    sim.finish()?;
    Ok(sim.summary)
}

impl Malicious {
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

    fn start_episode(&mut self) {
        let seq = self.server.main().commits(COLLECTION).len() as u64;
        match self.summary.episode {
            Episode::Honest => {}
            Episode::Freeze => self.server.freeze(COLLECTION),
            Episode::FreezeHidden => {
                self.server.freeze(COLLECTION);
                self.server.hide_attestations(true);
            }
            Episode::Fork => self.server.fork(),
        }
        self.split = Some(Split {
            seq,
            confirmed: self.confirmed,
        });
        self.log(format!(
            "server: {:?} device {} at seq {seq}",
            self.summary.episode,
            self.victim()
        ));
    }

    /// The length of the victim's own branch (forked), or 0: a frozen victim's commits are
    /// refused anyway, and the main chain grows with the others' commits.
    fn victim_chain_len(&self) -> usize {
        self.server
            .branch()
            .map_or(0, |branch| branch.commits(COLLECTION).len())
    }

    fn step(&mut self) -> Result<(), Failure> {
        let roll = self.below(100);
        let d = self.below(DEVICES);
        if roll < 10 {
            let failure = match self.below(2) {
                0 => ServerFailure::Unavailable,
                _ => ServerFailure::LostResponse,
            };
            let ops = [
                ServerOp::Append,
                ServerOp::CommitsAfter,
                ServerOp::Head,
                ServerOp::Attest,
                ServerOp::Attestations,
            ];
            let op = ops[self.below(ops.len())];
            self.views[d].fail_next(op, failure);
            self.summary.faults += 1;
            self.log(format!("fault: d{d} next {op:?} {failure:?}"));
        } else if roll < 15 {
            self.world
                .reopen(&mut self.devices[d])
                .map_err(|error| self.fail(format!("d{d} won't reopen: {error}")))?;
            self.summary.crashes += 1;
            self.log(format!("crash: d{d}"));
        } else if roll < 25 {
            self.world.clock.advance(ATTEST_EVERY_MS);
            self.log("clock: +15 min");
        } else if roll < 65 {
            self.counter += 1;
            let name = format!("d{d}-{}.txt", self.counter % 7);
            let path = RelPath::parse(&name).map_err(|error| self.fail(format!("{error}")))?;
            self.devices[d]
                .fs
                .write(&path, format!("{} {}", d, self.counter).as_bytes());
            self.sync(d)?;
        } else {
            self.pass(d, false)?;
        }
        Ok(())
    }

    fn sync(&mut self, d: usize) -> Result<(), Failure> {
        self.summary.syncs += 1;
        let result = self.devices[d].sync();
        match &result {
            Ok(_) => self.log(format!("sync: d{d} ok")),
            Err(error) => self.log(format!("sync: d{d} {error}")),
        }
        if let Err(EngineError::Halted(alarm)) = result {
            self.on_alarm(d, alarm)?;
        }
        Ok(())
    }

    /// One attestation pass of `d`; `checked` = fault-free (failures cancelled first).
    fn pass(&mut self, d: usize, checked: bool) -> Result<Option<HeadsReport>, Failure> {
        let victim = d == self.victim();
        let was_halted = self.devices[d].engine.halted().is_some();
        let published_before = self.devices[d].engine.last_published();
        if checked {
            self.views[d].cancel_failures();
        }
        let must_alarm = victim && self.due && !was_halted;
        self.summary.passes += 1;
        let result = block_on(self.devices[d].engine.attest_pass());
        match result {
            Ok(report) => {
                let head = self.devices[d].engine.state().head.map(|head| head.seq);
                self.log(format!(
                    "pass: d{d} ok head {head:?} published {} confirmed {:?}",
                    report.published, report.confirmed_ms
                ));
                if must_alarm && checked {
                    return Err(self.fail(format!(
                        "invariant 1: victim d{d} passed without an alarm after an honest \
                         head past the split"
                    )));
                }
                if victim {
                    self.check_confirmed(&report)?;
                } else if report.published
                    && let (Some(split), Some(seq)) = (self.split, head)
                    && seq > split.seq
                    && self.summary.episode != Episode::Honest
                    && self.summary.episode != Episode::FreezeHidden
                {
                    self.due = true;
                }
                Ok(Some(report))
            }
            Err(EngineError::Halted(alarm)) => {
                let published = self.devices[d].engine.last_published();
                self.log(format!(
                    "pass: d{d} halted {alarm:?} published {published:?}"
                ));
                self.on_alarm(d, alarm)?;
                // A halted honest device still publishes its head once: past the split it is
                // evidence for the victim like any other.
                if !victim
                    && published != published_before
                    && let (Some(split), Some(head)) = (self.split, published)
                    && head.seq > split.seq
                    && self.summary.episode != Episode::Honest
                    && self.summary.episode != Episode::FreezeHidden
                {
                    self.due = true;
                }
                Ok(None)
            }
            Err(error) => {
                self.log(format!("pass: d{d} {error}"));
                if checked {
                    return Err(self.fail(format!("checked pass of d{d} failed: {error}")));
                }
                Ok(None)
            }
        }
    }

    fn check_confirmed(&mut self, report: &HeadsReport) -> Result<(), Failure> {
        match self.split {
            None => {
                if report.confirmed_ms.is_some() {
                    self.confirmed = report.confirmed_ms.max(self.confirmed);
                }
            }
            Some(split) if self.summary.episode == Episode::FreezeHidden => {
                if let Some(ms) = report.confirmed_ms
                    && split.confirmed.is_none_or(|before| ms > before)
                {
                    return Err(self.fail(format!(
                        "invariant 4: hidden evidence, yet the victim's head was confirmed at \
                         {ms} (last before the split {:?})",
                        split.confirmed
                    )));
                }
            }
            Some(_) => {}
        }
        Ok(())
    }

    fn on_alarm(&mut self, d: usize, alarm: Alarm) -> Result<(), Failure> {
        let episode = self.summary.episode;
        if self.split.is_none() || matches!(episode, Episode::Honest | Episode::FreezeHidden) {
            return Err(self.fail(format!(
                "invariant 2: d{d} raised {alarm:?} ({episode:?}, split {:?})",
                self.split.map(|split| split.seq)
            )));
        }
        if d == self.victim() {
            if self.halted_len.is_none() {
                self.halted_len = Some(self.victim_chain_len());
                self.summary.alarm = Some(alarm);
            }
            return Ok(());
        }
        // A forked victim's signed head is either a different hash at a seq the others have
        // (fork) or a seq above theirs (withheld): both are the fork, caught by the others.
        let names_victim = match alarm {
            Alarm::Fork { device, .. } | Alarm::Withheld { device, .. } => {
                device == id(self.victim())
            }
        };
        if episode != Episode::Fork || !names_victim {
            return Err(self.fail(format!(
                "invariant 2: honest d{d} raised {alarm:?} ({episode:?})"
            )));
        }
        Ok(())
    }

    /// Invariant 3: a halted victim stays halted and adds nothing to its chain.
    fn check_halted(&mut self) -> Result<(), Failure> {
        let Some(len) = self.halted_len else {
            return Ok(());
        };
        let victim = self.victim();
        if self.devices[victim].engine.halted().is_none() {
            return Err(self.fail(format!("invariant 3: victim d{victim} is no longer halted")));
        }
        let now = self.victim_chain_len();
        if now != len {
            return Err(self.fail(format!(
                "invariant 3: victim d{victim}'s chain grew from {len} to {now} after its alarm"
            )));
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), Failure> {
        self.tick += 1;
        self.log("finish");
        for view in &self.views {
            view.cancel_failures();
        }
        let victim = self.victim();
        let honest: Vec<usize> = (0..DEVICES).filter(|d| *d != victim).collect();
        // An honest device commits and attests past the split.
        let writer = honest[0];
        let path = RelPath::parse("final.txt").map_err(|error| self.fail(format!("{error}")))?;
        self.devices[writer].fs.write(&path, b"final");
        for _ in 0..2 {
            self.world.clock.advance(ATTEST_EVERY_MS);
            for &d in &honest {
                self.sync(d)?;
                self.pass(d, false)?;
            }
        }
        self.world.clock.advance(ATTEST_EVERY_MS);
        self.sync(victim)?;
        let report = self.pass(victim, true)?;
        let expect_alarm = matches!(self.summary.episode, Episode::Freeze | Episode::Fork);
        let halted = self.devices[victim].engine.halted();
        // A fork the others caught before any honest head past the split was published (the
        // victim attested its branch first): the halted others publish only the head they
        // had, so the victim has no evidence, and the others' alarm is the detection.
        let caught_by_others = self.summary.episode == Episode::Fork
            && !self.due
            && honest
                .iter()
                .any(|d| self.devices[*d].engine.halted().is_some());
        if expect_alarm && halted.is_none() && !caught_by_others {
            return Err(self.fail(format!(
                "invariant 1: the victim d{victim} never raised an alarm ({report:?})"
            )));
        }
        if !expect_alarm && halted.is_some() {
            return Err(self.fail(format!("invariant 2: victim d{victim} halted: {halted:?}")));
        }
        self.check_halted()?;
        // Unhalted honest devices converge.
        let live: Vec<usize> = honest
            .iter()
            .copied()
            .filter(|d| self.devices[*d].engine.halted().is_none())
            .collect();
        self.summary.honest_halted = honest.len() - live.len();
        for _ in 0..2 {
            for &d in &live {
                self.sync(d)?;
            }
        }
        if let [first, rest @ ..] = live.as_slice() {
            let tree = self.devices[*first].tree();
            for d in rest {
                if self.devices[*d].tree() != tree {
                    return Err(self.fail(format!("honest d{first} and d{d} differ at the end")));
                }
            }
        }
        if self.summary.episode == Episode::Honest
            && let Some(first) = live.first()
            && self.devices[*first].tree() != self.devices[victim].tree()
        {
            return Err(self.fail("honest server: the victim's tree differs at the end"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_episode_passes_on_some_seeds() {
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..40 {
            let summary = run_malicious(seed, Config::default()).unwrap_or_else(|failure| {
                panic!("{failure}");
            });
            seen.insert(format!("{:?}", summary.episode));
            if summary.episode == Episode::Freeze {
                assert!(summary.alarm.is_some(), "{summary}");
            }
            if summary.episode == Episode::Fork {
                assert!(
                    summary.alarm.is_some() || summary.honest_halted > 0,
                    "{summary}"
                );
            }
        }
        assert_eq!(seen.len(), 4, "{seen:?}");
    }

    /// A longer search for the daily stress job (`cargo xtask stress`): 300 seeds outside the
    /// fixed ones above, every episode drawn often enough that a rare interleaving of a
    /// fault, a crash and the split shows up. A failure prints its seed; replay it with
    /// `cargo xtask sim --scenario malicious --seed N`.
    #[test]
    #[ignore = "long: about 300 malicious runs, daily stress job"]
    fn many_seeds() {
        let mut caught = 0;
        for seed in 1000..1300 {
            let summary = run_malicious(seed, Config::default()).unwrap_or_else(|failure| {
                panic!("{failure}");
            });
            if summary.alarm.is_some() || summary.honest_halted > 0 {
                caught += 1;
            }
        }
        assert!(caught >= 100, "only {caught} of 300 runs caught an episode");
    }

    #[test]
    fn a_seed_reproduces_its_run() {
        let config = Config {
            epochs: 2,
            ticks: 30,
        };
        assert_eq!(run_malicious(5, config), run_malicious(5, config));
    }
}
