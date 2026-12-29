//! `oxidrive-sim`: replays one simulation seed or searches many (docs `simulator.md`).
//!
//! ```text
//! oxidrive-sim --seed N [--epochs E] [--ticks T]          replay one run
//! oxidrive-sim --runs K [--from S] [--epochs E] [--ticks T]  search K seeds from S
//! ```
//!
//! Without `--from`, a search starts at a seed taken from the current time, printed first.
//! `--server sqlite` or `--server postgres` runs on the real server's rules and stores
//! (PostgreSQL at `OXIDRIVE_TEST_POSTGRES_URL`) instead of the in-memory server;
//! `--server http` on the real server started in process, over HTTP through the client.
//! `--scenario inbox` runs the photo inbox simulation (DR-123, `docs/photo-inbox.md`)
//! instead of the sync one; it runs on the in-memory server only. `--scenario malicious`
//! runs three devices against a server that freezes or forks one of them (DR-136,
//! `docs/head-attestations.md`), also on the in-memory server only. `--scenario devices`
//! revokes a device and serves another one the old signed device list (DR-137,
//! `docs/device-list.md`), in-memory server only.

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use oxisoft_drive_sim::{Backend, Config, run_devices, run_inbox, run_malicious, run_on};

const USAGE: &str = "usage: oxidrive-sim [--seed N | --runs K [--from S]] [--epochs E] \
                     [--ticks T] [--server memory|sqlite|postgres|http] [--scenario sync|inbox|malicious|devices]";

/// Which server to run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Server {
    Memory,
    Sqlite,
    Postgres,
    Http,
}

/// Which simulation to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Sync,
    Inbox,
    Malicious,
    Devices,
}

#[derive(Debug, PartialEq, Eq)]
struct Args {
    seed: Option<u64>,
    runs: u64,
    from: Option<u64>,
    config: Config,
    server: Server,
    scenario: Scenario,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut parsed = Args {
        seed: None,
        runs: 1,
        from: None,
        config: Config::default(),
        server: Server::Memory,
        scenario: Scenario::Sync,
    };
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if flag == "--server" {
            parsed.server = match value.as_str() {
                "memory" => Server::Memory,
                "sqlite" => Server::Sqlite,
                "postgres" => Server::Postgres,
                "http" => Server::Http,
                other => return Err(format!("--server: unknown server {other}")),
            };
            continue;
        }
        if flag == "--scenario" {
            parsed.scenario = match value.as_str() {
                "sync" => Scenario::Sync,
                "inbox" => Scenario::Inbox,
                "malicious" => Scenario::Malicious,
                "devices" => Scenario::Devices,
                other => return Err(format!("--scenario: unknown scenario {other}")),
            };
            continue;
        }
        let number: u64 = value
            .parse()
            .map_err(|_| format!("{flag}: not a number: {value}"))?;
        let size = || usize::try_from(number).map_err(|error| format!("{flag}: {error}"));
        match flag.as_str() {
            "--seed" => parsed.seed = Some(number),
            "--runs" => parsed.runs = number,
            "--from" => parsed.from = Some(number),
            "--epochs" => parsed.config.epochs = size()?,
            "--ticks" => parsed.config.ticks = size()?,
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    if parsed.server != Server::Memory {
        match parsed.scenario {
            Scenario::Sync => {}
            Scenario::Inbox => {
                return Err("--scenario inbox runs on the in-memory server only".into());
            }
            Scenario::Malicious => {
                return Err("--scenario malicious runs on the in-memory server only".into());
            }
            Scenario::Devices => {
                return Err("--scenario devices runs on the in-memory server only".into());
            }
        }
    }
    Ok(parsed)
}

fn time_seed() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            elapsed.as_secs().wrapping_mul(1_000_003) ^ u64::from(elapsed.subsec_nanos())
        })
}

fn main() -> ExitCode {
    let args = match parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            complain(&format!("{error}\n{USAGE}"));
            return ExitCode::FAILURE;
        }
    };
    let (first, runs) = match args.seed {
        Some(seed) => (seed, 1),
        None => (args.from.unwrap_or_else(time_seed), args.runs),
    };
    say(&format!(
        "{runs} run(s) from seed {first}, {} epochs of {} ticks",
        args.config.epochs, args.config.ticks
    ));
    let url = std::env::var("OXIDRIVE_TEST_POSTGRES_URL").unwrap_or_default();
    let backend = match args.server {
        Server::Memory => Backend::Memory,
        Server::Sqlite => Backend::Sqlite,
        Server::Postgres => Backend::Postgres(&url),
        Server::Http => Backend::Http,
    };
    for seed in first..first.saturating_add(runs) {
        let result = match args.scenario {
            Scenario::Sync => run_on(seed, args.config, backend).map(|s| s.to_string()),
            Scenario::Inbox => run_inbox(seed, args.config).map(|s| s.to_string()),
            Scenario::Malicious => run_malicious(seed, args.config).map(|s| s.to_string()),
            Scenario::Devices => run_devices(seed, args.config).map(|s| s.to_string()),
        };
        match result {
            Ok(summary) if runs == 1 => say(&format!("seed {seed}: {summary}")),
            Ok(_) => {}
            Err(failure) => {
                complain(&failure.to_string());
                return ExitCode::FAILURE;
            }
        }
    }
    say("all runs passed");
    ExitCode::SUCCESS
}

#[expect(
    clippy::print_stdout,
    reason = "the simulator reports progress on the terminal"
)]
fn say(message: &str) {
    println!("{message}");
}

#[expect(
    clippy::print_stderr,
    reason = "the simulator reports failures on the terminal"
)]
fn complain(message: &str) {
    eprintln!("{message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(args: &[&str]) -> Result<Args, String> {
        parse(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn parses_options() {
        let args = parse_all(&["--seed", "7", "--epochs", "2", "--ticks", "9"]).unwrap();
        assert_eq!(args.seed, Some(7));
        assert_eq!(
            args.config,
            Config {
                epochs: 2,
                ticks: 9
            }
        );
        let search = parse_all(&["--runs", "100", "--from", "40", "--server", "sqlite"]).unwrap();
        assert_eq!((search.runs, search.from), (100, Some(40)));
        assert_eq!(search.server, Server::Sqlite);
        assert_eq!(
            parse_all(&["--server", "postgres"]).unwrap().server,
            Server::Postgres
        );
        assert_eq!(
            parse_all(&["--server", "http"]).unwrap().server,
            Server::Http
        );
        assert_eq!(
            parse_all(&["--server", "memory"]).unwrap().server,
            Server::Memory
        );
        assert_eq!(parse_all(&[]).unwrap().config, Config::default());
        assert_eq!(parse_all(&[]).unwrap().scenario, Scenario::Sync);
        assert_eq!(
            parse_all(&["--scenario", "inbox"]).unwrap().scenario,
            Scenario::Inbox
        );
        assert_eq!(
            parse_all(&["--scenario", "malicious"]).unwrap().scenario,
            Scenario::Malicious
        );
        assert_eq!(
            parse_all(&["--scenario", "sync", "--server", "http"])
                .unwrap()
                .scenario,
            Scenario::Sync
        );
    }

    #[test]
    fn rejects_bad_options() {
        assert_eq!(parse_all(&["--seed"]).unwrap_err(), "--seed needs a value");
        assert_eq!(
            parse_all(&["--seed", "x"]).unwrap_err(),
            "--seed: not a number: x"
        );
        assert_eq!(
            parse_all(&["--fast", "1"]).unwrap_err(),
            "unknown option --fast"
        );
        assert_eq!(
            parse_all(&["--server", "oracle"]).unwrap_err(),
            "--server: unknown server oracle"
        );
        assert_eq!(
            parse_all(&["--scenario", "chaos"]).unwrap_err(),
            "--scenario: unknown scenario chaos"
        );
        assert_eq!(
            parse_all(&["--scenario", "inbox", "--server", "sqlite"]).unwrap_err(),
            "--scenario inbox runs on the in-memory server only"
        );
        assert_eq!(
            parse_all(&["--scenario", "malicious", "--server", "http"]).unwrap_err(),
            "--scenario malicious runs on the in-memory server only"
        );
        assert_eq!(
            parse_all(&["--scenario", "devices", "--server", "sqlite"]).unwrap_err(),
            "--scenario devices runs on the in-memory server only"
        );
        assert_eq!(
            parse_all(&["--scenario", "devices"]).unwrap().scenario,
            Scenario::Devices
        );
    }

    #[test]
    fn time_seeds_vary() {
        assert_ne!(time_seed(), 0);
    }
}
