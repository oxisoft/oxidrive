//! `oxidrived` with its own config, data and socket in a temporary directory, and the
//! `oxidrive` CLI pointed at it.
//!
//! Each device is headless: its secrets live in the sealed keystore file (the key file made
//! by `oxidrive keystore init` before the first start), never in the OS keyring, so tests
//! run the same on a CI runner without a keyring and never touch the developer's own.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitStatus, Output};
use std::time::{Duration, Instant};

use oxisoft_drive_daemon::config::{CONFIG_VAR, Paths};
use oxisoft_drive_daemon::secrets::KEY_FILE_VAR;
use tempfile::TempDir;

use crate::READY_TIMEOUT;
use crate::bins::{CLI, DAEMON, binary};
use crate::process::Guard;

/// A running daemon; dropping it kills the process and deletes its directory.
#[derive(Debug)]
pub struct DaemonProcess {
    process: Guard,
    paths: Paths,
    env: Vec<(&'static str, OsString)>,
    // Declared last: the process goes before its directory.
    dir: TempDir,
}

/// A fresh temporary directory. On macOS under `/tmp`: the default `$TMPDIR`
/// (`/var/folders/..`) plus `home/Library/Application Support/oxidrive/daemon.sock` passes
/// the 104-byte limit of a Unix socket path, and the daemon cannot bind.
fn temp_dir() -> std::io::Result<TempDir> {
    if cfg!(target_os = "macos") {
        tempfile::tempdir_in("/tmp")
    } else {
        tempfile::tempdir()
    }
}

impl DaemonProcess {
    /// Starts `oxidrived` as a fresh device (no config file yet, a new keystore key file)
    /// and waits until `oxidrive status` answers over its socket.
    ///
    /// # Errors
    ///
    /// The binary or the start failed, or it didn't answer in time.
    pub fn start() -> std::io::Result<Self> {
        let dir = temp_dir()?;
        let home = dir.path().join("home");
        std::fs::create_dir(&home)?;
        // Every directory the daemon derives from the environment, inside `dir`.
        let env: Vec<(&'static str, OsString)> = vec![
            ("HOME", home.clone().into()),
            ("XDG_CONFIG_HOME", dir.path().join("config").into()),
            ("XDG_DATA_HOME", dir.path().join("data").into()),
            ("XDG_RUNTIME_DIR", dir.path().join("run").into()),
            (KEY_FILE_VAR, dir.path().join("keystore.key").into()),
        ];
        let lookup = |name: &str| {
            env.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        };
        let paths = Paths::resolve(None, lookup).map_err(std::io::Error::other)?;
        let init = cli_command(&env, dir.path())?
            .args(["keystore", "init"])
            .output()?;
        if !init.status.success() {
            return Err(std::io::Error::other(format!(
                "oxidrive keystore init: {}: {}",
                init.status,
                String::from_utf8_lossy(&init.stderr)
            )));
        }
        let mut daemon = Self {
            process: spawn(&env)?,
            paths,
            env,
            dir,
        };
        daemon.wait_ready()?;
        Ok(daemon)
    }

    fn wait_ready(&mut self) -> std::io::Result<()> {
        let started = Instant::now();
        loop {
            if self.status()?.status.success() {
                return Ok(());
            }
            if !self.process.running() {
                // Let the reader thread take the last lines.
                std::thread::sleep(Duration::from_millis(100));
                return Err(std::io::Error::other(format!(
                    "oxidrived exited while starting: {}",
                    self.process.lines_so_far().join(" | ")
                )));
            }
            if started.elapsed() > READY_TIMEOUT {
                return Err(std::io::Error::other(format!(
                    "oxidrived didn't answer within {READY_TIMEOUT:?}"
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Runs `oxidrive <args>` against this daemon and returns its output.
    ///
    /// # Errors
    ///
    /// The CLI binary couldn't run.
    pub fn cli<I, S>(&self, args: I) -> std::io::Result<Output>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        cli_command(&self.env, self.dir.path())?.args(args).output()
    }

    /// `oxidrive status`.
    ///
    /// # Errors
    ///
    /// The CLI binary couldn't run.
    pub fn status(&self) -> std::io::Result<Output> {
        self.cli(["status"])
    }

    /// The config file, socket and data directory it uses.
    #[must_use]
    pub const fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Its local socket.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.paths.socket
    }

    /// Its whole directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// The process id.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.process.id()
    }

    /// Waits up to [`READY_TIMEOUT`] for a log line containing `needle`.
    ///
    /// # Errors
    ///
    /// No such line in time.
    pub fn expect_log(&self, needle: &str) -> std::io::Result<String> {
        self.process.expect_line(needle, READY_TIMEOUT)
    }

    /// SIGTERM, then waits for the exit; the directory stays until `self` drops.
    ///
    /// # Errors
    ///
    /// The signal failed or it didn't stop in time.
    pub fn stop(&mut self) -> std::io::Result<ExitStatus> {
        self.process.terminate(READY_TIMEOUT)
    }

    /// Starts the daemon again on the same directory (config, keys, index and folders kept)
    /// after [`Self::stop`], and waits until it answers.
    ///
    /// # Errors
    ///
    /// It is still running, or the start failed.
    pub fn restart(&mut self) -> std::io::Result<()> {
        if self.process.running() {
            return Err(std::io::Error::other(
                "oxidrived is still running: stop it first",
            ));
        }
        self.process = spawn(&self.env)?;
        self.wait_ready()
    }
}

/// `oxidrived` with the device's environment.
fn spawn(env: &[(&'static str, OsString)]) -> std::io::Result<Guard> {
    Guard::spawn(
        Command::new(binary(DAEMON)?)
            .env_remove(CONFIG_VAR)
            .envs(env.iter().cloned()),
    )
}

/// `oxidrive` with the device's environment, run in its directory.
fn cli_command(env: &[(&'static str, OsString)], dir: &Path) -> std::io::Result<Command> {
    let mut command = Command::new(binary(CLI)?);
    command
        .env_remove(CONFIG_VAR)
        .envs(env.iter().cloned())
        .current_dir(dir);
    Ok(command)
}
