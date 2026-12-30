//! `oxidrived` with its own config, data and socket in a temporary directory, and the
//! `oxidrive` CLI pointed at it.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitStatus, Output};
use std::time::{Duration, Instant};

use oxisoft_drive_daemon::config::{CONFIG_VAR, Paths};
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
    /// Starts `oxidrived` as a fresh device (no config file yet) and waits until
    /// `oxidrive status` answers over its socket.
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
        ];
        let lookup = |name: &str| {
            env.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        };
        let paths = Paths::resolve(None, lookup).map_err(std::io::Error::other)?;
        let mut command = Command::new(binary(DAEMON)?);
        command.env_remove(CONFIG_VAR).envs(env.iter().cloned());
        let mut daemon = Self {
            process: Guard::spawn(&mut command)?,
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
        Command::new(binary(CLI)?)
            .env_remove(CONFIG_VAR)
            .envs(self.env.iter().cloned())
            .current_dir(self.dir.path())
            .args(args)
            .output()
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
}
