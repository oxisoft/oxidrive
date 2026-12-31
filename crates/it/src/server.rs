//! `oxidrive-server` in a temporary directory, SQLite, plain HTTP on a free loopback port.
//!
//! The origin is that same `http://127.0.0.1:<port>`: clients sign requests for the origin
//! and the server checks it, so a daemon can only sign in when both agree. The port is
//! picked by binding port 0 and releasing it, then given to the server (retried if another
//! process took it meanwhile).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use tempfile::TempDir;

use crate::READY_TIMEOUT;
use crate::bins::{SERVER, binary};
use crate::process::Guard;

/// A running server; dropping it kills the process and deletes its directory.
#[derive(Debug)]
pub struct ServerProcess {
    process: Guard,
    addr: SocketAddr,
    origin: String,
    // Declared last: the process goes before its directory.
    dir: TempDir,
}

impl ServerProcess {
    /// Starts `serve` (plain HTTP, SQLite) and waits until it listens.
    ///
    /// # Errors
    ///
    /// The binary, the config or the start failed, or it didn't listen in time.
    pub fn start() -> std::io::Result<Self> {
        let mut last = None;
        for _ in 0..3 {
            match Self::start_on(free_port()?) {
                Ok(server) => return Ok(server),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::other("no attempt")))
    }

    fn start_on(port: u16) -> std::io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let origin = format!("http://127.0.0.1:{port}");
        let config = dir.path().join("server.toml");
        std::fs::write(
            &config,
            format!(
                "[server]\nlisten = [\"127.0.0.1:{port}\"]\norigin = \"{origin}\"\n\
                 [storage]\ndata_dir = '{}'\ndatabase = \"sqlite\"\n",
                dir.path().join("data").display()
            ),
        )?;
        let process = Guard::spawn(
            Command::new(binary(SERVER)?)
                .arg("--config")
                .arg(&config)
                .arg("serve"),
        )?;
        let line = process.expect_line("address=", READY_TIMEOUT)?;
        let addr = line
            .split("address=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|addr| addr.parse().ok())
            .ok_or_else(|| std::io::Error::other(format!("no address in {line:?}")))?;
        // The signal handlers are up once it listens; it accepts from here on.
        std::net::TcpStream::connect(addr)?;
        Ok(Self {
            process,
            addr,
            origin,
            dir,
        })
    }

    /// Prints a new one-time invite code with `oxidrive-server invite create`, against the
    /// running server's database.
    ///
    /// # Errors
    ///
    /// The command failed or printed no code.
    pub fn invite(&self) -> std::io::Result<String> {
        let output = Command::new(binary(SERVER)?)
            .arg("--config")
            .arg(self.dir.path().join("server.toml"))
            .args(["invite", "create", "--expires", "1h"])
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() {
            return Err(std::io::Error::other(format!(
                "invite create: {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        stdout
            .lines()
            .find_map(|line| line.strip_prefix("invite code:"))
            .map(|code| code.trim().to_owned())
            .ok_or_else(|| std::io::Error::other(format!("no invite code in {stdout:?}")))
    }

    /// The address it listens on.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The base URL to reach it (plain HTTP on loopback), the same as [`Self::origin`].
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The public origin in its config.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Its data directory: blobs and the SQLite database, for [`crate::scan`].
    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    /// Its whole directory (config and data).
    #[must_use]
    pub fn dir(&self) -> &Path {
        self.dir.path()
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

/// A loopback port that was free a moment ago.
fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}
