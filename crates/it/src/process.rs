//! A child process killed when dropped, its stderr lines, signals and waits.

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// A running child; dropping it kills it, so a failed test leaves no orphan.
#[derive(Debug)]
pub(crate) struct Guard {
    child: Child,
    lines: mpsc::Receiver<String>,
}

impl Guard {
    /// Spawns `command` with stderr captured line by line.
    pub(crate) fn spawn(command: &mut Command) -> std::io::Result<Self> {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let (send, lines) = mpsc::channel();
        if let Some(stderr) = child.stderr.take() {
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if send.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        Ok(Self { child, lines })
    }

    /// The process id.
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    /// Waits up to `timeout` for a stderr line containing `needle`; returns it.
    pub(crate) fn expect_line(&self, needle: &str, timeout: Duration) -> std::io::Result<String> {
        let started = Instant::now();
        loop {
            let left = timeout.saturating_sub(started.elapsed());
            match self.lines.recv_timeout(left) {
                Ok(line) if line.contains(needle) => return Ok(line),
                Ok(_) => {}
                Err(_) => {
                    return Err(std::io::Error::other(format!(
                        "no log line with {needle:?} within {timeout:?}"
                    )));
                }
            }
        }
    }

    /// The stderr lines received and not yet consumed (for an error message).
    pub(crate) fn lines_so_far(&self) -> Vec<String> {
        self.lines.try_iter().collect()
    }

    /// Sends `signal` (like `TERM`) with kill(1).
    pub(crate) fn signal(&self, signal: &str) -> std::io::Result<()> {
        let status = Command::new("kill")
            .args([format!("-{signal}"), self.id().to_string()])
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(format!("kill -{signal}: {status}")))
        }
    }

    /// Whether the process is still running.
    pub(crate) fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Sends SIGTERM and waits up to `timeout` for the exit.
    pub(crate) fn terminate(&mut self, timeout: Duration) -> std::io::Result<ExitStatus> {
        self.signal("TERM")?;
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            if started.elapsed() > timeout {
                return Err(std::io::Error::other(format!(
                    "pid {} didn't stop within {timeout:?}",
                    self.id()
                )));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.running() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
