//! oxidrive integration tests: the real `oxidrive-server` and `oxidrived` binaries as
//! processes, each in its own temporary directory, plus checks over what they leave on disk.
//!
//! - [`scan`]: fails when a needle (a file name, a content marker) appears in clear anywhere
//!   under a directory, in file names or file bytes (SQLite pages and WAL included).
//! - [`tree`]: a synced folder read into a map (to compare devices) and a seeded random
//!   source for the edits.
//! - [`bins`]: the built binaries, rebuilt on demand so a test never runs a stale one.
//! - `server` and `daemon` (Unix): a process killed when dropped, waited ready with a
//!   timeout, stopped with SIGTERM.
//!
//! Windows runs only the scanner's tests: the harness stops processes with Unix signals and
//! reaches the daemon over a Unix socket (Windows has a named pipe and no SIGTERM).
//! `tests/converge.rs` (DR-114) runs the whole thing: one server, two paired devices, random
//! edits, renames, deletes and a conflict, then both folders must match and the server's
//! data directory must hold no name or content in clear.

pub mod bins;
#[cfg(unix)]
pub mod daemon;
#[cfg(unix)]
mod process;
pub mod scan;
#[cfg(unix)]
pub mod server;
pub mod tree;

use std::time::Duration;

/// How long a process may take to come up or to stop.
pub const READY_TIMEOUT: Duration = Duration::from_secs(30);
