//! `cargo xtask it-bins`: the nextest setup script of the integration tests (crates/it,
//! `.config/nextest.toml`). Builds the server, daemon and CLI binaries once, before the
//! tests, and hands their directory to the tests in `OXIDRIVE_IT_BIN_DIR` through the file
//! nextest names in `NEXTEST_ENV` (printed when run by hand). One build up front instead of
//! one per test process: those fought over cargo's locks and timed out.

use std::env;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::Error;

/// The variable the tests read (`oxisoft_drive_it::bins::BIN_DIR_VAR`).
const BIN_DIR_VAR: &str = "OXIDRIVE_IT_BIN_DIR";

pub(crate) fn it_bins(root: &Path) -> Result<(), Error> {
    let dir = build(root)?;
    let line = format!("{BIN_DIR_VAR}={}", dir.display());
    let Some(file) = env::var_os("NEXTEST_ENV") else {
        crate::say(&line);
        return Ok(());
    };
    OpenOptions::new()
        .append(true)
        .open(&file)
        .and_then(|mut file| writeln!(file, "{line}"))
        .map_err(|source| Error::Io {
            what: format!("writing {}", file.to_string_lossy()),
            source,
        })
}

/// Builds the binaries; the environment picks the flags, so under cargo-llvm-cov they are
/// instrumented like the tests.
fn build(root: &Path) -> Result<PathBuf, Error> {
    let program = env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let mut command = Command::new(&program);
    command.args([
        "build",
        "--locked",
        "--all-features",
        "--package",
        "oxisoft-drive-server",
        "--package",
        "oxisoft-drive-daemon",
        "--bins",
        "--message-format",
        "json-render-diagnostics",
    ]);
    // cargo-llvm-cov hands its target directory to cargo as an argument, not in the
    // environment: follow it, so the instrumented binaries land next to the tests.
    if let Some(dir) = env::var_os("CARGO_LLVM_COV_TARGET_DIR") {
        command.arg("--target-dir").arg(dir);
    }
    let output = command
        .env("SQLX_OFFLINE", "true")
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|source| Error::Io {
            what: format!("starting {}", program.to_string_lossy()),
            source,
        })?;
    if !output.status.success() {
        return Err(Error::StepFailed("it-bins: cargo build".to_owned()));
    }
    bin_dir(&String::from_utf8_lossy(&output.stdout))
        .ok_or_else(|| Error::StepFailed("it-bins: cargo reported no binaries".to_owned()))
}

/// The directory of the first executable in cargo's JSON messages.
fn bin_dir(messages: &str) -> Option<PathBuf> {
    messages
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find_map(|message| {
            let path = Path::new(message.get("executable")?.as_str()?);
            path.parent().map(Path::to_path_buf)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dir_comes_from_the_first_executable() {
        let messages = concat!(
            "{\"reason\":\"compiler-artifact\",\"executable\":null}\n",
            "not json\n",
            "{\"reason\":\"compiler-artifact\",\"executable\":\"/t/debug/oxidrived\"}\n",
            "{\"reason\":\"compiler-artifact\",\"executable\":\"/u/debug/oxidrive\"}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        );
        assert_eq!(bin_dir(messages), Some(PathBuf::from("/t/debug")));
        assert_eq!(bin_dir("{\"reason\":\"build-finished\"}\n"), None);
    }
}
