//! The built binaries under test.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// The server binary.
pub const SERVER: &str = "oxidrive-server";
/// The daemon binary.
pub const DAEMON: &str = "oxidrived";
/// The command-line client.
pub const CLI: &str = "oxidrive";

/// Overrides where the binaries are taken from (no build then).
pub const BIN_DIR_VAR: &str = "OXIDRIVE_IT_BIN_DIR";

/// The path of binary `name`.
///
/// With [`BIN_DIR_VAR`] set, the binary in that directory. Otherwise the first call per
/// process runs `cargo build` for the server and daemon packages (a no-op when they are
/// current; the test's own environment picks the target directory and flags, so coverage
/// runs build instrumented binaries) and takes the paths cargo reports, so a test never runs
/// a stale binary.
///
/// # Errors
///
/// The build failed, or there is no such binary.
pub fn binary(name: &str) -> std::io::Result<PathBuf> {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let path = if let Some(dir) = std::env::var_os(BIN_DIR_VAR).filter(|dir| !dir.is_empty()) {
        PathBuf::from(dir).join(file)
    } else {
        static BUILT: OnceLock<Result<Vec<PathBuf>, String>> = OnceLock::new();
        let built = BUILT
            .get_or_init(build)
            .as_ref()
            .map_err(|error| std::io::Error::other(error.clone()))?;
        built
            .iter()
            .find(|path| path.file_name() == Some(file.as_ref()))
            .cloned()
            .unwrap_or_else(|| PathBuf::from(file))
    };
    if path.is_file() {
        Ok(path)
    } else {
        Err(std::io::Error::other(format!(
            "{} is not there",
            path.display()
        )))
    }
}

/// Builds the binaries in this test's profile; returns their paths.
fn build() -> Result<Vec<PathBuf>, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let profile = if cfg!(debug_assertions) {
        "dev"
    } else {
        "release"
    };
    let output = Command::new(cargo)
        .args([
            "build",
            "--locked",
            "--package",
            "oxisoft-drive-server",
            "--package",
            "oxisoft-drive-daemon",
            "--bins",
            "--profile",
            profile,
            "--message-format",
            "json-render-diagnostics",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| format!("running cargo: {error}"))?;
    if output.status.success() {
        Ok(executables(&String::from_utf8_lossy(&output.stdout)))
    } else {
        Err(format!(
            "cargo build of the binaries failed: {}",
            output.status
        ))
    }
}

/// The executables in cargo's JSON messages.
fn executables(messages: &str) -> Vec<PathBuf> {
    messages
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|message| message.get("executable")?.as_str().map(PathBuf::from))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executables_come_from_the_artifact_messages() {
        let messages = concat!(
            "{\"reason\":\"compiler-artifact\",\"executable\":null}\n",
            "not json\n",
            "{\"reason\":\"compiler-artifact\",\"executable\":\"/t/debug/oxidrived\"}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n",
        );
        assert_eq!(executables(messages), [PathBuf::from("/t/debug/oxidrived")]);
    }

    #[test]
    fn the_binaries_are_found() {
        for name in [SERVER, DAEMON, CLI] {
            assert!(binary(name).unwrap().is_file());
        }
        assert!(binary("no-such-binary").is_err());
    }
}
