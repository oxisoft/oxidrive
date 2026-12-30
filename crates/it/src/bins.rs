//! The built binaries under test.
//!
//! Tests never build anything themselves: several test processes building at once fight over
//! cargo's locks and time out. The nextest setup script `it-bins` (`.config/nextest.toml`,
//! `cargo xtask it-bins`) builds the server and daemon once before the tests and hands the
//! directory over in [`BIN_DIR_VAR`]. Without it (plain `cargo test`), the binaries are taken
//! from the test's own target directory (build them with `cargo build --bins` first).

use std::path::{Path, PathBuf};

/// The server binary.
pub const SERVER: &str = "oxidrive-server";
/// The daemon binary.
pub const DAEMON: &str = "oxidrived";
/// The command-line client.
pub const CLI: &str = "oxidrive";

/// Where the binaries are taken from; set by the setup script.
pub const BIN_DIR_VAR: &str = "OXIDRIVE_IT_BIN_DIR";

/// The path of binary `name`.
///
/// # Errors
///
/// There is no such binary in the directory (the message says how to build it).
pub fn binary(name: &str) -> std::io::Result<PathBuf> {
    let dir = match std::env::var_os(BIN_DIR_VAR).filter(|dir| !dir.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => profile_dir(&std::env::current_exe()?),
    };
    let path = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    if path.is_file() {
        Ok(path)
    } else {
        Err(std::io::Error::other(format!(
            "{} is not there: run the tests with cargo nextest (its setup script builds the \
             binaries) or `cargo build --bins` first, or set {BIN_DIR_VAR}",
            path.display()
        )))
    }
}

/// The profile directory (`target/debug`) of a test executable, which cargo puts in its
/// `deps` subdirectory.
fn profile_dir(test_exe: &Path) -> PathBuf {
    let dir = test_exe.parent().unwrap_or(Path::new("."));
    if dir.file_name() == Some("deps".as_ref()) {
        dir.parent().unwrap_or(dir).to_path_buf()
    } else {
        dir.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_executable_in_deps_maps_to_its_profile_dir() {
        assert_eq!(
            profile_dir(Path::new("/t/debug/deps/processes-1234")),
            Path::new("/t/debug")
        );
        assert_eq!(profile_dir(Path::new("/t/debug/x")), Path::new("/t/debug"));
    }

    #[test]
    fn the_binaries_are_found() {
        for name in [SERVER, DAEMON, CLI] {
            assert!(binary(name).unwrap().is_file());
        }
        let error = binary("no-such-binary").unwrap_err().to_string();
        assert!(error.contains(BIN_DIR_VAR), "{error}");
    }
}
