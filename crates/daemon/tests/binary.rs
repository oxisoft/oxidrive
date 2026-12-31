//! The built `oxidrived` and `oxidrive` binaries (DR-113): the CLI reaches the daemon over
//! its local socket, a second daemon is refused, and SIGTERM stops the daemon cleanly.
//!
//! Linux only: the daemon's socket path comes from `XDG_RUNTIME_DIR` there, so the test
//! keeps it short and private (a macOS temp dir under `Library/Application Support` can pass
//! the 104-byte Unix socket path limit), and the stop is a real Unix signal.

#![cfg(test)]
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const DAEMON: &str = env!("CARGO_BIN_EXE_oxidrived");
const CLI: &str = env!("CARGO_BIN_EXE_oxidrive");

/// A private home: config, data and runtime directories all inside one temp dir.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn key_file(&self) -> PathBuf {
        self.path("keystore.key")
    }

    /// `program` with this home as its whole environment of directories.
    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_DATA_HOME", self.path("data"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("OXIDRIVE_KEYSTORE_KEY_FILE", self.key_file())
            .current_dir(self.dir.path());
        command
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.command(CLI).args(args).output().unwrap()
    }

    fn socket(&self) -> PathBuf {
        self.path("run").join("oxidrive").join("daemon.sock")
    }
}

/// A running `oxidrived` that is killed when dropped: `Child` alone outlives a test that
/// panics before its SIGTERM (a failed assert, a mutant that ignores the signal).
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Starts `oxidrived` in `home`; returns it and its log lines as they come.
fn start(home: &Home) -> (Daemon, mpsc::Receiver<String>) {
    let mut child = home
        .command(DAEMON)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (lines, receive) = mpsc::channel();
    for stream in [
        Box::new(child.stdout.take().unwrap()) as Box<dyn std::io::Read + Send>,
        Box::new(child.stderr.take().unwrap()),
    ] {
        let lines = lines.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let _ = lines.send(line);
            }
        });
    }
    (Daemon(child), receive)
}

/// Waits for a log line containing `needle`.
fn expect_log(lines: &mpsc::Receiver<String>, needle: &str) {
    let started = Instant::now();
    loop {
        let line = lines
            .recv_timeout(Duration::from_secs(20).saturating_sub(started.elapsed()))
            .unwrap_or_else(|_| panic!("no log line with {needle:?}"));
        if line.contains(needle) {
            return;
        }
    }
}

fn signal(daemon: &Daemon, name: &str) {
    let status = Command::new("kill")
        .args([format!("-{name}"), daemon.0.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

fn wait(mut daemon: Daemon) -> std::process::ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            return status;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "it didn't stop"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn versions_and_no_daemon() {
    for binary in [DAEMON, CLI] {
        let version = Command::new(binary).arg("--version").output().unwrap();
        assert_eq!(version.status.code(), Some(0));
        assert!(text(&version.stdout).contains(env!("CARGO_PKG_VERSION")));
    }
    let home = Home::new();
    let status = home.cli(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    let stderr = text(&status.stderr);
    assert!(stderr.contains("oxidrived is not running"), "{stderr}");
    assert!(
        stderr.contains(&home.socket().display().to_string()),
        "{stderr}"
    );
    // A bad log filter is a usage error.
    let bad = home
        .command(DAEMON)
        .args(["--log-level", "=,=no"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2), "{}", text(&bad.stderr));
}

#[test]
fn the_cli_drives_the_daemon_and_sigterm_stops_it() {
    let home = Home::new();
    // A headless device: the keystore key file made by the CLI itself, no daemon needed.
    let init = home.cli(&["keystore", "init"]);
    assert_eq!(init.status.code(), Some(0), "{}", text(&init.stderr));
    assert!(text(&init.stdout).contains("24 words"));
    assert!(home.key_file().exists());

    let (daemon, lines) = start(&home);
    expect_log(&lines, "process hardening: core dumps off: on;");
    expect_log(&lines, "oxidrived started");
    let socket = home.socket();
    assert!(socket.exists());
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "socket mode {mode:o}");
        let dir = std::fs::metadata(socket.parent().unwrap()).unwrap();
        assert_eq!(dir.permissions().mode() & 0o777, 0o700);
    }

    let status = home.cli(&["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let out = text(&status.stdout);
    assert!(out.contains("server: not signed in"), "{out}");
    assert!(out.contains("folders: none"), "{out}");

    let json = home.cli(&["status", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(parsed["server"], serde_json::Value::Null);
    assert_eq!(parsed["folders"], serde_json::json!([]));

    // A folder needs an account first; the daemon's answer reaches the user as an error.
    std::fs::create_dir(home.path("Documents")).unwrap();
    let add = home.cli(&["folder", "add", "Documents"]);
    assert_eq!(add.status.code(), Some(1));
    let stderr = text(&add.stderr);
    assert!(stderr.starts_with("error: "), "{stderr}");
    assert!(stderr.contains("sign up or pair"), "{stderr}");

    let sync = home.cli(&["sync"]);
    assert_eq!(sync.status.code(), Some(1));
    assert!(text(&sync.stderr).contains("no folders"));

    let logs = home.cli(&["logs", "-n", "50"]);
    assert_eq!(logs.status.code(), Some(0));
    assert!(text(&logs.stdout).contains("oxidrived started"));

    // A second daemon on the same socket is refused and leaves the first one serving.
    let second = home.command(DAEMON).output().unwrap();
    assert_eq!(second.status.code(), Some(1));
    let both = format!("{}{}", text(&second.stdout), text(&second.stderr));
    assert!(
        both.contains("another oxidrived is already running"),
        "{both}"
    );
    assert_eq!(home.cli(&["status"]).status.code(), Some(0));

    signal(&daemon, "TERM");
    assert_eq!(wait(daemon).code(), Some(0));
    expect_log(&lines, "oxidrived stopped");
    // The socket goes with the daemon, so the CLI says it isn't running.
    assert!(!socket.exists());
    let after = home.cli(&["status"]);
    assert!(text(&after.stderr).contains("oxidrived is not running"));
}

#[test]
fn sigint_stops_a_daemon_with_a_synced_folder_configured() {
    let home = Home::new();
    let init = home.cli(&["keystore", "init"]);
    assert_eq!(init.status.code(), Some(0));
    // A config naming a server and a folder, as after signup: the folder task starts and
    // retries (nothing listens there, the keystore holds no account) and must not hold up
    // the stop.
    let config_dir = home.path("config").join("oxidrive");
    std::fs::create_dir_all(&config_dir).unwrap();
    let folder = home.path("Documents");
    std::fs::create_dir(&folder).unwrap();
    write_config(&config_dir.join("client.toml"), &folder);
    let (daemon, lines) = start(&home);
    expect_log(&lines, "oxidrived started");
    let status = home.cli(&["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let out = text(&status.stdout);
    assert!(out.contains("server: https://127.0.0.1:9"), "{out}");
    assert!(out.contains(&folder.display().to_string()), "{out}");
    signal(&daemon, "INT");
    assert_eq!(wait(daemon).code(), Some(0));
    expect_log(&lines, "oxidrived stopped");
}

/// The smallest signed-in config: one server, one folder.
fn write_config(path: &Path, folder: &Path) {
    use oxisoft_drive_daemon::config::{Config, Folder, Server};
    let config = Config {
        server: Some(Server {
            origin: "https://127.0.0.1:9".to_owned(),
            pin: None,
        }),
        folders: vec![Folder {
            path: folder.to_owned(),
            collection: oxisoft_drive_proto::CollectionId::from_bytes([7; 16]),
        }],
    };
    config.save(path).unwrap();
    assert_eq!(Config::load(path).unwrap(), config);
}
