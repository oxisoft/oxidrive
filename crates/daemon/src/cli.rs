//! The `oxidrive` command line: turns one command into one [`Request`], sends it to the
//! running `oxidrived` over the local socket and prints the answer (docs/client.md).
//!
//! [`run`] does the work with the outputs given, so tests run commands in process.
//! Exit codes: 0 done, 1 the daemon refused or isn't running, 2 a usage error.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};

use crate::config::Paths;
use crate::ipc::{
    self, FolderState, FolderStatus, FullStorage, HaltAlarm, Request, Response, Status,
};
use crate::secrets;
use crate::socket;
use oxisoft_drive_crypto::CryptoRng;

/// oxidrive: controls the background sync daemon `oxidrived`.
#[derive(Debug, Parser)]
#[command(name = "oxidrive", version)]
pub struct Cli {
    /// The daemon's config file (finds the daemon's socket); else `OXIDRIVE_CONFIG`, else
    /// the platform default.
    #[arg(long, short, global = true)]
    pub config: Option<PathBuf>,
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Creates an account on a server from an invite.
    Signup {
        /// The server's origin, like `https://drive.example.org`.
        origin: String,
        /// The invite code from the server's admin.
        #[arg(long)]
        invite: String,
        /// The server certificate's SHA-256 pin, 64 hex digits.
        #[arg(long)]
        pin: Option<String>,
    },
    /// Joins this device to an existing account: prints a code to approve elsewhere.
    Pair {
        /// The server's origin.
        origin: String,
        /// The server certificate's SHA-256 pin, 64 hex digits.
        #[arg(long)]
        pin: Option<String>,
    },
    /// Approves another device's pairing code (on a device already signed in).
    Approve {
        /// The code the other device printed.
        code: String,
        /// The new device's name in the device list.
        #[arg(long)]
        name: Option<String>,
    },
    /// Synced folders.
    #[command(subcommand)]
    Folder(FolderCommand),
    /// The server and every folder's state.
    Status {
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Syncs one folder, or every folder, now.
    Sync {
        /// The folder; every folder without it.
        folder: Option<PathBuf>,
        /// Lift the mass-delete brake for this one pass.
        #[arg(long)]
        allow_mass_delete: bool,
    },
    /// The daemon's last log lines.
    Logs {
        /// How many.
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: usize,
    },
    /// The keystore key of a headless device (no OS keyring). Runs here, not in the daemon.
    #[command(subcommand)]
    Keystore(KeystoreCommand),
    /// Lists one folder of a synced folder's collection as of its last sync; `*` marks
    /// what this device keeps offline.
    Ls {
        /// The synced folder.
        folder: PathBuf,
        /// The path inside its collection, like `/Photos/2027`; the root without it.
        #[arg(default_value = "/")]
        path: String,
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Keeps an entry of a synced folder's collection offline on this device (`/` = all).
    Pin {
        /// The synced folder.
        folder: PathBuf,
        /// The path inside its collection, like `/Photos/2027`.
        path: String,
    },
    /// Stops keeping an entry offline on this device.
    Unpin {
        /// The synced folder.
        folder: PathBuf,
        /// The path inside its collection.
        path: String,
    },
    /// Saves a file of a synced folder's collection (its last synced version) as a new local
    /// file, without touching the synced folder; never replaces an existing file.
    Get {
        /// The synced folder.
        folder: PathBuf,
        /// The file's path inside its collection, like `/Photos/a.jpg`.
        path: String,
        /// The new local file.
        local: PathBuf,
    },
    /// Adds a local file to a synced folder's collection as a new file, without touching the
    /// synced folder (it gets the file on its next pass); never replaces an entry.
    Put {
        /// The synced folder.
        folder: PathBuf,
        /// The local file to add.
        local: PathBuf,
        /// The new file's path inside the collection, like `/Photos/a.jpg`.
        path: String,
    },
    /// Shows this device's photo backup record for a synced folder's collection; `--on` or
    /// `--off` turns backup on or off first.
    Backup {
        /// The synced folder.
        folder: PathBuf,
        /// Turn backup on.
        #[arg(long, conflicts_with = "off")]
        on: bool,
        /// Turn backup off (what is already in the inbox stays counted).
        #[arg(long)]
        off: bool,
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// The keystore commands.
#[derive(Debug, Subcommand)]
pub enum KeystoreCommand {
    /// Makes a new keystore key, saves it to the key file and shows its 24 words once.
    Init {
        /// The key file; else `OXIDRIVE_KEYSTORE_KEY_FILE`, else `keystore.key` next to the
        /// config file.
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Overwrite an existing key file (its keystore can't be opened afterwards).
        #[arg(long)]
        replace: bool,
    },
}

/// The folder commands.
#[derive(Debug, Subcommand)]
pub enum FolderCommand {
    /// Starts syncing a folder: a new collection, or an existing one by name.
    Add {
        /// The folder.
        path: PathBuf,
        /// The existing collection to join.
        #[arg(long)]
        name: Option<String>,
    },
    /// Stops syncing a folder; its files stay.
    Remove {
        /// The folder.
        path: PathBuf,
    },
}

impl Command {
    /// The request this command sends; relative folder paths are taken from `cwd`. `None`
    /// for the commands that run here ([`Command::Keystore`]).
    #[must_use]
    pub fn to_request(&self, cwd: &Path) -> Option<Request> {
        let absolute = |path: &Path| cwd.join(path);
        Some(match self {
            Self::Signup {
                origin,
                invite,
                pin,
            } => Request::Signup {
                origin: origin.clone(),
                invite: invite.clone(),
                pin: pin.clone(),
            },
            Self::Pair { origin, pin } => Request::Pair {
                origin: origin.clone(),
                pin: pin.clone(),
            },
            Self::Approve { code, name } => Request::Approve {
                code: code.clone(),
                name: name.clone(),
            },
            Self::Folder(FolderCommand::Add { path, name }) => Request::FolderAdd {
                path: absolute(path),
                name: name.clone(),
            },
            Self::Folder(FolderCommand::Remove { path }) => Request::FolderRemove {
                path: absolute(path),
            },
            Self::Status { .. } => Request::Status,
            Self::Sync {
                folder,
                allow_mass_delete,
            } => Request::Sync {
                folder: folder.as_deref().map(absolute),
                allow_mass_delete: *allow_mass_delete,
            },
            Self::Logs { lines } => Request::Logs { lines: *lines },
            Self::Ls { folder, path, .. } => Request::List {
                folder: absolute(folder),
                path: path.clone(),
            },
            Self::Pin { folder, path } | Self::Unpin { folder, path } => Request::Pin {
                folder: absolute(folder),
                path: path.clone(),
                keep: matches!(self, Self::Pin { .. }),
            },
            Self::Get {
                folder,
                path,
                local,
            } => Request::Download {
                folder: absolute(folder),
                path: path.clone(),
                local: absolute(local),
            },
            Self::Put {
                folder,
                local,
                path,
            } => Request::Upload {
                folder: absolute(folder),
                local: absolute(local),
                path: path.clone(),
            },
            Self::Backup {
                folder, on, off, ..
            } => Request::Backup {
                folder: absolute(folder),
                enabled: (*on || *off).then_some(*on),
            },
            Self::Keystore(_) => return None,
        })
    }
}

/// Runs `oxidrive` with this process's arguments and outputs.
pub fn main() -> ExitCode {
    run(
        std::env::args_os(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

/// Runs a command line: `args` with the program name first, the answer written to `out`
/// and errors to `err`.
pub fn run(
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 2 } else { 0 };
            let text = error.render().to_string();
            let target: &mut dyn Write = if error.use_stderr() { err } else { out };
            let _ = write!(target, "{text}");
            return ExitCode::from(code);
        }
    };
    let paths = match Paths::from_env(cli.config.clone()) {
        Ok(paths) => paths,
        Err(message) => {
            let _ = writeln!(err, "error: {message}");
            return ExitCode::from(2);
        }
    };
    if let Command::Keystore(KeystoreCommand::Init { key_file, replace }) = &cli.command {
        let key_file = key_file
            .clone()
            .or_else(|| {
                std::env::var_os(secrets::KEY_FILE_VAR)
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| paths.config.with_file_name(DEFAULT_KEY_FILE));
        return keystore_init(&mut secrets::os_rng(), &key_file, *replace, out, err);
    }
    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(error) => {
            let _ = writeln!(err, "error: the current directory: {error}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = writeln!(err, "error: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(send(&cli.command, &paths.socket, &cwd, out, err))
}

/// The key file's name next to the config file when neither `--key-file` nor
/// `OXIDRIVE_KEYSTORE_KEY_FILE` names one.
pub const DEFAULT_KEY_FILE: &str = "keystore.key";

/// `oxidrive keystore init`: a new keystore key in `key_file`, its words shown once on `out`.
pub fn keystore_init<R: CryptoRng>(
    rng: &mut R,
    key_file: &Path,
    replace: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let words = match secrets::init_key_file(rng, key_file, replace) {
        Ok(words) => words,
        Err(error) => {
            let _ = writeln!(err, "error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let list: Vec<&str> = words.split(' ').collect();
    let mut text = String::from(
        "This device's keystore key, shown once. Write the 24 words down and keep them safe:\n\n",
    );
    for (row, chunk) in list.chunks(6).enumerate() {
        text.push_str("  ");
        for (i, word) in chunk.iter().enumerate() {
            let _ = write!(text, "{:>2}. {word:<9}", row * 6 + i + 1);
        }
        text.truncate(text.trim_end().len());
        text.push('\n');
    }
    let path = key_file.display();
    let _ = write!(
        text,
        "\nSaved to {path} (readable only by you).\n\
         Start oxidrived with {}={path}.\n\
         Without the words or that file the keystore can't be opened, and this device pairs again.\n",
        secrets::KEY_FILE_VAR
    );
    let text = zeroize::Zeroizing::new(text);
    match out.write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(err, "error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Sends `command` to the daemon listening on `socket` and prints its answer.
pub async fn send(
    command: &Command,
    socket: &Path,
    cwd: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let Some(request) = command.to_request(cwd) else {
        let _ = writeln!(err, "error: this command runs here, not in the daemon");
        return ExitCode::from(2);
    };
    let stream = match socket::connect(socket).await {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            let _ = writeln!(
                err,
                "error: oxidrived is not running (no daemon at {})",
                socket.display()
            );
            return ExitCode::FAILURE;
        }
        Err(error) => {
            let _ = writeln!(err, "error: {}: {error}", socket.display());
            return ExitCode::FAILURE;
        }
    };
    match ipc::exchange(stream, &request).await {
        Ok(response) => {
            let json = matches!(
                command,
                Command::Status { json: true }
                    | Command::Ls { json: true, .. }
                    | Command::Backup { json: true, .. }
            );
            print(&response, json, now(), out, err)
        }
        Err(error) => {
            let _ = writeln!(err, "error: talking to oxidrived: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Prints the daemon's answer; `now` (seconds since the Unix epoch) dates the last syncs.
pub fn print(
    response: &Response,
    json: bool,
    now: u64,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let written = match response {
        Response::Done { message } => writeln!(out, "{message}"),
        Response::Status(status) if json => serde_json::to_string_pretty(status)
            .map_err(io::Error::other)
            .and_then(|text| writeln!(out, "{text}")),
        Response::Status(status) => write_status(status, now, out),
        Response::Logs { lines } => lines.iter().try_for_each(|line| writeln!(out, "{line}")),
        Response::Entries { entries } if json => serde_json::to_string_pretty(entries)
            .map_err(io::Error::other)
            .and_then(|text| writeln!(out, "{text}")),
        Response::Entries { entries } => write_entries(entries, out),
        Response::Backup { status } if json => serde_json::to_string_pretty(status)
            .map_err(io::Error::other)
            .and_then(|text| writeln!(out, "{text}")),
        Response::Backup { status } => write_backup(status, now, out),
        Response::PairCode { code } => writeln!(
            out,
            "Approve this device on one already signed in:\n  oxidrive approve {code}"
        ),
        Response::Error { message } => {
            let _ = writeln!(err, "error: {message}");
            return ExitCode::FAILURE;
        }
    };
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(err, "error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The backup switch, the uploads the inbox still holds and the last upload.
fn write_backup(
    status: &oxisoft_drive_ffi::BackupStatus,
    now: u64,
    out: &mut dyn Write,
) -> io::Result<()> {
    let last = status.last_upload.map_or_else(
        || "never".to_owned(),
        |at| ago(now.saturating_sub(u64::try_from(at).unwrap_or(0))),
    );
    writeln!(
        out,
        "backup: {}\nin the inbox, not yet moved into the library: {}\nlast upload: {last}",
        if status.enabled { "on" } else { "off" },
        status.in_inbox,
    )
}

/// One line per entry: `*` if kept offline, the size (`-` for folders), the name (folders
/// end in `/`).
fn write_entries(entries: &[oxisoft_drive_ffi::Entry], out: &mut dyn Write) -> io::Result<()> {
    if entries.is_empty() {
        return writeln!(out, "(empty)");
    }
    for entry in entries {
        let mark = if entry.offline { '*' } else { ' ' };
        match entry.kind {
            oxisoft_drive_ffi::EntryKind::Folder => {
                writeln!(out, "{mark} {:>12}  {}/", "-", entry.name)?;
            }
            oxisoft_drive_ffi::EntryKind::File => {
                writeln!(out, "{mark} {:>12}  {}", entry.size, entry.name)?;
            }
        }
    }
    Ok(())
}

fn write_status(status: &Status, now: u64, out: &mut dyn Write) -> io::Result<()> {
    match &status.server {
        Some(origin) => {
            // Only a folder opens an event socket: with none, "offline" would be wrong.
            let link = if status.connected {
                "connected"
            } else if status.folders.is_empty() {
                "signed in, no folders"
            } else {
                "offline"
            };
            writeln!(out, "server: {origin} ({link})")?;
        }
        None => writeln!(out, "server: not signed in")?,
    }
    if status.folders.is_empty() {
        return writeln!(out, "folders: none (oxidrive folder add <path>)");
    }
    writeln!(out, "folders:")?;
    for folder in &status.folders {
        let state = match &folder.state {
            FolderState::Idle => "idle".to_owned(),
            FolderState::Syncing => "syncing".to_owned(),
            FolderState::Retrying { in_secs, error } => {
                format!("retrying in {in_secs} s: {error}")
            }
            FolderState::BlockedMassDelete { deletes } => format!(
                "blocked: mass delete of {deletes} files (oxidrive sync --allow-mass-delete {})",
                folder.path.display()
            ),
            FolderState::Full {
                storage: FullStorage::Account,
            } => {
                "uploads paused: your storage quota is full (free space or ask for more)".to_owned()
            }
            FolderState::Full {
                storage: FullStorage::Server,
            } => "uploads paused: the server's disk is full (tell the server admin)".to_owned(),
            FolderState::Halted { alarm } => halted(alarm),
        };
        let last = folder.last_sync.map_or_else(
            || "never synced".to_owned(),
            |at| format!("last sync {}", ago(now.saturating_sub(at))),
        );
        writeln!(out, "  {}  {state}, {last}", folder.path.display())?;
        if let Some(line) = freshness(folder, now) {
            writeln!(out, "    {line}")?;
        }
    }
    Ok(())
}

/// How long another device's signed head may be old, while this device syncs, before
/// `oxidrive status` warns that the server may be freezing this device's view (DR-136).
const STALE_AFTER: u64 = 24 * 3600;

fn halted(alarm: &HaltAlarm) -> String {
    let short = |hex: &str| hex.get(..16).unwrap_or(hex).to_owned();
    match alarm {
        HaltAlarm::Fork {
            device,
            seq,
            attested,
            ours,
        } => format!(
            "HALTED: the server forked this folder: device {} signed commit {seq} as {}, this \
             device has {} (check the server before resuming)",
            short(device),
            short(attested),
            short(ours)
        ),
        HaltAlarm::Withheld { device, seq, ours } => format!(
            "HALTED: the server withholds commits: device {} signed head {seq}, the server serves \
             this device only {} (check the server before resuming)",
            short(device),
            ours.map_or_else(|| "none".to_owned(), |seq| seq.to_string())
        ),
    }
}

/// The freshness line: when another device last confirmed this folder's head, and a warning
/// when that is over [`STALE_AFTER`] old although this device synced within the last hour.
fn freshness(folder: &FolderStatus, now: u64) -> Option<String> {
    let at = folder.confirmed?;
    let age = now.saturating_sub(at);
    let mut line = format!("confirmed current by another device {}", ago(age));
    let syncing = folder
        .last_sync
        .is_some_and(|last| now.saturating_sub(last) < 3600);
    if age > STALE_AFTER && syncing {
        line.push_str(" (warning: the server may be hiding other devices' changes)");
    }
    Some(line)
}

fn ago(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s ago"),
        60..3600 => format!("{} min ago", secs / 60),
        3600..86_400 => format!("{} h ago", secs / 3600),
        _ => format!("{} days ago", secs / 86_400),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Command {
        Cli::try_parse_from(std::iter::once("oxidrive").chain(args.iter().copied()))
            .unwrap()
            .command
    }

    fn request(args: &[&str]) -> Request {
        parse(args).to_request(Path::new("/home/me")).unwrap()
    }

    #[test]
    fn backup_parses_and_prints() {
        assert_eq!(
            request(&["backup", "Docs"]),
            Request::Backup {
                folder: PathBuf::from("/home/me/Docs"),
                enabled: None,
            }
        );
        assert_eq!(
            request(&["backup", "Docs", "--on"]),
            Request::Backup {
                folder: PathBuf::from("/home/me/Docs"),
                enabled: Some(true),
            }
        );
        assert_eq!(
            request(&["backup", "/srv/p", "--off", "--json"]),
            Request::Backup {
                folder: PathBuf::from("/srv/p"),
                enabled: Some(false),
            }
        );
        assert!(
            Cli::try_parse_from(["oxidrive", "backup", "Docs", "--on", "--off"]).is_err(),
            "on and off together"
        );
        let status = |enabled, in_inbox, last_upload| Response::Backup {
            status: oxisoft_drive_ffi::BackupStatus {
                enabled,
                waiting: 0,
                in_inbox,
                last_upload,
            },
        };
        let (code, text, err) = printed(&status(true, 3, Some(9_880)), false);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            text,
            "backup: on\nin the inbox, not yet moved into the library: 3\nlast upload: 2 min ago\n"
        );
        assert_eq!(err, "");
        let (_, never, _) = printed(&status(false, 0, None), false);
        assert_eq!(
            never,
            "backup: off\nin the inbox, not yet moved into the library: 0\nlast upload: never\n"
        );
        let (_, json, _) = printed(&status(true, 1, Some(5)), true);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["enabled"], true);
        assert_eq!(value["in_inbox"], 1);
        assert_eq!(value["last_upload"], 5);
    }

    fn printed(response: &Response, json: bool) -> (ExitCode, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = print(response, json, 10_000, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn commands_become_requests() {
        assert_eq!(
            request(&["signup", "https://d.example", "--invite", "abc"]),
            Request::Signup {
                origin: "https://d.example".to_owned(),
                invite: "abc".to_owned(),
                pin: None,
            }
        );
        assert_eq!(
            request(&["pair", "https://d.example", "--pin", "ff"]),
            Request::Pair {
                origin: "https://d.example".to_owned(),
                pin: Some("ff".to_owned()),
            }
        );
        assert_eq!(
            request(&["approve", "K7Q2"]),
            Request::Approve {
                code: "K7Q2".to_owned(),
                name: None,
            }
        );
        assert_eq!(
            request(&["approve", "K7Q2", "--name", "phone"]),
            Request::Approve {
                code: "K7Q2".to_owned(),
                name: Some("phone".to_owned()),
            }
        );
        assert_eq!(
            request(&["folder", "add", "Docs", "--name", "work"]),
            Request::FolderAdd {
                path: PathBuf::from("/home/me/Docs"),
                name: Some("work".to_owned()),
            }
        );
        assert_eq!(
            request(&["folder", "remove", "/srv/photos"]),
            Request::FolderRemove {
                path: PathBuf::from("/srv/photos"),
            }
        );
        assert_eq!(request(&["status", "--json"]), Request::Status);
        assert_eq!(
            request(&["sync"]),
            Request::Sync {
                folder: None,
                allow_mass_delete: false,
            }
        );
        assert_eq!(
            request(&["sync", "Docs", "--allow-mass-delete"]),
            Request::Sync {
                folder: Some(PathBuf::from("/home/me/Docs")),
                allow_mass_delete: true,
            }
        );
        assert_eq!(request(&["logs"]), Request::Logs { lines: 100 });
        assert_eq!(request(&["logs", "-n", "5"]), Request::Logs { lines: 5 });
        assert_eq!(
            request(&["ls", "Docs"]),
            Request::List {
                folder: PathBuf::from("/home/me/Docs"),
                path: "/".to_owned(),
            }
        );
        assert_eq!(
            request(&["ls", "/srv/photos", "/2027", "--json"]),
            Request::List {
                folder: PathBuf::from("/srv/photos"),
                path: "/2027".to_owned(),
            }
        );
        assert_eq!(
            request(&["pin", "Docs", "/a.txt"]),
            Request::Pin {
                folder: PathBuf::from("/home/me/Docs"),
                path: "/a.txt".to_owned(),
                keep: true,
            }
        );
        assert_eq!(
            request(&["unpin", "Docs", "/"]),
            Request::Pin {
                folder: PathBuf::from("/home/me/Docs"),
                path: "/".to_owned(),
                keep: false,
            }
        );
        assert_eq!(
            request(&["get", "Docs", "/a.txt", "a-copy.txt"]),
            Request::Download {
                folder: PathBuf::from("/home/me/Docs"),
                path: "/a.txt".to_owned(),
                local: PathBuf::from("/home/me/a-copy.txt"),
            }
        );
    }

    #[test]
    fn put_becomes_an_upload() {
        assert_eq!(
            request(&["put", "Docs", "a.txt", "/Inbox/a.txt"]),
            Request::Upload {
                folder: PathBuf::from("/home/me/Docs"),
                local: PathBuf::from("/home/me/a.txt"),
                path: "/Inbox/a.txt".to_owned(),
            }
        );
    }

    #[test]
    fn listings_are_printed_with_offline_marks() {
        let entry = |name: &str, kind, size, offline| oxisoft_drive_ffi::Entry {
            name: name.to_owned(),
            kind,
            size,
            modified: 0,
            offline,
        };
        let entries = Response::Entries {
            entries: vec![
                entry("Photos", oxisoft_drive_ffi::EntryKind::Folder, 0, true),
                entry("a.txt", oxisoft_drive_ffi::EntryKind::File, 21, false),
            ],
        };
        let (code, text, err) = printed(&entries, false);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(text, "*            -  Photos/\n            21  a.txt\n");
        assert_eq!(err, "");
        let (_, json, _) = printed(&entries, true);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value[1]["name"], "a.txt");
        assert_eq!(value[0]["offline"], true);
        let (_, empty, _) = printed(&Response::Entries { entries: vec![] }, false);
        assert_eq!(empty, "(empty)\n");
    }

    #[test]
    fn keystore_init_runs_here_and_shows_the_words_once() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;
        assert!(matches!(
            parse(&["keystore", "init", "--key-file", "/k", "--replace"]),
            Command::Keystore(KeystoreCommand::Init { replace: true, .. })
        ));
        assert!(
            parse(&["keystore", "init"])
                .to_request(Path::new("/"))
                .is_none()
        );
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("keystore.key");
        let mut rng = ChaCha20Rng::from_seed([1; 32]);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = keystore_init(&mut rng, &key_file, false, &mut out, &mut err);
        assert_eq!(code, ExitCode::SUCCESS);
        let out = String::from_utf8(out).unwrap();
        let saved = std::fs::read_to_string(&key_file).unwrap();
        let words: Vec<&str> = saved.split_whitespace().collect();
        assert_eq!(words.len(), 24);
        // Every word is shown, numbered, six to a line.
        for (i, word) in words.iter().enumerate() {
            assert!(out.contains(&format!("{:>2}. {word}", i + 1)), "{out}");
        }
        assert!(out.contains(&format!("{}={}", secrets::KEY_FILE_VAR, key_file.display())));
        assert_eq!(err, b"");
        // A second init keeps the key and says why.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = keystore_init(&mut rng, &key_file, false, &mut out, &mut err);
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(out, b"");
        assert!(String::from_utf8(err).unwrap().contains("already exists"));
        assert_eq!(std::fs::read_to_string(&key_file).unwrap(), saved);
    }

    #[test]
    fn usage_errors_exit_2_and_help_exits_0() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run(["oxidrive", "signup", "https://d"], &mut out, &mut err),
            ExitCode::from(2)
        );
        assert!(String::from_utf8(err).unwrap().contains("--invite"));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run(["oxidrive", "--help"], &mut out, &mut err),
            ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out).unwrap().contains("folder"));
    }

    #[test]
    fn answers_are_printed() {
        let done = Response::Done {
            message: "added /home/me/Docs".to_owned(),
        };
        assert_eq!(
            printed(&done, false),
            (
                ExitCode::SUCCESS,
                "added /home/me/Docs\n".to_owned(),
                String::new()
            )
        );
        let error = Response::Error {
            message: "not signed in".to_owned(),
        };
        assert_eq!(
            printed(&error, false),
            (
                ExitCode::FAILURE,
                String::new(),
                "error: not signed in\n".to_owned()
            )
        );
        let logs = Response::Logs {
            lines: vec!["a".to_owned(), "b".to_owned()],
        };
        assert_eq!(printed(&logs, false).1, "a\nb\n");
        let code = Response::PairCode {
            code: "K7Q2".to_owned(),
        };
        assert!(printed(&code, false).1.contains("oxidrive approve K7Q2"));
    }

    #[test]
    fn status_is_readable_and_json() {
        let folder = |path: &str, state, last_sync| FolderStatus {
            path: PathBuf::from(path),
            collection: "00".repeat(16),
            state,
            last_sync,
            confirmed: None,
        };
        let status = Status {
            server: Some("https://d.example".to_owned()),
            connected: true,
            folders: vec![
                folder("/a", FolderState::Idle, Some(9_990)),
                folder("/b", FolderState::Syncing, Some(10_000 - 7200)),
                folder(
                    "/c",
                    FolderState::Retrying {
                        in_secs: 30,
                        error: "offline".to_owned(),
                    },
                    None,
                ),
                folder(
                    "/d",
                    FolderState::BlockedMassDelete { deletes: 42 },
                    Some(0),
                ),
                folder(
                    "/e",
                    FolderState::Full {
                        storage: FullStorage::Account,
                    },
                    Some(9_990),
                ),
                folder(
                    "/f",
                    FolderState::Full {
                        storage: FullStorage::Server,
                    },
                    Some(9_990),
                ),
            ],
        };
        let (code, text, _) = printed(&Response::Status(status.clone()), false);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            text,
            "server: https://d.example (connected)\nfolders:\n  /a  idle, last sync 10 s ago\n  \
             /b  syncing, last sync 2 h ago\n  /c  retrying in 30 s: offline, never synced\n  \
             /d  blocked: mass delete of 42 files (oxidrive sync --allow-mass-delete /d), last \
             sync 2 h ago\n  /e  uploads paused: your storage quota is full (free space or ask \
             for more), last sync 10 s ago\n  /f  uploads paused: the server's disk is full \
             (tell the server admin), last sync 10 s ago\n"
        );
        let (_, json, _) = printed(&Response::Status(status.clone()), true);
        assert_eq!(serde_json::from_str::<Status>(&json).unwrap(), status);
        let (_, empty, _) = printed(&Response::Status(Status::default()), false);
        assert_eq!(
            empty,
            "server: not signed in\nfolders: none (oxidrive folder add <path>)\n"
        );
        let signed_in = |connected, folders| Status {
            server: Some("https://d.example".to_owned()),
            connected,
            folders,
        };
        let (_, bare, _) = printed(&Response::Status(signed_in(false, vec![])), false);
        assert_eq!(
            bare,
            "server: https://d.example (signed in, no folders)\nfolders: none (oxidrive folder add <path>)\n"
        );
        let idle = vec![folder("/a", FolderState::Idle, None)];
        let (_, down, _) = printed(&Response::Status(signed_in(false, idle)), false);
        assert!(
            down.starts_with("server: https://d.example (offline)\n"),
            "{down}"
        );
    }

    #[test]
    fn ages_round_down() {
        assert_eq!(ago(59), "59 s ago");
        assert_eq!(ago(60), "1 min ago");
        assert_eq!(ago(3599), "59 min ago");
        assert_eq!(ago(3600), "1 h ago");
        assert_eq!(ago(86_399), "23 h ago");
        assert_eq!(ago(86_400), "1 days ago");
    }

    #[tokio::test]
    async fn no_daemon_is_a_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("none.sock");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = send(
            &Command::Logs { lines: 1 },
            &socket,
            dir.path(),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("oxidrived is not running")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_command_round_trips_through_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("run").join("daemon.sock");
        let mut listener = socket::Listener::bind(&socket).unwrap();
        let daemon = async {
            let stream = listener.accept().await.unwrap();
            ipc::serve_one(stream, |request| async move {
                Response::Done {
                    message: format!("{request:?}"),
                }
            })
            .await
            .unwrap();
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let command = parse(&["sync", "Docs"]);
        let client = send(&command, &socket, Path::new("/home/me"), &mut out, &mut err);
        let ((), code) = tokio::join!(daemon, client);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Sync { folder: Some(\"/home/me/Docs\"), allow_mass_delete: false }\n"
        );
    }

    #[test]
    fn status_shows_a_halt_and_the_freshness() {
        // DR-136: the evidence of a halt, and how long ago another device confirmed the head.
        let folder = |path: &str, state, last_sync, confirmed| FolderStatus {
            path: PathBuf::from(path),
            collection: "00".repeat(16),
            state,
            last_sync,
            confirmed,
        };
        let now = 200_000;
        let status = Status {
            server: Some("https://d.example".to_owned()),
            connected: true,
            folders: vec![
                folder("/a", FolderState::Idle, Some(now - 10), Some(now - 120)),
                // Synced recently, nobody confirmed for over a day: warn.
                folder(
                    "/b",
                    FolderState::Idle,
                    Some(now - 10),
                    Some(now - STALE_AFTER - 1),
                ),
                // Old confirmation, but this device was offline too: no warning.
                folder(
                    "/c",
                    FolderState::Idle,
                    Some(now - 7200),
                    Some(now - STALE_AFTER - 1),
                ),
                folder(
                    "/d",
                    FolderState::Halted {
                        alarm: HaltAlarm::Fork {
                            device: "ab".repeat(16),
                            seq: 7,
                            attested: "cd".repeat(32),
                            ours: "ef".repeat(32),
                        },
                    },
                    Some(now - 10),
                    None,
                ),
                folder(
                    "/e",
                    FolderState::Halted {
                        alarm: HaltAlarm::Withheld {
                            device: "12".repeat(16),
                            seq: 9,
                            ours: None,
                        },
                    },
                    None,
                    None,
                ),
            ],
        };
        let mut out = Vec::new();
        write_status(&status, now, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "server: https://d.example (connected)\nfolders:\n  /a  idle, last sync 10 s ago\n    \
             confirmed current by another device 2 min ago\n  /b  idle, last sync 10 s ago\n    \
             confirmed current by another device 1 days ago (warning: the server may be hiding \
             other devices' changes)\n  /c  idle, last sync 2 h ago\n    confirmed current by \
             another device 1 days ago\n  /d  HALTED: the server forked this folder: device \
             abababababababab signed commit 7 as cdcdcdcdcdcdcdcd, this device has \
             efefefefefefefef (check the server before resuming), last sync 10 s ago\n  /e  \
             HALTED: the server withholds commits: device 1212121212121212 signed head 9, the \
             server serves this device only none (check the server before resuming), never \
             synced\n"
        );
        let (_, json, _) = printed(&Response::Status(status.clone()), true);
        assert_eq!(serde_json::from_str::<Status>(&json).unwrap(), status);
        // A confirmation exactly at the limit is not stale yet.
        let edge = folder("/f", FolderState::Idle, Some(now), Some(now - STALE_AFTER));
        assert!(!freshness(&edge, now).unwrap().contains("warning"));
    }
}
