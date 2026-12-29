//! `oxidrived`: owns the config, answers the CLI over the local socket and stops cleanly on
//! SIGTERM / SIGINT (docs/client.md). The sync loop per folder plugs into [`Daemon`] next;
//! until then requests that need it get a clear error instead of a silent no-op.

use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};

use clap::Parser;

use crate::config::{Config, ConfigError, Paths};
use crate::ipc::{self, FolderState, FolderStatus, Request, Response, Status};
use crate::logs::{RING_LINES, Ring, Tee};
use crate::socket::Listener;

/// The command line of `oxidrived`.
#[derive(Debug, Parser)]
#[command(name = "oxidrived", version)]
pub struct Args {
    /// The config file; else `OXIDRIVE_CONFIG`, else the platform default.
    #[arg(long, short)]
    pub config: Option<PathBuf>,
    /// The log filter, like `info` or `oxisoft_drive_daemon=debug`.
    #[arg(long, default_value = "info")]
    pub log_level: String,
}

/// The message for requests the sync loop will answer once it is wired in.
const NOT_YET: &str = "this oxidrived can't do that yet: the sync loop is still being built";

/// The daemon's state, shared by every connection.
#[derive(Debug)]
pub struct Daemon {
    config_path: PathBuf,
    config: Mutex<Config>,
    logs: Ring,
}

impl Daemon {
    /// Reads the config at `config_path` (a missing file is a fresh device).
    ///
    /// # Errors
    ///
    /// The config file's [`ConfigError`].
    pub fn load(config_path: &Path, logs: Ring) -> Result<Self, ConfigError> {
        let config = Config::load(config_path)?;
        Ok(Self {
            config_path: config_path.to_owned(),
            config: Mutex::new(config),
            logs,
        })
    }

    fn config(&self) -> std::sync::MutexGuard<'_, Config> {
        self.config.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers one request.
    #[must_use]
    pub fn handle(&self, request: Request) -> Response {
        match request {
            Request::Status => Response::Status(self.status()),
            Request::Logs { lines } => Response::Logs {
                lines: self.logs.last(lines.min(RING_LINES)),
            },
            Request::FolderRemove { path } => self.remove_folder(&path),
            Request::Sync { folder, .. } => {
                let config = self.config();
                if let Some(folder) = folder
                    && config.folder(&folder).is_none()
                {
                    return error(format!("{} is not a synced folder", folder.display()));
                }
                if config.folders.is_empty() {
                    return error("no folders to sync: add one with `oxidrive folder add <path>`");
                }
                error(NOT_YET)
            }
            Request::FolderAdd { path, .. } => {
                let config = self.config();
                if config.server.is_none() {
                    return error("sign up or pair this device first");
                }
                if config.folder(&path).is_some() {
                    return error(format!("{} is already synced", path.display()));
                }
                error(NOT_YET)
            }
            Request::Approve { .. } if self.config().server.is_none() => {
                error("this device isn't signed in: only a signed-in device can approve")
            }
            Request::Signup { .. } | Request::Pair { .. } if self.config().server.is_some() => {
                error("this device is already signed in")
            }
            Request::Signup { .. } | Request::Pair { .. } | Request::Approve { .. } => {
                error(NOT_YET)
            }
        }
    }

    fn status(&self) -> Status {
        let config = self.config();
        Status {
            server: config.server.as_ref().map(|server| server.origin.clone()),
            connected: false,
            folders: config
                .folders
                .iter()
                .map(|folder| FolderStatus {
                    path: folder.path.clone(),
                    collection: crate::config::encode_hex(folder.collection.as_bytes()),
                    state: FolderState::Idle,
                    last_sync: None,
                    confirmed: None,
                })
                .collect(),
        }
    }

    fn remove_folder(&self, path: &Path) -> Response {
        let mut config = self.config();
        let Some(index) = config.folders.iter().position(|folder| folder.path == path) else {
            return error(format!("{} is not a synced folder", path.display()));
        };
        let mut changed = config.clone();
        changed.folders.remove(index);
        if let Err(save) = changed.save(&self.config_path) {
            tracing::error!(error = %save, "can't save the config");
            return error(format!("can't save the config: {save}"));
        }
        *config = changed;
        tracing::info!(folder = %path.display(), "folder removed");
        Response::Done {
            message: format!("stopped syncing {}; its files stay", path.display()),
        }
    }
}

fn error(message: impl Into<String>) -> Response {
    Response::Error {
        message: message.into(),
    }
}

/// Serves the CLI on `listener` until `stop` completes, one task per connection.
pub async fn serve(mut listener: Listener, daemon: Arc<Daemon>, stop: impl Future<Output = ()>) {
    let mut stop = std::pin::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            accepted = listener.accept() => match accepted {
                Ok(stream) => {
                    let daemon = Arc::clone(&daemon);
                    tokio::spawn(async move {
                        let served = ipc::serve_one(stream, |request| async move {
                            daemon.handle(request)
                        })
                        .await;
                        if let Err(failure) = served {
                            tracing::debug!(error = %failure, "a CLI connection failed");
                        }
                    });
                }
                Err(failure) => {
                    tracing::warn!(error = %failure, "can't accept a CLI connection");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            },
        }
    }
}

/// Runs `oxidrived` with this process's arguments.
pub fn main() -> ExitCode {
    // Before any key is loaded: no core dumps, no swap (DR-118).
    oxisoft_drive_harden::apply();
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(error) => {
            let _ = error.print();
            return ExitCode::from(if error.use_stderr() { 2 } else { 0 });
        }
    };
    let ring = Ring::default();
    let filter = match tracing_subscriber::EnvFilter::try_new(&args.log_level) {
        Ok(filter) => filter,
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "error: --log-level: {error}");
            return ExitCode::from(2);
        }
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(Tee::new(ring.clone()))
        .try_init();
    oxisoft_drive_harden::log_applied();
    let paths = match Paths::from_env(args.config) {
        Ok(paths) => paths,
        Err(message) => {
            tracing::error!("{message}");
            return ExitCode::from(2);
        }
    };
    let daemon = match Daemon::load(&paths.config, ring) {
        Ok(daemon) => Arc::new(daemon),
        Err(error) => {
            tracing::error!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!("can't start the runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async {
        let listener = match Listener::bind(&paths.socket) {
            Ok(listener) => listener,
            Err(error) => {
                tracing::error!("{error}");
                return ExitCode::FAILURE;
            }
        };
        tracing::info!(
            config = %paths.config.display(),
            socket = %paths.socket.display(),
            "oxidrived started"
        );
        serve(listener, daemon, wait_for_stop()).await;
        tracing::info!("oxidrived stopped");
        ExitCode::SUCCESS
    })
}

/// Waits for SIGTERM or SIGINT.
#[cfg(unix)]
async fn wait_for_stop() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut terminate), Ok(mut interrupt)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        tracing::error!("can't listen for signals; stopping");
        return;
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    tracing::info!("stopping");
}

/// Waits for Ctrl-C (Windows has no Unix signals).
#[cfg(not(unix))]
async fn wait_for_stop() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("stopping");
}

#[cfg(test)]
mod tests {
    use oxisoft_drive_proto::CollectionId;

    use super::*;
    use crate::config::{Folder, Server};
    #[cfg(unix)]
    use crate::socket;

    fn daemon_with(dir: &Path, config: &Config) -> Daemon {
        let path = dir.join("client.toml");
        config.save(&path).unwrap();
        Daemon::load(&path, Ring::with_capacity(10)).unwrap()
    }

    fn signed_in(folders: &[&str]) -> Config {
        Config {
            server: Some(Server {
                origin: "https://drive.example.org".to_owned(),
                pin: None,
            }),
            folders: folders
                .iter()
                .zip(1u8..)
                .map(|(path, n)| Folder {
                    path: PathBuf::from(path),
                    collection: CollectionId::from_bytes([n; 16]),
                })
                .collect(),
        }
    }

    fn message(response: Response) -> String {
        match response {
            Response::Error { message } | Response::Done { message } => message,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[cfg(unix)]
    const A: &str = "/a";
    #[cfg(unix)]
    const B: &str = "/b";
    #[cfg(windows)]
    const A: &str = r"C:\a";
    #[cfg(windows)]
    const B: &str = r"C:\b";

    #[test]
    fn status_reports_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon_with(dir.path(), &signed_in(&[A]));
        let Response::Status(status) = daemon.handle(Request::Status) else {
            panic!("no status");
        };
        assert_eq!(status.server.as_deref(), Some("https://drive.example.org"));
        assert!(!status.connected);
        assert_eq!(status.folders.len(), 1);
        assert_eq!(status.folders[0].path, PathBuf::from(A));
        assert_eq!(status.folders[0].collection, "01".repeat(16));
        assert_eq!(status.folders[0].state, FolderState::Idle);
        let fresh = Daemon::load(&dir.path().join("none.toml"), Ring::default()).unwrap();
        assert_eq!(
            fresh.handle(Request::Status),
            Response::Status(Status::default())
        );
    }

    #[test]
    fn folder_remove_saves_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon_with(dir.path(), &signed_in(&[A, B]));
        let done = daemon.handle(Request::FolderRemove { path: A.into() });
        assert!(matches!(done, Response::Done { .. }), "{done:?}");
        let saved = Config::load(&dir.path().join("client.toml")).unwrap();
        let mut expected = signed_in(&[A, B]);
        expected.folders.remove(0);
        assert_eq!(saved, expected);
        assert_eq!(*daemon.config(), expected);
        let again = message(daemon.handle(Request::FolderRemove { path: A.into() }));
        assert!(again.contains("not a synced folder"), "{again}");
    }

    #[test]
    fn a_failed_save_keeps_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = daemon_with(dir.path(), &signed_in(&[A]));
        daemon.config_path = dir.path().join("missing").join("deeper").join("x.toml");
        std::fs::write(dir.path().join("missing"), b"a file, not a dir").unwrap();
        let failed = message(daemon.handle(Request::FolderRemove { path: A.into() }));
        assert!(failed.contains("can't save"), "{failed}");
        assert_eq!(daemon.config().folders.len(), 1);
    }

    #[test]
    fn requests_check_their_preconditions() {
        let dir = tempfile::tempdir().unwrap();
        let fresh = Daemon::load(&dir.path().join("none.toml"), Ring::default()).unwrap();
        let add = Request::FolderAdd {
            path: A.into(),
            name: None,
        };
        assert!(message(fresh.handle(add.clone())).contains("sign up or pair"));
        assert!(
            message(fresh.handle(Request::Approve { code: "x".into() }))
                .contains("isn't signed in")
        );
        let sync_all = Request::Sync {
            folder: None,
            allow_mass_delete: false,
        };
        assert!(message(fresh.handle(sync_all.clone())).contains("no folders"));
        let signup = Request::Signup {
            origin: "https://x".into(),
            invite: "i".into(),
            pin: None,
        };
        assert_eq!(message(fresh.handle(signup.clone())), NOT_YET);

        let daemon = daemon_with(dir.path(), &signed_in(&[A]));
        assert!(message(daemon.handle(add)).contains("already synced"));
        assert!(message(daemon.handle(signup)).contains("already signed in"));
        let pair = Request::Pair {
            origin: "https://x".into(),
            pin: None,
        };
        assert!(message(daemon.handle(pair)).contains("already signed in"));
        let sync_other = Request::Sync {
            folder: Some(B.into()),
            allow_mass_delete: false,
        };
        assert!(message(daemon.handle(sync_other)).contains("not a synced folder"));
        assert_eq!(message(daemon.handle(sync_all)), NOT_YET);
        let new_folder = Request::FolderAdd {
            path: B.into(),
            name: None,
        };
        assert_eq!(message(daemon.handle(new_folder)), NOT_YET);
    }

    #[test]
    fn logs_come_from_the_ring() {
        let dir = tempfile::tempdir().unwrap();
        let ring = Ring::with_capacity(10);
        for n in 0..4 {
            ring.push(format!("l{n}"));
        }
        let daemon = Daemon::load(&dir.path().join("none.toml"), ring).unwrap();
        assert_eq!(
            daemon.handle(Request::Logs { lines: 2 }),
            Response::Logs {
                lines: vec!["l2".into(), "l3".into()]
            }
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serves_the_cli_until_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Arc::new(daemon_with(dir.path(), &signed_in(&[A, B])));
        let socket_path = dir.path().join("run").join("daemon.sock");
        let listener = Listener::bind(&socket_path).unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(listener, Arc::clone(&daemon), async move {
            let _ = stop_rx.await;
        }));
        for request in [Request::Status, Request::FolderRemove { path: A.into() }] {
            let stream = socket::connect(&socket_path).await.unwrap();
            let response = ipc::exchange(stream, &request).await.unwrap();
            assert!(!matches!(response, Response::Error { .. }), "{response:?}");
        }
        assert_eq!(daemon.config().folders.len(), 1);
        stop_tx.send(()).unwrap();
        server.await.unwrap();
        assert!(!socket_path.exists(), "the socket outlived the daemon");
    }
}
