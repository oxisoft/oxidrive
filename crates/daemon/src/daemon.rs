//! `oxidrived`: owns the config and this device's secrets, answers the CLI over the local
//! socket and stops cleanly on SIGTERM / SIGINT (docs/client.md). Account setup (signup,
//! pair, approve) and adding folders (create or join a collection) run here, and every
//! synced folder runs on its own task ([`crate::running`]): opened once the server answers,
//! then kept in sync by the scheduler.

use std::collections::HashMap;
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};

use clap::Parser;
use oxisoft_drive_client::http::{Api, Trust};
use oxisoft_drive_ffi::device::decode_pairing_code;
use oxisoft_drive_ffi::{Device, DriveError, backup, tree};
use oxisoft_drive_proto::CollectionId;
use tokio::sync::mpsc;

use crate::account::{self, Collection};
use crate::backups::FileBackupStore;
use crate::config::{Config, ConfigError, Folder, Paths, Server};
use crate::feeds::{self, Fed};
use crate::folder::FolderPass;
use crate::ipc::{self, FolderStatus, Request, Response, Status};
use crate::logs::{RING_LINES, Ring, Tee};
use crate::pins::FilePinStore;
use crate::running::FolderTask;
use crate::schedule::{self, Trigger};
use crate::secrets::{self, FileStore, KeyringStore, MemoryStore, OsRng, SecretError, SecretStore};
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

/// The keystore file of a headless device, in the data directory (docs/client.md).
pub const KEYSTORE_FILE: &str = "keystore";
/// How long one wait for a pairing approval asks the server to hold the request.
const PAIR_WAIT_S: u64 = 25;

/// Where this device's secrets live (docs/client.md, "Device keystore").
pub enum Secrets {
    /// A sealed keystore file (headless): one record, whatever the server.
    File(Arc<FileStore>),
    /// The OS keyring, one entry per server origin.
    Keyring(Arc<keyring_core::CredentialStore>),
    /// No store could be opened; account requests report why.
    Unavailable(String),
    /// In memory only, gone when the daemon stops (tests).
    Memory(Arc<MemoryStore>),
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::File(_) => "Secrets::File",
            Self::Keyring(_) => "Secrets::Keyring",
            Self::Unavailable(_) => "Secrets::Unavailable",
            Self::Memory(_) => "Secrets::Memory",
        })
    }
}

impl Secrets {
    /// The keystore file sealed with the key file named by `OXIDRIVE_KEYSTORE_KEY_FILE`
    /// when it is set, else the OS keyring.
    #[must_use]
    pub fn from_env(paths: &Paths) -> Self {
        let key_file = std::env::var_os(secrets::KEY_FILE_VAR).filter(|file| !file.is_empty());
        let opened = match key_file {
            Some(key_file) => {
                FileStore::with_key_file(paths.data.join(KEYSTORE_FILE), Path::new(&key_file))
                    .map(|store| Self::File(Arc::new(store)))
            }
            None => secrets::os_keyring().map(Self::Keyring),
        };
        opened.unwrap_or_else(|failure| {
            tracing::warn!(error = %failure, "no secret store: signup and pairing will fail");
            Self::Unavailable(failure.to_string())
        })
    }

    /// The store for the server at `origin`.
    fn store(&self, origin: &str) -> Result<Arc<dyn SecretStore>, SecretError> {
        match self {
            Self::File(store) => Ok(Arc::clone(store) as Arc<dyn SecretStore>),
            Self::Memory(store) => Ok(Arc::clone(store) as Arc<dyn SecretStore>),
            Self::Keyring(keyring) => Ok(Arc::new(KeyringStore::new(keyring, origin)?)),
            Self::Unavailable(why) => Err(SecretError::Store(why.clone())),
        }
    }
}

/// The daemon's state, shared by every connection.
#[derive(Debug)]
pub struct Daemon {
    paths: Paths,
    config: Mutex<Config>,
    /// The task of every started folder, by path.
    running: Mutex<HashMap<PathBuf, FolderTask>>,
    logs: Ring,
    secrets: Secrets,
    /// Whether a `pair` is waiting for its approval.
    pairing: Mutex<bool>,
    /// Held while an offline pin changes, so two changes can't lose one another.
    pin_lock: Mutex<()>,
    /// Held while a backup record changes, for the same reason.
    backup_lock: Mutex<()>,
    /// The folders' event sockets that are connected now.
    links: feeds::Links,
}

impl Daemon {
    /// Reads the config at `paths.config` (a missing file is a fresh device). Folders
    /// start syncing with [`Daemon::start_folders`].
    ///
    /// # Errors
    ///
    /// The config file's [`ConfigError`].
    pub fn load(paths: Paths, logs: Ring, secrets: Secrets) -> Result<Self, ConfigError> {
        let config = Config::load(&paths.config)?;
        Ok(Self {
            paths,
            config: Mutex::new(config),
            running: Mutex::new(HashMap::new()),
            logs,
            secrets,
            pairing: Mutex::new(false),
            pin_lock: Mutex::new(()),
            backup_lock: Mutex::new(()),
            links: feeds::Links::default(),
        })
    }

    fn config(&self) -> std::sync::MutexGuard<'_, Config> {
        self.config.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn pairing(&self) -> std::sync::MutexGuard<'_, bool> {
        self.pairing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn running(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, FolderTask>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts the task of every configured folder (on a signed-in device).
    pub fn start_folders(self: &Arc<Self>) {
        let folders = {
            let config = self.config();
            if config.server.is_none() {
                return;
            }
            config.folders.clone()
        };
        for folder in folders {
            self.start_folder(folder);
        }
    }

    /// Starts `folder`'s task: it opens the folder's engine (retrying while that fails) and
    /// then keeps the folder in sync.
    fn start_folder(self: &Arc<Self>, folder: Folder) {
        let daemon = Arc::clone(self);
        let path = folder.path.clone();
        let open = move |triggers| {
            let daemon = Arc::clone(&daemon);
            let folder = folder.clone();
            async move { daemon.open_pass(&folder, &triggers).await }
        };
        let task = FolderTask::spawn(open, schedule::std_jitter());
        tracing::info!(folder = %path.display(), "folder started");
        if let Some(old) = self.running().insert(path, task) {
            old.signal_stop();
        }
    }

    /// Opens the engine of `folder` on this signed-in device, woken by its watcher and the
    /// event socket through `triggers`.
    async fn open_pass(
        &self,
        folder: &Folder,
        triggers: &mpsc::Sender<Trigger>,
    ) -> Result<Fed<FolderPass>, String> {
        let server = {
            let config = self.config();
            config.server.clone()
        };
        let server = server.ok_or_else(|| "this device isn't signed in".to_owned())?;
        let trust = server.pin.map_or(Trust::System, Trust::PinnedKey);
        let api = Api::new(&server.origin, trust)
            .map_err(|failure| format!("can't reach {}: {failure}", server.origin))?;
        let store = self
            .secrets
            .store(api.origin())
            .map_err(|failure| failure.to_string())?;
        let keys = account::open_folder(&api, &*store, folder.collection)
            .await
            .map_err(|failure| format!("can't open the collection: {failure}"))?;
        let session = Arc::clone(&keys.session);
        let pass = crate::folder::open_pass(
            &self.paths,
            &folder.path,
            folder.collection,
            keys,
            &device_name(),
        )
        .await
        .map_err(|failure| failure.to_string())?;
        let feeds = feeds::start(
            &folder.path,
            folder.collection,
            session,
            triggers,
            &self.links,
        );
        Ok(Fed::new(pass, feeds))
    }

    /// Stops every folder's task, giving running passes their grace to finish.
    pub async fn stop_folders(&self) {
        let tasks: Vec<FolderTask> = self.running().drain().map(|(_, task)| task).collect();
        for task in &tasks {
            task.signal_stop();
        }
        for task in tasks {
            task.join().await;
        }
    }

    /// Asks `folder` (or every folder) for a pass.
    fn sync(&self, folder: Option<&Path>, allow_mass_delete: bool) -> Response {
        let paths: Vec<PathBuf> = {
            let config = self.config();
            if let Some(folder) = folder
                && config.folder(folder).is_none()
            {
                return error(format!("{} is not a synced folder", folder.display()));
            }
            if config.folders.is_empty() {
                return error("no folders to sync: add one with `oxidrive folder add <path>`");
            }
            config
                .folders
                .iter()
                .map(|f| f.path.clone())
                .filter(|path| folder.is_none_or(|wanted| wanted == path))
                .collect()
        };
        let running = self.running();
        let mut started = 0usize;
        for path in &paths {
            if running
                .get(path)
                .is_some_and(|task| task.trigger(Trigger::Manual { allow_mass_delete }))
            {
                started += 1;
            }
        }
        if started == 0 {
            return error("the folder isn't running: is this device signed in?");
        }
        Response::Done {
            message: format!(
                "sync started for {started} folder{}",
                if started == 1 { "" } else { "s" }
            ),
        }
    }

    /// Answers one request.
    pub async fn handle(self: &Arc<Self>, request: Request) -> Response {
        match request {
            Request::Status => Response::Status(self.status()),
            Request::Logs { lines } => Response::Logs {
                lines: self.logs.last(lines.min(RING_LINES)),
            },
            Request::FolderRemove { path } => self.remove_folder(&path),
            Request::Sync {
                folder,
                allow_mass_delete,
            } => self.sync(folder.as_deref(), allow_mass_delete),
            Request::FolderAdd { path, name } => self.add_folder(path, name).await,
            Request::Approve { .. } if self.config().server.is_none() => {
                error("this device isn't signed in: only a signed-in device can approve")
            }
            Request::Signup { .. } | Request::Pair { .. } if self.config().server.is_some() => {
                error("this device is already signed in")
            }
            Request::Signup {
                origin,
                invite,
                pin,
            } => self.signup(&origin, &invite, pin.as_deref()).await,
            Request::Pair { origin, pin } => self.pair(&origin, pin.as_deref()).await,
            Request::Approve { code, name } => self.approve(&code, name).await,
            Request::List { folder, path } => match self.listing(&folder) {
                Ok((collection, state)) => {
                    list_entries(&self.pin_store(), collection, &state, &path)
                }
                Err(response) => response,
            },
            Request::Pin { folder, path, keep } => match self.listing(&folder) {
                Ok((collection, state)) => {
                    // One pin change at a time: each loads, changes and saves the whole record.
                    let _one = self.pin_lock.lock().unwrap_or_else(PoisonError::into_inner);
                    pin_entry(&self.pin_store(), collection, &state, &path, keep)
                }
                Err(response) => response,
            },
            Request::Download {
                folder,
                path,
                local,
            } => self.download(&folder, &path, local).await,
            Request::Upload {
                folder,
                local,
                path,
            } => self.upload(&folder, local, &path).await,
            Request::Backup { folder, enabled } => self.backup(&folder, enabled),
        }
    }

    /// Answers [`Request::Backup`] from this device's backup record of the folder's
    /// collection; with `enabled`, turns backup on or off first. Needs no pass: the record
    /// is the device's own, not the server's.
    fn backup(&self, folder: &Path, enabled: Option<bool>) -> Response {
        let Some(collection) = self.config().folder(folder).map(|synced| synced.collection) else {
            return error(format!("{} is not a synced folder", folder.display()));
        };
        let store = FileBackupStore::for_paths(&self.paths);
        let answer = match enabled {
            None => backup::load_ledger(&store, collection).map(|ledger| ledger.status(0)),
            Some(on) => {
                // One change at a time: each loads, changes and saves the whole record.
                let _one = self
                    .backup_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                backup::update_ledger(&store, collection, |ledger| {
                    ledger.set_enabled(on);
                    ledger.status(0)
                })
            }
        };
        match answer {
            Ok(status) => Response::Backup { status },
            Err(failure) => error(failure.to_string()),
        }
    }

    /// Answers [`Request::Upload`]: resolves the parent folder of `path` in the folder's
    /// key-free listing, then lets the folder's task import the file between two passes.
    /// Answers never repeat a path.
    async fn upload(&self, folder: &Path, local: PathBuf, path: &str) -> Response {
        if !local.is_absolute() {
            return error("the local file must be an absolute path");
        }
        let state = match self.listing(folder) {
            Ok((_, state)) => state,
            Err(response) => return response,
        };
        let Ok(path) = tree::parse_account_path(path) else {
            return error("not a valid path for a new file in the collection");
        };
        let (Some(parent), Some(name)) = (path.parent(), path.name().cloned()) else {
            return error("not a valid path for a new file in the collection");
        };
        let parent = match tree::resolve(&state, &parent) {
            Ok(parent) => parent,
            Err(DriveError::NotFound) => {
                return error("not found: no folder at that path in the collection");
            }
            Err(failure) => return error(failure.to_string()),
        };
        let import = {
            let running = self.running();
            let Some(task) = running.get(folder) else {
                return error("the folder stopped before the file was added");
            };
            task.import(parent, name, local)
        };
        match import.await {
            Ok(bytes) => Response::Done {
                message: format!("added ({bytes} bytes)"),
            },
            Err(message) => error(message),
        }
    }

    /// Answers [`Request::Download`]: resolves `path` in the folder's key-free listing, then
    /// lets the folder's task export the file between two passes. Answers never repeat the
    /// path.
    async fn download(&self, folder: &Path, path: &str, local: PathBuf) -> Response {
        if !local.is_absolute() {
            return error("the local file must be an absolute path");
        }
        let state = match self.listing(folder) {
            Ok((_, state)) => state,
            Err(response) => return response,
        };
        let node =
            match tree::parse_account_path(path).and_then(|path| tree::resolve(&state, &path)) {
                Ok(Some(node)) => node,
                Ok(None) | Err(DriveError::NotFound) => {
                    return error("not found: no file at that path in the collection");
                }
                Err(failure) => return error(failure.to_string()),
            };
        let export = {
            let running = self.running();
            let Some(task) = running.get(folder) else {
                return error("the folder stopped before the file was saved");
            };
            task.export(node, local)
        };
        match export.await {
            Ok(bytes) => Response::Done {
                message: format!("saved ({bytes} bytes)"),
            },
            Err(message) => error(message),
        }
    }

    /// Where this device keeps its offline pins.
    fn pin_store(&self) -> FilePinStore {
        FilePinStore::for_paths(&self.paths)
    }

    /// The collection of the synced folder `folder` and its key-free listing as of the last
    /// pass.
    fn listing(
        &self,
        folder: &Path,
    ) -> Result<(CollectionId, Arc<oxisoft_drive_core::RemoteState>), Response> {
        let collection = {
            let config = self.config();
            let Some(synced) = config.folder(folder) else {
                return Err(error(format!(
                    "{} is not a synced folder",
                    folder.display()
                )));
            };
            synced.collection
        };
        let listing = self
            .running()
            .get(folder)
            .and_then(|task| task.view().listing);
        listing.map(|state| (collection, state)).ok_or_else(|| {
            error(
                "the folder hasn't synced yet: try again after its first sync (`oxidrive status`)",
            )
        })
    }

    /// The bridge's [`Device`] over this device's secrets for the server at `origin`.
    fn device(
        &self,
        origin: &str,
        server: Option<oxisoft_drive_ffi::Server>,
    ) -> Result<BridgeDevice, String> {
        let store = self
            .secrets
            .store(origin)
            .map_err(|failure| failure.to_string())?;
        let rng: fn() -> OsRng = secrets::os_rng;
        Ok(Device::new(store, server, device_name(), rng))
    }

    async fn signup(&self, origin: &str, invite: &str, pin: Option<&str>) -> Response {
        let (api, server) = match connect(origin, pin) {
            Ok(connected) => connected,
            Err(message) => return error(message),
        };
        let device = match self.device(api.origin(), None) {
            Ok(device) => device,
            Err(message) => return error(message),
        };
        let phrase = match device
            .sign_up(bridge_server(&server), invite.to_owned())
            .await
        {
            Ok(phrase) => phrase,
            Err(failure) => return error(format!("signup failed: {failure}")),
        };
        if let Err(response) = self.signed_in(server) {
            return response;
        }
        let words = phrase.reveal();
        Response::Done {
            message: format!(
                "Signed up on {}.\n\nYour recovery key, shown once. Write the 24 words down and keep them offline:\n\n  {}\n",
                api.origin(),
                words.as_str()
            ),
        }
    }

    async fn pair(self: &Arc<Self>, origin: &str, pin: Option<&str>) -> Response {
        let (api, server) = match connect(origin, pin) {
            Ok(connected) => connected,
            Err(message) => return error(message),
        };
        let device = match self.device(api.origin(), None) {
            Ok(device) => device,
            Err(message) => return error(message),
        };
        {
            let mut pairing = self.pairing();
            if *pairing {
                return error("a pairing is already waiting for its approval");
            }
            *pairing = true;
        }
        match device.pair_request(bridge_server(&server)).await {
            Ok(code) => {
                self.wait_for_approval(device, server);
                Response::PairCode { code }
            }
            Err(failure) => {
                *self.pairing() = false;
                error(format!("pairing failed: {failure}"))
            }
        }
    }

    /// Waits on its own task until the pending pairing of `device` is approved (then this
    /// device is signed in), expires or fails.
    fn wait_for_approval(self: &Arc<Self>, device: BridgeDevice, server: Server) {
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match device.pair_finish_within(PAIR_WAIT_S).await {
                    Ok(true) => {
                        let _ = daemon.signed_in(server);
                        break;
                    }
                    Ok(false) => {}
                    Err(failure) => {
                        tracing::warn!(error = %failure, "pairing ended without an approval");
                        break;
                    }
                }
            }
            *daemon.pairing() = false;
        });
    }

    async fn approve(&self, code: &str, name: Option<String>) -> Response {
        if decode_pairing_code(code).is_none() {
            return error(
                "that isn't a pairing code: copy it exactly as `oxidrive pair` printed it",
            );
        }
        let Some(server) = self.config().server.clone() else {
            return error("this device isn't signed in: only a signed-in device can approve");
        };
        let device = match self.device(&server.origin, Some(bridge_server(&server))) {
            Ok(device) => device,
            Err(message) => return error(message),
        };
        let approved = match device.unlock() {
            Ok(()) => device.approve(code.to_owned(), name).await,
            Err(failure) => Err(failure),
        };
        match approved {
            Ok(()) => Response::Done {
                message: "approved: the new device is joining the account".to_owned(),
            },
            Err(failure) => error(format!("approval failed: {failure}")),
        }
    }

    /// Remembers `server` as this device's server.
    fn signed_in(&self, server: Server) -> Result<(), Response> {
        let mut config = self.config();
        let mut changed = config.clone();
        let origin = server.origin.clone();
        changed.server = Some(server);
        if let Err(save) = changed.save(&self.paths.config) {
            tracing::error!(error = %save, "signed in, but can't save the config");
            return Err(error(format!(
                "signed in, but can't save the config: {save}"
            )));
        }
        *config = changed;
        tracing::info!(server = %origin, "signed in");
        Ok(())
    }

    fn status(&self) -> Status {
        let config = self.config();
        let running = self.running();
        Status {
            server: config.server.as_ref().map(|server| server.origin.clone()),
            connected: self.links.any(),
            folders: config
                .folders
                .iter()
                .map(|folder| {
                    let view = running
                        .get(&folder.path)
                        .map_or_else(Default::default, FolderTask::view);
                    FolderStatus {
                        path: folder.path.clone(),
                        collection: crate::config::encode_hex(folder.collection.as_bytes()),
                        state: view.state,
                        last_sync: view.last_sync,
                        confirmed: view.confirmed,
                    }
                })
                .collect(),
        }
    }

    /// Joins the collection named `name`, or creates one named after the folder,
    /// remembers the folder and starts its task.
    async fn add_folder(self: &Arc<Self>, path: PathBuf, name: Option<String>) -> Response {
        let server = {
            let config = self.config();
            let Some(server) = config.server.clone() else {
                return error("sign up or pair this device first");
            };
            if config.folder(&path).is_some() {
                return error(format!("{} is already synced", path.display()));
            }
            server
        };
        if !path.is_dir() {
            return error(format!("{} isn't a folder on this device", path.display()));
        }
        let wanted = match name.as_deref() {
            Some(name) => Collection::Join(name),
            None => match path.file_name().and_then(|own| own.to_str()) {
                Some(own) => Collection::Create(own),
                None => {
                    return error(format!(
                        "{} has no name to give its collection: pass --name",
                        path.display()
                    ));
                }
            },
        };
        let trust = server.pin.map_or(Trust::System, Trust::PinnedKey);
        let api = match Api::new(&server.origin, trust) {
            Ok(api) => api,
            Err(failure) => return error(format!("can't reach {}: {failure}", server.origin)),
        };
        let store = match self.secrets.store(api.origin()) {
            Ok(store) => store,
            Err(failure) => return error(failure.to_string()),
        };
        let collection =
            match account::folder_collection(&mut secrets::os_rng(), &api, &*store, wanted).await {
                Ok(collection) => collection,
                Err(failure) => return error(format!("can't add {}: {failure}", path.display())),
            };
        let mut config = self.config();
        if config.folder(&path).is_some() {
            return error(format!("{} is already synced", path.display()));
        }
        let mut changed = config.clone();
        let folder = Folder {
            path: path.clone(),
            collection,
        };
        changed.folders.push(folder.clone());
        if let Err(save) = changed.save(&self.paths.config) {
            tracing::error!(error = %save, "can't save the config");
            return error(format!("can't save the config: {save}"));
        }
        *config = changed;
        drop(config);
        tracing::info!(folder = %path.display(), "folder added");
        self.start_folder(folder);
        let how = match wanted {
            Collection::Join(name) => format!("joined the collection {name:?}"),
            Collection::Create(name) => format!("created the collection {name:?}"),
        };
        Response::Done {
            message: format!("{how} for {}", path.display()),
        }
    }

    fn remove_folder(&self, path: &Path) -> Response {
        let mut config = self.config();
        let Some(index) = config.folders.iter().position(|folder| folder.path == path) else {
            return error(format!("{} is not a synced folder", path.display()));
        };
        let mut changed = config.clone();
        changed.folders.remove(index);
        if let Err(save) = changed.save(&self.paths.config) {
            tracing::error!(error = %save, "can't save the config");
            return error(format!("can't save the config: {save}"));
        }
        *config = changed;
        if let Some(task) = self.running().remove(path) {
            task.signal_stop();
        }
        tracing::info!(folder = %path.display(), "folder removed");
        Response::Done {
            message: format!("stopped syncing {}; its files stay", path.display()),
        }
    }
}

/// The bridge device the daemon drives its account requests through (DR-125).
type BridgeDevice = Device<fn() -> OsRng>;

/// `server` as the bridge names it: the pin in hex.
fn bridge_server(server: &Server) -> oxisoft_drive_ffi::Server {
    oxisoft_drive_ffi::Server {
        origin: server.origin.clone(),
        pin: server.pin.map(|pin| crate::config::encode_hex(&pin)),
    }
}

/// The API of the server at `origin`, and the config entry that remembers it.
fn connect(origin: &str, pin: Option<&str>) -> Result<(Api, Server), String> {
    let trust = match pin {
        Some(pin) => Trust::pinned_from_hex(pin)?,
        None => Trust::System,
    };
    let api =
        Api::new(origin, trust).map_err(|failure| format!("can't reach {origin}: {failure}"))?;
    let pin = match trust {
        Trust::PinnedKey(pin) => Some(pin),
        Trust::System => None,
    };
    let server = Server {
        origin: api.origin().to_owned(),
        pin,
    };
    Ok((api, server))
}

/// This machine's name, for its certificate.
fn device_name() -> String {
    ["HOSTNAME", "COMPUTERNAME"]
        .iter()
        .filter_map(|var| std::env::var(var).ok())
        .chain(std::fs::read_to_string("/etc/hostname").ok())
        .map(|name| name.trim().to_owned())
        .find(|name| !name.is_empty())
        .unwrap_or_else(|| "oxidrive device".to_owned())
}

fn error(message: impl Into<String>) -> Response {
    Response::Error {
        message: message.into(),
    }
}

/// Answers [`Request::List`] from `state` and the stored pins of `collection`. The answer
/// never repeats the path: an unknown path, a file and a deleted folder all read the same.
fn list_entries(
    store: &FilePinStore,
    collection: CollectionId,
    state: &oxisoft_drive_core::RemoteState,
    path: &str,
) -> Response {
    let listed =
        tree::load_pins(store, collection, state).and_then(|pins| tree::list(state, path, &pins));
    match listed {
        Ok(entries) => Response::Entries { entries },
        Err(DriveError::NotFound) => error("not found: no folder at that path in the collection"),
        Err(failure) => error(failure.to_string()),
    }
}

/// Answers [`Request::Pin`]: changes the stored pins of `collection` and says whether the
/// entry is kept offline now (an unpinned entry below a pinned folder still is).
fn pin_entry(
    store: &FilePinStore,
    collection: CollectionId,
    state: &oxisoft_drive_core::RemoteState,
    path: &str,
    keep: bool,
) -> Response {
    let changed = tree::pin_offline_stored(store, collection, state, path, keep).and_then(|pins| {
        let node = tree::resolve(state, &tree::parse_account_path(path)?)?;
        Ok(node.map_or_else(|| pins.everything(), |node| pins.is_offline(state, node)))
    });
    match changed {
        Ok(true) if keep => Response::Done {
            message: "kept offline on this device".to_owned(),
        },
        Ok(true) => Response::Done {
            message: "unpinned, but still kept offline through a pin above it".to_owned(),
        },
        Ok(false) => Response::Done {
            message: "no longer kept offline on this device".to_owned(),
        },
        Err(DriveError::NotFound) => error("not found: nothing at that path in the collection"),
        Err(failure) => error(failure.to_string()),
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
                            daemon.handle(request).await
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
    let secrets = Secrets::from_env(&paths);
    let socket = paths.socket.clone();
    let daemon = match Daemon::load(paths.clone(), ring, secrets) {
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
        let listener = match Listener::bind(&socket) {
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
        daemon.start_folders();
        serve(listener, Arc::clone(&daemon), wait_for_stop()).await;
        daemon.stop_folders().await;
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
    use crate::ipc::FolderState;
    #[cfg(unix)]
    use crate::socket;

    fn memory() -> Secrets {
        Secrets::Memory(Arc::new(MemoryStore::new()))
    }

    fn paths_at(config: PathBuf) -> Paths {
        let dir = config.parent().unwrap().to_owned();
        Paths {
            config,
            data: dir.join("data"),
            socket: dir.join("daemon.sock"),
        }
    }

    fn daemon_with(dir: &Path, config: &Config) -> Arc<Daemon> {
        let path = dir.join("client.toml");
        config.save(&path).unwrap();
        Arc::new(Daemon::load(paths_at(path), Ring::with_capacity(10), memory()).unwrap())
    }

    fn fresh(dir: &Path) -> Arc<Daemon> {
        Arc::new(Daemon::load(paths_at(dir.join("none.toml")), Ring::default(), memory()).unwrap())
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

    #[tokio::test]
    async fn status_reports_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon_with(dir.path(), &signed_in(&[A]));
        let Response::Status(status) = daemon.handle(Request::Status).await else {
            panic!("no status");
        };
        assert_eq!(status.server.as_deref(), Some("https://drive.example.org"));
        assert!(!status.connected);
        assert_eq!(status.folders.len(), 1);
        assert_eq!(status.folders[0].path, PathBuf::from(A));
        assert_eq!(status.folders[0].collection, "01".repeat(16));
        assert_eq!(status.folders[0].state, FolderState::Idle);
        let fresh = fresh(dir.path());
        assert_eq!(
            fresh.handle(Request::Status).await,
            Response::Status(Status::default())
        );
    }

    #[tokio::test]
    async fn list_and_pin_need_a_synced_folder_that_has_synced() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon_with(dir.path(), &signed_in(&[A]));
        for request in [
            Request::List {
                folder: B.into(),
                path: "/".into(),
            },
            Request::Pin {
                folder: B.into(),
                path: "/".into(),
                keep: true,
            },
        ] {
            let text = message(daemon.handle(request).await);
            assert!(text.ends_with("is not a synced folder"), "{text}");
        }
        // Configured but not running (no pass yet): no listing to answer from.
        for request in [
            Request::List {
                folder: A.into(),
                path: "/".into(),
            },
            Request::Pin {
                folder: A.into(),
                path: "/".into(),
                keep: true,
            },
        ] {
            let text = message(daemon.handle(request).await);
            assert!(text.starts_with("the folder hasn't synced yet"), "{text}");
        }
        assert!(!dir.path().join("data").exists(), "nothing stored");
    }

    #[tokio::test]
    async fn backup_status_and_switch_live_in_the_device_record() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon_with(dir.path(), &signed_in(&[A]));
        let backup = |folder: &str, enabled| {
            daemon.handle(Request::Backup {
                folder: folder.into(),
                enabled,
            })
        };
        let text = message(backup(B, Some(true)).await);
        assert!(text.ends_with("is not a synced folder"), "{text}");
        assert!(!dir.path().join("data").exists(), "nothing stored");
        // A configured folder answers before its first pass; nothing stored until a change.
        let off = oxisoft_drive_ffi::BackupStatus {
            enabled: false,
            waiting: 0,
            in_inbox: 0,
            last_upload: None,
        };
        assert_eq!(backup(A, None).await, Response::Backup { status: off });
        assert!(
            !dir.path().join("data").exists(),
            "a status read stores nothing"
        );
        let on = oxisoft_drive_ffi::BackupStatus {
            enabled: true,
            ..off
        };
        assert_eq!(backup(A, Some(true)).await, Response::Backup { status: on });
        assert_eq!(backup(A, None).await, Response::Backup { status: on });
        let collection = daemon.config().folder(Path::new(A)).unwrap().collection;
        let file = crate::backups::backup_file(&dir.path().join("data"), collection);
        assert_eq!(std::fs::read(&file).unwrap(), vec![1, 1, 0]);
        assert_eq!(
            backup(A, Some(false)).await,
            Response::Backup { status: off }
        );
        // A damaged record is refused without a path, and a change keeps it as it was.
        std::fs::write(&file, [7]).unwrap();
        for enabled in [None, Some(true)] {
            assert_eq!(
                message(backup(A, enabled).await),
                "local file error: the backup record is damaged"
            );
        }
        assert_eq!(std::fs::read(&file).unwrap(), vec![7]);
    }

    #[tokio::test]
    async fn folder_remove_saves_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon_with(dir.path(), &signed_in(&[A, B]));
        let done = daemon
            .handle(Request::FolderRemove { path: A.into() })
            .await;
        assert!(matches!(done, Response::Done { .. }), "{done:?}");
        let saved = Config::load(&dir.path().join("client.toml")).unwrap();
        let mut expected = signed_in(&[A, B]);
        expected.folders.remove(0);
        assert_eq!(saved, expected);
        assert_eq!(*daemon.config(), expected);
        let again = message(
            daemon
                .handle(Request::FolderRemove { path: A.into() })
                .await,
        );
        assert!(again.contains("not a synced folder"), "{again}");
    }

    #[tokio::test]
    async fn a_failed_save_keeps_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = daemon_with(dir.path(), &signed_in(&[A]));
        Arc::get_mut(&mut daemon).unwrap().paths.config =
            dir.path().join("missing").join("deeper").join("x.toml");
        std::fs::write(dir.path().join("missing"), b"a file, not a dir").unwrap();
        let failed = message(
            daemon
                .handle(Request::FolderRemove { path: A.into() })
                .await,
        );
        assert!(failed.contains("can't save"), "{failed}");
        assert_eq!(daemon.config().folders.len(), 1);
    }

    #[tokio::test]
    async fn requests_check_their_preconditions() {
        let dir = tempfile::tempdir().unwrap();
        let fresh = fresh(dir.path());
        let add = Request::FolderAdd {
            path: A.into(),
            name: None,
        };
        assert!(message(fresh.handle(add.clone()).await).contains("sign up or pair"));
        assert!(
            message(
                fresh
                    .handle(Request::Approve {
                        code: "x".into(),
                        name: None,
                    })
                    .await
            )
            .contains("isn't signed in")
        );
        let sync_all = Request::Sync {
            folder: None,
            allow_mass_delete: false,
        };
        assert!(message(fresh.handle(sync_all.clone()).await).contains("no folders"));
        let signup = Request::Signup {
            origin: "https://x".into(),
            invite: "i".into(),
            pin: None,
        };
        let refused = message(fresh.handle(signup.clone()).await);
        assert!(refused.starts_with("signup failed"), "{refused}");
        let bad_pin = Request::Pair {
            origin: "https://x".into(),
            pin: Some("12".into()),
        };
        assert!(message(fresh.handle(bad_pin).await).contains("isn't a SHA-256"));
        assert!(!*fresh.pairing(), "a refused pair left the flag set");
        let approve = Request::Approve {
            code: "zz".into(),
            name: None,
        };
        let daemon_a = daemon_with(dir.path(), &signed_in(&[A]));
        assert!(message(daemon_a.handle(approve).await).contains("isn't a pairing code"));

        let daemon = daemon_with(dir.path(), &signed_in(&[A]));
        assert!(message(daemon.handle(add).await).contains("already synced"));
        assert!(message(daemon.handle(signup).await).contains("already signed in"));
        let pair = Request::Pair {
            origin: "https://x".into(),
            pin: None,
        };
        assert!(message(daemon.handle(pair).await).contains("already signed in"));
        let sync_other = Request::Sync {
            folder: Some(B.into()),
            allow_mass_delete: false,
        };
        assert!(message(daemon.handle(sync_other).await).contains("not a synced folder"));
        // Configured but never started (the test doesn't start folders).
        assert!(message(daemon.handle(sync_all).await).contains("isn't running"));
        let new_folder = Request::FolderAdd {
            path: B.into(),
            name: None,
        };
        assert!(message(daemon.handle(new_folder).await).contains("isn't a folder"));
        let real = Request::FolderAdd {
            path: dir.path().to_owned(),
            name: None,
        };
        let refused = message(daemon.handle(real).await);
        assert!(refused.starts_with("can't add"), "{refused}");
        assert_eq!(daemon.config().folders.len(), 1);
    }

    #[tokio::test]
    async fn logs_come_from_the_ring() {
        let dir = tempfile::tempdir().unwrap();
        let ring = Ring::with_capacity(10);
        for n in 0..4 {
            ring.push(format!("l{n}"));
        }
        let daemon =
            Arc::new(Daemon::load(paths_at(dir.path().join("none.toml")), ring, memory()).unwrap());
        assert_eq!(
            daemon.handle(Request::Logs { lines: 2 }).await,
            Response::Logs {
                lines: vec!["l2".into(), "l3".into()]
            }
        );
    }

    /// The laptop's folder creates its collection; the phone's folder joins it by name.
    async fn folders_share_a_collection(
        laptop: &Arc<Daemon>,
        laptop_dir: &Path,
        phone: &Arc<Daemon>,
        phone_dir: &Path,
    ) {
        // A folder creates its collection; the phone's folder joins it by name.
        let docs = tempfile::tempdir().unwrap();
        let docs_path = docs.path().join("Docs");
        std::fs::create_dir(&docs_path).unwrap();
        let added = message(
            laptop
                .handle(Request::FolderAdd {
                    path: docs_path.clone(),
                    name: None,
                })
                .await,
        );
        assert!(
            added.starts_with("created the collection \"Docs\""),
            "{added}"
        );
        let phone_docs = tempfile::tempdir().unwrap();
        let joined = message(
            phone
                .handle(Request::FolderAdd {
                    path: phone_docs.path().to_owned(),
                    name: Some("Docs".into()),
                })
                .await,
        );
        assert!(joined.starts_with("joined the collection"), "{joined}");
        let laptop_saved = Config::load(&laptop_dir.join("none.toml")).unwrap();
        let phone_saved = Config::load(&phone_dir.join("none.toml")).unwrap();
        assert_eq!(laptop_saved.folders.len(), 1);
        assert_eq!(
            laptop_saved.folders[0].collection,
            phone_saved.folders[0].collection
        );
        assert_eq!(phone_saved.folders[0].path, phone_docs.path());

        // Both folders run: a file written on the laptop reaches the phone.
        std::fs::write(docs_path.join("note.txt"), b"hello from the laptop").unwrap();
        let synced = phone_docs.path().join("note.txt");
        for round in 0..300 {
            if std::fs::read(&synced).is_ok_and(|bytes| bytes == b"hello from the laptop") {
                break;
            }
            // Every 2 s: each pass signs in, and the server limits sign-ins.
            if round % 20 != 19 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
            for daemon in [laptop, phone] {
                let _ = daemon
                    .handle(Request::Sync {
                        folder: None,
                        allow_mass_delete: false,
                    })
                    .await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if !synced.exists() {
            let l = laptop.handle(Request::Status).await;
            let p = phone.handle(Request::Status).await;
            panic!("not synced: laptop {l:?} phone {p:?}");
        }
        assert_eq!(std::fs::read(&synced).unwrap(), b"hello from the laptop");
        // The file lands on disk before the phone's pass ends: wait for that pass to finish.
        let recorded = pass_recorded(phone, phone_docs.path(), "note.txt").await;
        if !recorded {
            let l = laptop.handle(Request::Status).await;
            let p = phone.handle(Request::Status).await;
            panic!("no sync recorded: laptop {l:?} phone {p:?}");
        }
        listing_and_pins_follow_the_synced_collection(phone, phone_docs.path(), phone_dir).await;
        put_adds_a_file_to_the_collection(phone, phone_docs.path()).await;

        // No `oxidrive sync` from here: the phone's watcher wakes its pass, the server's
        // event socket tells the laptop, and the file arrives on its own.
        std::fs::write(phone_docs.path().join("reply.txt"), b"hello from the phone").unwrap();
        let back = docs_path.join("reply.txt");
        for _ in 0..600 {
            if std::fs::read(&back).is_ok_and(|bytes| bytes == b"hello from the phone") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if !back.exists() {
            let l = laptop.handle(Request::Status).await;
            let p = phone.handle(Request::Status).await;
            panic!("not pushed back: laptop {l:?} phone {p:?}");
        }
        assert_eq!(std::fs::read(&back).unwrap(), b"hello from the phone");
        // Both folders' event sockets are up: `oxidrive status` says connected (DR-152).
        for daemon in [laptop, phone] {
            assert!(
                linked(daemon, true).await,
                "not connected: {:?}",
                daemon.status()
            );
        }
    }

    /// Whether `daemon`'s pass over `folder` has recorded a sync time and a listing that shows
    /// `name`, within 30 s. A sync time alone is not enough: an earlier pass (the event
    /// socket's catch-up after Connected) may have recorded one with a listing from before
    /// `name` arrived (DR-153, Windows CI).
    async fn pass_recorded(daemon: &Arc<Daemon>, folder: &Path, name: &str) -> bool {
        for _ in 0..300 {
            let Response::Status(status) = daemon.handle(Request::Status).await else {
                panic!("no status");
            };
            let listed = matches!(
                daemon.handle(Request::List {
                    folder: folder.to_owned(),
                    path: "/".to_owned(),
                }).await,
                Response::Entries { entries } if entries.iter().any(|entry| entry.name == name)
            );
            if status.folders[0].last_sync.is_some() && listed {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    }

    /// Whether `daemon`'s status reports the event socket as `connected` within 30 s.
    async fn linked(daemon: &Arc<Daemon>, connected: bool) -> bool {
        for _ in 0..300 {
            let Response::Status(status) = daemon.handle(Request::Status).await else {
                panic!("no status");
            };
            if status.connected == connected {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    }

    /// `ls`, `pin` and `get` over a folder that has synced `note.txt` from the server.
    async fn listing_and_pins_follow_the_synced_collection(
        daemon: &Arc<Daemon>,
        folder: &Path,
        dir: &Path,
    ) {
        let list = |path: &str| {
            daemon.handle(Request::List {
                folder: folder.to_owned(),
                path: path.to_owned(),
            })
        };
        let pin = |path: &str, keep| {
            daemon.handle(Request::Pin {
                folder: folder.to_owned(),
                path: path.to_owned(),
                keep,
            })
        };
        let Response::Entries { entries } = list("/").await else {
            panic!("no listing");
        };
        let note = entries
            .iter()
            .find(|entry| entry.name == "note.txt")
            .unwrap_or_else(|| panic!("note.txt not listed: {entries:?}"));
        assert_eq!(note.kind, oxisoft_drive_ffi::EntryKind::File);
        assert_eq!(note.size, 21);
        assert!(!note.offline);
        // A file is not a folder to list; the error does not repeat the path.
        let not_found = message(list("/note.txt").await);
        assert!(!not_found.contains("note"), "{not_found}");

        assert_eq!(
            message(pin("/note.txt", true).await),
            "kept offline on this device"
        );
        let Response::Entries { entries } = list("").await else {
            panic!("no listing");
        };
        assert!(
            entries
                .iter()
                .any(|entry| entry.name == "note.txt" && entry.offline)
        );
        let collection = daemon.config().folder(folder).unwrap().collection;
        assert!(crate::pins::pins_file(&dir.join("data"), collection).exists());
        // The whole-collection pin covers the file; unpinning the file leaves it offline.
        assert_eq!(message(pin("/", true).await), "kept offline on this device");
        assert_eq!(
            message(pin("/note.txt", false).await),
            "unpinned, but still kept offline through a pin above it"
        );
        assert_eq!(
            message(pin("/", false).await),
            "no longer kept offline on this device"
        );
        let missing = message(pin("/nope.txt", true).await);
        assert_eq!(missing, "not found: nothing at that path in the collection");

        // `get` saves the file elsewhere, never replaces a file, and keeps no part file.
        let out = tempfile::tempdir().unwrap();
        let get = |path: &str, local: PathBuf| {
            daemon.handle(Request::Download {
                folder: folder.to_owned(),
                path: path.to_owned(),
                local,
            })
        };
        let copy = out.path().join("copy.txt");
        assert_eq!(
            message(get("/note.txt", copy.clone()).await),
            "saved (21 bytes)"
        );
        assert_eq!(std::fs::read(&copy).unwrap(), b"hello from the laptop");
        assert_eq!(
            message(get("/note.txt", copy.clone()).await),
            "the target already exists: choose a new file name"
        );
        assert_eq!(std::fs::read(&copy).unwrap(), b"hello from the laptop");
        for path in ["/", "/nope.txt"] {
            let other = out.path().join("other.txt");
            assert_eq!(
                message(get(path, other.clone()).await),
                "not found: no file at that path in the collection"
            );
            assert!(!other.exists());
        }
        assert_eq!(
            message(get("/note.txt", "relative.txt".into()).await),
            "the local file must be an absolute path"
        );
        let left: Vec<_> = std::fs::read_dir(out.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["copy.txt"], "no part file left");
        // The synced folder is untouched by the export.
        assert_eq!(
            std::fs::read(folder.join("note.txt")).unwrap(),
            b"hello from the laptop"
        );
    }

    /// `put` over a folder that syncs: the new file shows in the listing at once and reaches
    /// the synced folder by the pass the import asks for.
    async fn put_adds_a_file_to_the_collection(daemon: &Arc<Daemon>, folder: &Path) {
        // `put` adds a local file to the collection, never replaces an entry, and the synced
        // folder gets it by its next pass.
        let inbox = tempfile::tempdir().unwrap();
        let source = inbox.path().join("up.txt");
        std::fs::write(&source, b"added by put").unwrap();
        let put = |local: PathBuf, path: &str| {
            daemon.handle(Request::Upload {
                folder: folder.to_owned(),
                local,
                path: path.to_owned(),
            })
        };
        assert_eq!(
            message(put(source.clone(), "/up.txt").await),
            "added (12 bytes)"
        );
        assert_eq!(
            message(put(source.clone(), "/up.txt").await),
            "the collection already has an entry of that name: choose a new name"
        );
        assert_eq!(
            message(put(source.clone(), "/nope/up.txt").await),
            "not found: no folder at that path in the collection"
        );
        assert_eq!(
            message(put(source.clone(), "/note.txt/up.txt").await),
            "not found: no folder at that path in the collection"
        );
        for path in ["/", "//"] {
            assert_eq!(
                message(put(source.clone(), path).await),
                "not a valid path for a new file in the collection"
            );
        }
        assert_eq!(
            message(put("relative.txt".into(), "/r.txt").await),
            "the local file must be an absolute path"
        );
        assert_eq!(
            message(put(inbox.path().join("gone.txt"), "/gone.txt").await),
            "no local file at that path"
        );
        // The listing shows the new file at once: `get` round-trips it.
        let out = tempfile::tempdir().unwrap();
        let back = out.path().join("up-copy.txt");
        let get = daemon.handle(Request::Download {
            folder: folder.to_owned(),
            path: "/up.txt".to_owned(),
            local: back.clone(),
        });
        assert_eq!(message(get.await), "saved (12 bytes)");
        assert_eq!(std::fs::read(&back).unwrap(), b"added by put");
        // The import asked for a pass: the synced folder gets the file without a trigger.
        let synced = folder.join("up.txt");
        for _ in 0..200 {
            if synced.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(std::fs::read(&synced).unwrap(), b"added by put");
    }

    #[test]
    fn signup_pair_and_approve_against_a_real_server() {
        use oxisoft_drive_server::Settings;
        use oxisoft_drive_testkit::ServiceServer;
        use oxisoft_drive_testkit::http_server::{prepare, start, stop};

        let prepared = prepare(1, None, "");
        let invite = {
            let admin = ServiceServer::sqlite_at(
                &prepared.dir.path().join("data"),
                None,
                Settings::default(),
            )
            .unwrap();
            admin
                .run(admin.service().create_invite(24 * 60 * 60 * 1000, ""))
                .unwrap()
        };
        let laptop_dir = tempfile::tempdir().unwrap();
        let phone_dir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let server = start(&prepared).await;
            let laptop = fresh(laptop_dir.path());
            let phone = fresh(phone_dir.path());
            let origin = prepared.origin.clone();

            let signup = Request::Signup {
                origin: origin.clone(),
                invite,
                pin: None,
            };
            let done = message(laptop.handle(signup.clone()).await);
            assert!(done.contains("recovery key"), "{done}");
            let words = done.lines().last().unwrap().trim();
            assert_eq!(words.split(' ').count(), 24, "{done}");
            let saved = Config::load(&laptop_dir.path().join("none.toml")).unwrap();
            assert_eq!(
                saved.server.as_ref().map(|s| s.origin.as_str()),
                Some(origin.as_str())
            );
            assert!(message(laptop.handle(signup).await).contains("already signed in"));

            let pair = Request::Pair {
                origin: origin.clone(),
                pin: None,
            };
            let Response::PairCode { code } = phone.handle(pair.clone()).await else {
                panic!("no pairing code");
            };
            assert!(message(phone.handle(pair).await).contains("already waiting"));
            let approved = message(
                laptop
                    .handle(Request::Approve {
                        code,
                        name: Some("phone".into()),
                    })
                    .await,
            );
            assert!(approved.starts_with("approved"), "{approved}");

            // The phone's waiting task signs it in once it sees the approval.
            for _ in 0..200 {
                if phone.config().server.is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert_eq!(
                phone.config().server.as_ref().map(|s| s.origin.clone()),
                Some(origin.clone())
            );
            assert!(!*phone.pairing());
            let saved = Config::load(&phone_dir.path().join("none.toml")).unwrap();
            assert!(saved.server.is_some());

            folders_share_a_collection(&laptop, laptop_dir.path(), &phone, phone_dir.path()).await;
            // The server goes: the sockets drop and the status says offline again.
            stop(server).await;
            for daemon in [&laptop, &phone] {
                assert!(
                    linked(daemon, false).await,
                    "still connected: {:?}",
                    daemon.status()
                );
            }
            laptop.stop_folders().await;
            phone.stop_folders().await;
            assert!(!laptop.status().connected && !phone.status().connected);
        });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serves_the_cli_until_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon_with(dir.path(), &signed_in(&[A, B]));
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
