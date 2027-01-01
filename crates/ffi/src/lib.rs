//! oxidrive bridge API (DR-125, design: docs/ffi.md).
//!
//! One high-level interface over the core for every front end: the mobile app calls it in
//! process through `flutter_rust_bridge`, the desktop app and the `oxidrive` CLI reach the same
//! operations through the daemon's IPC. The app pins this crate by release tag.
//!
//! **Secret boundary.** Nothing that crosses this API carries key material. Every value type
//! here is plain data (names, sizes, times, states) that may be shown, logged by the UI layer
//! or serialised over IPC. The one exception is the recovery phrase of a new account, which the
//! user must see once: it travels as [`RecoveryPhrase`], which is wiped on drop, is neither
//! `Clone` nor `Serialize`, prints redacted and is given out exactly once by consuming it.
//!
//! **Errors carry no names.** [`DriveError`] never holds a file name, a path or a key, because
//! front ends log errors and logs must stay free of both (app architecture §8).

pub mod account;
pub mod backup;
pub mod device;
mod error;
mod recovery;
pub mod secrets;
pub mod tree;
mod view;

pub use device::Device;
pub use error::DriveError;
pub use recovery::RecoveryPhrase;
pub use view::{
    AccountState, BackupStatus, DeviceView, Entry, EntryKind, FolderState, FolderView, Server,
    Status, Usage, UsageSource,
};

/// The operations every front end needs, in the words of the app architecture §3: sign in,
/// pair, unlock, list, pin offline, upload, download, backup status, devices, wipe.
///
/// Implemented next to the core (in process on mobile) and by the daemon; the IPC of the
/// desktop maps one request to one method. Remote paths are account paths inside the
/// encrypted tree (`/Photos/2027`), never server object names.
#[expect(
    async_fn_in_trait,
    reason = "implemented and called inside our own workspace and bridge; no Send bound is promised"
)]
pub trait Drive {
    /// The account, the server and every synced folder's state.
    ///
    /// # Errors
    ///
    /// [`DriveError`] if the state cannot be read.
    async fn status(&self) -> Result<Status, DriveError>;

    /// Creates an account on `server` from an invite. The phrase is shown once and never
    /// stored.
    ///
    /// # Errors
    ///
    /// [`DriveError::AlreadySignedIn`], [`DriveError::Refused`] (bad invite), or a transport
    /// error.
    async fn sign_up(&self, server: Server, invite: String) -> Result<RecoveryPhrase, DriveError>;

    /// Starts joining an existing account: the answer is the pairing code another device of
    /// the account approves (shown as a QR code).
    ///
    /// # Errors
    ///
    /// [`DriveError::AlreadySignedIn`] or a transport error.
    async fn pair_request(&self, server: Server) -> Result<String, DriveError>;

    /// Waits for the approval of the pending pairing and finishes it.
    ///
    /// # Errors
    ///
    /// [`DriveError::NotPairing`], [`DriveError::Refused`] (declined or expired), or a
    /// transport error.
    async fn pair_finish(&self) -> Result<(), DriveError>;

    /// Approves another device's pairing code; `name` is its name in the device list.
    ///
    /// # Errors
    ///
    /// [`DriveError::Locked`], [`DriveError::Refused`] (unknown code), or a transport error.
    async fn approve(&self, code: String, name: Option<String>) -> Result<(), DriveError>;

    /// Opens this device's keys (after the app lock or the OS keychain let the user in).
    ///
    /// # Errors
    ///
    /// [`DriveError::NotSignedIn`] or [`DriveError::Keys`].
    async fn unlock(&self) -> Result<(), DriveError>;

    /// Drops every key from memory; background work that needs them stops.
    ///
    /// # Errors
    ///
    /// Never today; the result keeps the door open for a store that must confirm.
    async fn lock(&self) -> Result<(), DriveError>;

    /// The entries directly inside `path`.
    ///
    /// # Errors
    ///
    /// [`DriveError::Locked`], [`DriveError::NotFound`], or a transport error.
    async fn list(&self, path: String) -> Result<Vec<Entry>, DriveError>;

    /// Keeps `path` (a file, or a folder with everything in it) offline on this device, or
    /// stops keeping it. The choice is per device.
    ///
    /// # Errors
    ///
    /// [`DriveError::Locked`] or [`DriveError::NotFound`].
    async fn pin_offline(&self, path: String, keep: bool) -> Result<(), DriveError>;

    /// Uploads the local file `local` to the account path `remote`.
    ///
    /// # Errors
    ///
    /// [`DriveError::Locked`], [`DriveError::Full`], or a transport error.
    async fn upload(&self, local: String, remote: String) -> Result<(), DriveError>;

    /// Downloads the account path `remote` into the local file `local`.
    ///
    /// # Errors
    ///
    /// [`DriveError::Locked`], [`DriveError::NotFound`], or a transport error.
    async fn download(&self, remote: String, local: String) -> Result<(), DriveError>;

    /// Photo backup: how many items wait, when the last one went up.
    ///
    /// # Errors
    ///
    /// [`DriveError`] if the state cannot be read.
    async fn backup_status(&self) -> Result<BackupStatus, DriveError>;

    /// The account's devices, this one included.
    ///
    /// # Errors
    ///
    /// [`DriveError::Locked`] or a transport error.
    async fn devices(&self) -> Result<Vec<DeviceView>, DriveError>;

    /// Revokes another device: the server refuses it from then on and the keys of the folders
    /// it could read are rotated. What it may still read of the past follows the account's
    /// revoke policy (DR-143, decided by the owner), not this API.
    ///
    /// # Errors
    ///
    /// [`DriveError::Locked`], [`DriveError::NotFound`], [`DriveError::SelfTarget`], or a
    /// transport error.
    async fn revoke(&self, device: String) -> Result<(), DriveError>;

    /// Sends a signed wipe command to another device and revokes it in the same action (app
    /// architecture §4: wipe always comes with revoke, the thief may keep it offline).
    ///
    /// # Errors
    ///
    /// As [`Drive::revoke`].
    async fn wipe(&self, device: String) -> Result<(), DriveError>;
}
