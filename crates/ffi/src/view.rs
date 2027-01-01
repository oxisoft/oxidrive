//! Plain data shown by front ends: no key material anywhere in this module.

use serde::{Deserialize, Serialize};

/// A server to talk to: its origin and, for a self-signed certificate, its pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// `https://host[:port]`.
    pub origin: String,
    /// SHA-256 of the server certificate, 64 hex digits; `None` trusts the system roots.
    pub pin: Option<String>,
}

/// Where this device stands with its account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountState {
    /// No account on this device yet.
    SignedOut,
    /// A pairing code was shown and waits for approval.
    Pairing,
    /// Signed in, keys closed (app lock, or the keychain not open yet).
    Locked,
    /// Signed in and unlocked.
    Unlocked,
}

/// Which limit a [`Usage`] percentage comes from (storage warning, app architecture §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageSource {
    /// The account's quota.
    Quota,
    /// The server's disk.
    Disk,
}

/// Storage use: the higher of quota and server disk, and which one it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Percent used, 0..=100.
    pub percent: u8,
    /// Which limit the percentage comes from.
    pub source: UsageSource,
}

/// A synced folder's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderState {
    /// Up to date.
    Idle,
    /// A pass runs now.
    Syncing,
    /// Paused by the user or by a full server.
    Paused,
    /// The last pass failed; it is retried.
    Error,
}

/// One synced folder (desktop) or kept-offline branch (mobile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderView {
    /// The account path of the branch.
    pub path: String,
    /// Its state.
    pub state: FolderState,
    /// Conflicts waiting for the user.
    pub conflicts: u32,
    /// The last finished pass, Unix seconds.
    pub last_sync: Option<i64>,
}

/// The whole picture for the main screen and `oxidrive status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Where this device stands.
    pub account: AccountState,
    /// The server, once signed in.
    pub server: Option<Server>,
    /// Whether the server's event connection is up.
    pub online: bool,
    /// Storage use, once known.
    pub usage: Option<Usage>,
    /// The synced folders.
    pub folders: Vec<FolderView>,
}

/// What an [`Entry`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// A folder.
    Folder,
    /// A file.
    File,
}

/// One entry of a listing, from the decrypted metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The name inside its folder.
    pub name: String,
    /// Folder or file.
    pub kind: EntryKind,
    /// Size in bytes (files; 0 for folders).
    pub size: u64,
    /// Last change, Unix seconds.
    pub modified: i64,
    /// Kept offline on this device (itself or through a pinned folder above it).
    pub offline: bool,
}

/// Photo backup progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupStatus {
    /// Whether backup is turned on.
    pub enabled: bool,
    /// Photos and videos still waiting to go up.
    pub waiting: u32,
    /// Uploaded into the inbox, not yet moved into the library by an unlocked device.
    pub in_inbox: u32,
    /// The last upload, Unix seconds.
    pub last_upload: Option<i64>,
}

/// One device of the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceView {
    /// Its ID, hex.
    pub id: String,
    /// Its name in the device list.
    pub name: String,
    /// This device.
    pub this_device: bool,
    /// Last seen by the server, Unix seconds.
    pub last_seen: Option<i64>,
    /// Revoked: the server refuses it.
    pub revoked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<T>(value: &T) -> String
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        let json = serde_json::to_string(value).unwrap_or_default();
        let back: Option<T> = serde_json::from_str(&json).ok();
        assert_eq!(back.as_ref(), Some(value), "{json}");
        json
    }

    #[test]
    fn status_round_trips() {
        let status = Status {
            account: AccountState::Unlocked,
            server: Some(Server {
                origin: "https://drive.example".to_owned(),
                pin: None,
            }),
            online: true,
            usage: Some(Usage {
                percent: 81,
                source: UsageSource::Disk,
            }),
            folders: vec![FolderView {
                path: "/Documents".to_owned(),
                state: FolderState::Syncing,
                conflicts: 1,
                last_sync: Some(1_798_761_600),
            }],
        };
        let json = round_trip(&status);
        assert!(json.contains(r#""account":"unlocked""#));
        assert!(json.contains(r#""source":"disk""#));
        for state in [
            AccountState::SignedOut,
            AccountState::Pairing,
            AccountState::Locked,
        ] {
            round_trip(&state);
        }
        for state in [FolderState::Idle, FolderState::Paused, FolderState::Error] {
            round_trip(&state);
        }
        round_trip(&UsageSource::Quota);
    }

    #[test]
    fn listing_backup_and_devices_round_trip() {
        let json = round_trip(&Entry {
            name: "a.txt".to_owned(),
            kind: EntryKind::File,
            size: 3,
            modified: 1,
            offline: false,
        });
        assert!(json.contains(r#""kind":"file""#));
        round_trip(&EntryKind::Folder);
        round_trip(&BackupStatus {
            enabled: true,
            waiting: 12,
            in_inbox: 3,
            last_upload: None,
        });
        round_trip(&DeviceView {
            id: "00ff".to_owned(),
            name: "phone".to_owned(),
            this_device: false,
            last_seen: Some(5),
            revoked: true,
        });
    }
}
