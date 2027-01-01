//! Why an operation failed, without names, paths or keys.

use serde::{Deserialize, Serialize};

/// Why a [`crate::Drive`] operation failed.
///
/// Serialisable so the daemon's IPC can carry it unchanged. No variant holds a file name, a
/// path or key material: front ends log errors, and logs stay free of all three. The
/// free-text variants carry a short reason written by our own code, never user data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "error", content = "reason", rename_all = "snake_case")]
pub enum DriveError {
    /// This device holds no account yet (sign up or pair first).
    #[error("this device is not signed in")]
    NotSignedIn,
    /// This device already holds an account.
    #[error("this device is already signed in")]
    AlreadySignedIn,
    /// No pairing is pending on this device.
    #[error("no pairing is pending")]
    NotPairing,
    /// The keys are locked: unlock first.
    #[error("locked")]
    Locked,
    /// The device keys could not be opened (hardware key refused, store damaged).
    #[error("the device keys could not be opened: {0}")]
    Keys(String),
    /// No such entry or device.
    #[error("not found")]
    NotFound,
    /// The operation would target this device itself (revoke or wipe yourself).
    #[error("this device cannot target itself")]
    SelfTarget,
    /// The account quota or the server disk is full; uploads stay queued.
    #[error("storage is full")]
    Full,
    /// The server refused (bad invite, unknown or expired code, revoked device).
    #[error("the server refused: {0}")]
    Refused(String),
    /// The server could not be reached or answered something unexpected.
    #[error("the server could not be reached: {0}")]
    Transport(String),
    /// A local file could not be read or written (the reason names no path).
    #[error("local file error: {0}")]
    Local(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_round_trip_over_ipc_json() {
        let all = [
            DriveError::NotSignedIn,
            DriveError::AlreadySignedIn,
            DriveError::NotPairing,
            DriveError::Locked,
            DriveError::Keys("hardware key refused".to_owned()),
            DriveError::NotFound,
            DriveError::SelfTarget,
            DriveError::Full,
            DriveError::Refused("invite already used".to_owned()),
            DriveError::Transport("timeout".to_owned()),
            DriveError::Local("permission denied".to_owned()),
        ];
        for error in all {
            let json = serde_json::to_string(&error).unwrap_or_default();
            let back: Result<DriveError, _> = serde_json::from_str(&json);
            assert_eq!(back.ok(), Some(error.clone()), "{json}");
            assert_ne!(error.to_string(), "");
        }
    }

    #[test]
    fn wire_form_is_tagged() {
        let json =
            serde_json::to_string(&DriveError::Refused("expired".to_owned())).unwrap_or_default();
        assert_eq!(json, r#"{"error":"refused","reason":"expired"}"#);
        let json = serde_json::to_string(&DriveError::Locked).unwrap_or_default();
        assert_eq!(json, r#"{"error":"locked"}"#);
    }
}
