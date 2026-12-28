//! Applying a remote wipe on the revoked device (DR-124, docs/device-revoke.md, "What the
//! target erases").
//!
//! [`apply_wipe`] is the one decision path the daemon, the mobile bridge and the tests share:
//! it verifies what the server answered ([`WipeAnswer`]) against the PINNED account key and
//! this device's own ID, and only then erases through a [`Wiper`]. A server, or anyone between
//! it and the device, can never make a device erase itself or stop syncing without the
//! account's signature: anything that does not verify changes nothing.
//!
//! Order on a verified wipe: the decision is recorded first ([`Wiper::begin`], it needs no
//! key), then keys, index, cache, files. Keys go first so an interrupted wipe still leaves the
//! rest unreadable; the record lets [`resume_wipe`] finish the job on the next start, when the
//! device no longer has the identity key to ask the server again. Every step must be
//! idempotent.

use std::future::Future;

use oxisoft_drive_crypto::sign::VerifyingKey;
use oxisoft_drive_proto::api::WipeAnswer;
use oxisoft_drive_proto::{AccountId, DEVICE_FORMAT, DeviceId, DeviceList, DeviceWipe, ProtoError};

/// Why a wipe answer was not acted on, or a step failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WipeError {
    /// The wipe or the device list does not verify against the account key: ignored.
    #[error("wipe answer doesn't verify: {0}")]
    Rejected(#[from] ProtoError),
    /// A valid wipe or list, but for another device or account: ignored.
    #[error("wipe answer is not for this device")]
    NotForThisDevice,
    /// A step of the [`Wiper`] failed; the recorded wipe resumes with [`resume_wipe`].
    #[error("wipe step failed: {0}")]
    Step(String),
}

/// What a verified wipe erases besides keys, index and cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WipeScope {
    /// Also delete the synced files.
    pub erase_files: bool,
}

/// What [`apply_wipe`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipeOutcome {
    /// A verified wipe: everything in scope is erased.
    Wiped(WipeScope),
    /// Revoked without a wipe (a retired device): stop syncing, keep keys and files. Carries
    /// the version of the verified list that revokes this device.
    Removed {
        /// The revoking list's version.
        list_version: u64,
    },
}

/// Erases a device's local state. Each step must be idempotent: a crash between steps runs
/// them again through [`resume_wipe`].
pub trait Wiper: Send + Sync {
    /// Records that a wipe with `scope` is under way, durably, before anything is erased.
    fn begin(&self, scope: WipeScope) -> impl Future<Output = Result<(), String>> + Send;
    /// The recorded wipe, if one is under way.
    fn pending(&self) -> impl Future<Output = Result<Option<WipeScope>, String>> + Send;
    /// Device identity (OS keystore), every account and collection key, the inbox key.
    fn erase_keys(&self) -> impl Future<Output = Result<(), String>> + Send;
    /// The local index of every synced folder.
    fn erase_index(&self) -> impl Future<Output = Result<(), String>> + Send;
    /// The chunk cache and thumbnails.
    fn erase_cache(&self) -> impl Future<Output = Result<(), String>> + Send;
    /// The synced files (desktop: the sync folders; mobile: the app sandbox).
    fn erase_files(&self) -> impl Future<Output = Result<(), String>> + Send;
    /// Whether the synced files live in the app's own sandbox (mobile): then they always
    /// go, whatever `erase_files` says, since the sandbox goes with the app's data.
    fn files_in_sandbox(&self) -> bool;
    /// Clears the record of [`Self::begin`]: the wipe is complete.
    fn finish(&self) -> impl Future<Output = Result<(), String>> + Send;
}

/// Verifies `answer` and acts on it: a verified wipe erases through `wiper`; a verified
/// revoking list returns [`WipeOutcome::Removed`] and touches nothing.
///
/// `account_key` must be the account's pinned signing key, never one taken from the server.
///
/// # Errors
///
/// [`WipeError::Rejected`] or [`WipeError::NotForThisDevice`] before anything is erased;
/// [`WipeError::Step`] if erasing failed part way (finish with [`resume_wipe`]).
pub async fn apply_wipe<W: Wiper>(
    answer: &WipeAnswer,
    me: DeviceId,
    account: AccountId,
    account_key: &VerifyingKey,
    wiper: &W,
) -> Result<WipeOutcome, WipeError> {
    match answer {
        WipeAnswer::Wipe(order) => {
            let wipe = DeviceWipe::verify(
                &order.wipe,
                account,
                account_key,
                &order.issuer,
                &order.list,
            )?;
            if wipe.target != me {
                return Err(WipeError::NotForThisDevice);
            }
            let scope = WipeScope {
                erase_files: wipe.erase_files || wiper.files_in_sandbox(),
            };
            wiper.begin(scope).await.map_err(WipeError::Step)?;
            erase(scope, wiper).await?;
            Ok(WipeOutcome::Wiped(scope))
        }
        WipeAnswer::Revoked(list) => {
            let list = list.verify(account_key)?;
            check_revokes(&list, me, account)?;
            Ok(WipeOutcome::Removed {
                list_version: list.version,
            })
        }
    }
}

/// Finishes a wipe that [`apply_wipe`] recorded but did not complete (crash, failed step).
/// Returns the scope it finished, or `None` when no wipe was under way.
///
/// # Errors
///
/// [`WipeError::Step`] if a step failed again; the record stays for the next attempt.
pub async fn resume_wipe<W: Wiper>(wiper: &W) -> Result<Option<WipeScope>, WipeError> {
    let Some(scope) = wiper.pending().await.map_err(WipeError::Step)? else {
        return Ok(None);
    };
    erase(scope, wiper).await?;
    Ok(Some(scope))
}

async fn erase<W: Wiper>(scope: WipeScope, wiper: &W) -> Result<(), WipeError> {
    wiper.erase_keys().await.map_err(WipeError::Step)?;
    wiper.erase_index().await.map_err(WipeError::Step)?;
    wiper.erase_cache().await.map_err(WipeError::Step)?;
    if scope.erase_files {
        wiper.erase_files().await.map_err(WipeError::Step)?;
    }
    wiper.finish().await.map_err(WipeError::Step)
}

fn check_revokes(list: &DeviceList, me: DeviceId, account: AccountId) -> Result<(), WipeError> {
    if list.format != DEVICE_FORMAT {
        return Err(ProtoError::UnsupportedFormat(list.format).into());
    }
    if list.account != account || !list.revoked.contains(&me) {
        return Err(WipeError::NotForThisDevice);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
