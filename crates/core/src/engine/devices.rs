//! The engine's device list pass (DR-137, `docs/device-list.md` part 1): fetch the account's
//! signed device list, verify it against the account key and the list this device remembers
//! ([`verify_devices`]), persist a changed list, and rebuild the trusted device map from it.
//!
//! A refused list (rollback, forged, foreign, a revoked device trusted again, a missing or
//! forged certificate) is a hard error: the remembered list and the trusted map stay as they
//! were, and [`Engine::sync_once`] refuses to run with [`EngineError::DeviceList`] until a
//! later pass accepts a list. Nothing falls back silently.
//!
//! Revoked devices keep their verifying key, used only to verify the commits of the chain
//! (a fresh device must still read what a revoked device wrote before its revoke). They are
//! never trusted for attestations or inbox items. Binding a revoke to a chain position is
//! part 2 of the design (DR-143).

use std::borrow::Cow;
use std::collections::BTreeMap;

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::sign::VerifyingKey;
use oxisoft_drive_proto::{AccountId, DeviceId};

use super::Engine;
use crate::devices::{DevicesInput, VerifiedDevices, verify_devices};
use crate::error::EngineError;
use crate::traits::{Clock, DevicesApi, FileSystem, IndexStore, IndexTxn};

/// The account whose device list the engine follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountTrust {
    /// The account.
    pub account: AccountId,
    /// The account's verifying key: the only key that can sign its device list.
    pub key: VerifyingKey,
}

/// What one device list pass found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DevicesReport {
    /// The version of the accepted list.
    pub version: u64,
    /// Whether the list differed from the remembered one (it was persisted).
    pub changed: bool,
    /// Trusted devices in the list.
    pub trusted: usize,
    /// Revoked devices whose key is known.
    pub revoked: usize,
}

impl<F, S, I, C, R> Engine<F, S, I, C, R>
where
    F: FileSystem,
    S: DevicesApi,
    I: IndexStore,
    C: Clock,
    R: CryptoRng + Send,
{
    /// One device list pass; run it before [`Engine::sync_once`] (and on the daemon's poll).
    ///
    /// # Errors
    ///
    /// [`EngineError::NoAccountKey`] without [`super::EngineConfig::account`], server and
    /// index failures, and [`EngineError::DeviceList`] when the served list is refused (then
    /// `sync_once` refuses too until a pass accepts a list).
    pub async fn devices_pass(&mut self) -> Result<DevicesReport, EngineError> {
        let Some(account) = self.config.account.clone() else {
            return Err(EngineError::NoAccountKey);
        };
        let fetched = self.server.devices().await?;
        let verified = match verify_devices(DevicesInput {
            account: account.account,
            account_key: &account.key,
            fetched: &fetched,
            remembered: self.state.devices.as_ref(),
        }) {
            Ok(verified) => verified,
            Err(error) => {
                self.refused = Some(error.clone());
                return Err(EngineError::DeviceList(error));
            }
        };
        if self.state.devices.as_ref() != Some(&verified.remember) {
            self.commit_index(IndexTxn {
                devices: Some(Box::new(verified.remember.clone())),
                ..IndexTxn::default()
            })
            .await?;
        }
        let report = DevicesReport {
            version: verified.list.version,
            changed: verified.changed,
            trusted: verified.trusted.len(),
            revoked: verified.revoked.len(),
        };
        self.adopt(verified);
        Ok(report)
    }
}

impl<F, S, I, C, R> Engine<F, S, I, C, R> {
    /// Builds the trusted map from the list this device remembers, on open: a restart keeps
    /// following the list it accepted last instead of the static starting map. A remembered
    /// list that no longer verifies (a damaged index) refuses syncing like a refused pass.
    pub(super) fn adopt_remembered(&mut self) {
        let (Some(account), Some(remembered)) = (&self.config.account, &self.state.devices) else {
            return;
        };
        match verify_devices(DevicesInput {
            account: account.account,
            account_key: &account.key,
            fetched: remembered,
            remembered: Some(remembered),
        }) {
            Ok(verified) => self.adopt(verified),
            Err(error) => self.refused = Some(error),
        }
    }

    fn adopt(&mut self, verified: VerifiedDevices) {
        self.config.trusted = verified.trusted;
        self.revoked = verified.revoked;
        self.refused = None;
    }

    /// Revoked devices whose key is known (from the accepted device list).
    #[must_use]
    pub const fn revoked(&self) -> &BTreeMap<DeviceId, VerifyingKey> {
        &self.revoked
    }
}

/// The keys that verify commits of the chain: trusted devices and revoked ones (whose earlier
/// commits stay valid). A trusted entry wins over a revoked one of the same ID. A free function
/// over the two fields, so callers can borrow it next to `&mut self.remote`.
pub(super) fn chain_keys<'a>(
    trusted: &'a BTreeMap<DeviceId, VerifyingKey>,
    revoked: &BTreeMap<DeviceId, VerifyingKey>,
) -> Cow<'a, BTreeMap<DeviceId, VerifyingKey>> {
    if revoked.keys().all(|device| trusted.contains_key(device)) {
        return Cow::Borrowed(trusted);
    }
    let mut keys = revoked.clone();
    keys.extend(trusted.iter().map(|(device, key)| (*device, key.clone())));
    Cow::Owned(keys)
}
