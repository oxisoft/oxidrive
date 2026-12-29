//! The account-signed device list on the client (DR-137, `docs/device-list.md` part 1).
//!
//! The server serves the device list, so it could serve an old one in which a revoked device is
//! still trusted, or one it made up. [`verify_devices`] therefore trusts only a list that
//! verifies with the account signing key, that may replace the list this device remembers
//! ([`DeviceList::check_update`]), and whose devices have certificates that verify too. Any
//! refusal is a hard error: the caller keeps its remembered list and stops the sync pass, it
//! never falls back silently.

use std::collections::BTreeMap;

use oxisoft_drive_crypto::sign::VerifyingKey;
use oxisoft_drive_proto::api::Devices;
use oxisoft_drive_proto::{
    AccountId, CertificateHash, DeviceCertificate, DeviceId, DeviceList, ProtoError, Signed,
};

/// What [`verify_devices`] works on.
#[derive(Debug, Clone, Copy)]
pub struct DevicesInput<'a> {
    /// The account.
    pub account: AccountId,
    /// The account's verifying key: the only key that can sign a device list.
    pub account_key: &'a VerifyingKey,
    /// The list and certificates the server serves now.
    pub fetched: &'a Devices,
    /// The newest list this device accepted before, with its certificates (`None` on the very
    /// first pass).
    pub remembered: Option<&'a Devices>,
}

/// A device list that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDevices {
    /// The list.
    pub list: DeviceList,
    /// What to remember: the accepted signed list plus the certificate of every device it
    /// names (trusted and revoked), fetched or kept from the remembered set.
    pub remember: Devices,
    /// Devices whose commits are trusted: listed and not revoked.
    pub trusted: BTreeMap<DeviceId, VerifyingKey>,
    /// Revoked devices whose key is known. Their commits from before the revoke must still
    /// verify on a fresh device, so their keys are kept, never trusted for new commits.
    pub revoked: BTreeMap<DeviceId, VerifyingKey>,
    /// Whether the list differs from the remembered one (then it must be persisted).
    pub changed: bool,
}

/// Why a served device list was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceListError {
    /// The served list doesn't verify, is for another account, or may not replace the
    /// remembered one (rollback, same version with other contents, revoked device trusted
    /// again).
    #[error("device list refused: {0}")]
    List(ProtoError),
    /// The remembered list no longer verifies: the local index is damaged.
    #[error("remembered device list is invalid: {0}")]
    Remembered(ProtoError),
    /// A trusted device has no certificate matching the hash the list names.
    #[error("no certificate for trusted device {0:?}")]
    MissingCertificate(DeviceId),
    /// A certificate the list relies on doesn't verify or names another device.
    #[error("certificate of device {device:?} refused: {error}")]
    Certificate {
        /// The device.
        device: DeviceId,
        /// Why.
        error: ProtoError,
    },
}

/// Verifies a served device list against the account key and the remembered list, and builds
/// the trusted and revoked key maps from it.
///
/// # Errors
///
/// [`DeviceListError`] for any refusal; nothing is to be persisted then.
pub fn verify_devices(input: DevicesInput<'_>) -> Result<VerifiedDevices, DeviceListError> {
    let list = verify_list(&input, &input.fetched.list).map_err(DeviceListError::List)?;
    let previous = input
        .remembered
        .map(|remembered| verify_list(&input, &remembered.list))
        .transpose()
        .map_err(DeviceListError::Remembered)?;
    let changed = match (input.remembered, &previous) {
        (Some(remembered), Some(_)) if remembered.list == input.fetched.list => false,
        (_, previous) => {
            list.check_update(previous.as_ref())
                .map_err(DeviceListError::List)?;
            true
        }
    };

    let mut certificates = Vec::new();
    let mut trusted = BTreeMap::new();
    for entry in &list.devices {
        if list.revoked.contains(&entry.device) {
            continue;
        }
        let signed = by_hash(input.fetched, entry.certificate)
            .or_else(|| input.remembered.and_then(|r| by_hash(r, entry.certificate)))
            .ok_or(DeviceListError::MissingCertificate(entry.device))?;
        let certificate = verify_certificate(&input, signed, entry.device)?;
        trusted.insert(entry.device, certificate.verifying_key);
        certificates.push(signed.clone());
    }
    let mut revoked = BTreeMap::new();
    for &device in &list.revoked {
        let known = [Some(input.fetched), input.remembered]
            .into_iter()
            .flatten()
            .flat_map(|devices| &devices.certificates)
            .find_map(|signed| {
                DeviceCertificate::verify(signed, input.account, input.account_key)
                    .ok()
                    .filter(|certificate| certificate.device == device)
                    .map(|certificate| (signed, certificate))
            });
        if let Some((signed, certificate)) = known {
            revoked.insert(device, certificate.verifying_key);
            certificates.push(signed.clone());
        }
    }

    Ok(VerifiedDevices {
        list,
        remember: Devices {
            list: input.fetched.list.clone(),
            certificates,
        },
        trusted,
        revoked,
        changed,
    })
}

fn verify_list(
    input: &DevicesInput<'_>,
    signed: &Signed<DeviceList>,
) -> Result<DeviceList, ProtoError> {
    let list = signed.verify(input.account_key)?;
    list.check_update(None)?;
    if list.account != input.account {
        return Err(ProtoError::Inconsistent("device list account"));
    }
    Ok(list)
}

fn by_hash(devices: &Devices, hash: CertificateHash) -> Option<&Signed<DeviceCertificate>> {
    devices
        .certificates
        .iter()
        .find(|signed| CertificateHash(signed.hash()) == hash)
}

fn verify_certificate(
    input: &DevicesInput<'_>,
    signed: &Signed<DeviceCertificate>,
    device: DeviceId,
) -> Result<DeviceCertificate, DeviceListError> {
    let certificate = DeviceCertificate::verify(signed, input.account, input.account_key)
        .map_err(|error| DeviceListError::Certificate { device, error })?;
    if certificate.device != device {
        return Err(DeviceListError::Certificate {
            device,
            error: ProtoError::Inconsistent("certificate device"),
        });
    }
    Ok(certificate)
}

#[cfg(test)]
mod tests;
