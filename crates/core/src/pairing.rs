//! Pairing a new device into an account (crypto design §5.2, server API §4.1), both sides.
//!
//! The new device asks the server for a pending pairing ([`pairing_request`]) and shows a
//! [`PairingCode`] ([`pairing_code`]) holding the pairing ID, a hash of its public keys and a
//! secret the server never sees. The approving device reads the code, fetches the pending
//! request and builds everything with [`approve`]: the new device's certificate, the next
//! account-signed list (`PUT /v1/devices`, sent first) and the approval (`POST
//! /v1/pairings/{id}/approve`) whose MAC proves it came from someone who saw the code. The new
//! device then checks the approval with [`accept_approval`] before it trusts any of it.
//!
//! Sans-I/O like the rest of the core: callers do the HTTP and keep the secrets. Nothing here
//! changes a wire format; every type is the existing proto one.

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::kem::{WrapContext, unwrap_with, wrap_to};
use oxisoft_drive_crypto::keys::{AccountKey, AccountSigningKey, DeviceIdentity};
use oxisoft_drive_crypto::pairing::PairingSecret;
use oxisoft_drive_crypto::sign::VerifyingKey;
use oxisoft_drive_proto::api::{PairingApproval, PairingCreated, PairingRequest, PutDevices};
use oxisoft_drive_proto::{
    AccountId, CertificateHash, DEVICE_FORMAT, DeviceCertificate, DeviceEntry, DeviceId,
    DeviceList, Envelope, EnvelopeKind, PairingCode, ProtoError, Signed, approval_mac_data,
    keys_hash,
};

/// Why a pairing step was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PairingError {
    /// The keys the server holds for the pairing are not the ones in the code: the server (or
    /// someone in between) swapped them.
    #[error("the pending pairing's keys don't match the code")]
    KeysMismatch,
    /// The device is already in the list (trusted or revoked).
    #[error("the device is already in the list")]
    AlreadyListed,
    /// The current list is for another account or in an unknown format.
    #[error("the device list is for another account or format")]
    WrongList,
    /// No account key was given to wrap.
    #[error("no account key to send")]
    NoAccountKey,
    /// The approval's MAC doesn't verify with this device's pairing secret: it was not made
    /// by a device that saw the code.
    #[error("the approval isn't from a device that saw the pairing code")]
    BadMac,
    /// The approval's certificate doesn't verify or is for other keys.
    #[error("the approval's certificate is not for this device: {0}")]
    Certificate(String),
    /// An envelope is not an account key for this device or doesn't open.
    #[error("an account key in the approval doesn't open")]
    Envelope,
    /// Sealing the device name failed.
    #[error("device certificate: {0}")]
    Proto(#[from] ProtoError),
    /// Wrapping a key failed.
    #[error("wrapping failed")]
    Wrap,
}

/// What the new device sends to `POST /v1/pairings`.
#[must_use]
pub fn pairing_request(device: &DeviceIdentity) -> PairingRequest {
    PairingRequest {
        verifying_key: device.verifying_key(),
        kem_key: device.kem_public_key(),
    }
}

/// The code the new device shows for the pairing the server created.
#[must_use]
pub fn pairing_code(
    server: &str,
    created: &PairingCreated,
    device: &DeviceIdentity,
    secret: &PairingSecret,
) -> PairingCode {
    PairingCode::new(
        server.to_owned(),
        created.pairing,
        keys_hash(&device.verifying_key(), &device.kem_public_key()),
        secret,
    )
}

/// What [`approve`] needs on the approving device.
#[derive(Debug)]
pub struct ApproveInput<'a> {
    /// The code read from the new device.
    pub code: &'a PairingCode,
    /// The pending request the server returned for `code.pairing`.
    pub request: &'a PairingRequest,
    /// The account.
    pub account: AccountId,
    /// The account signing key (unwrapped from its envelope).
    pub signing_key: &'a AccountSigningKey,
    /// Every account key epoch this device holds; each is wrapped to the new device. The
    /// newest one seals the device name.
    pub account_keys: &'a [AccountKey],
    /// The current list, as accepted by [`verify_devices`](crate::verify_devices).
    pub list: &'a DeviceList,
    /// The name the user gives the new device.
    pub device_name: &'a str,
    /// Now, milliseconds since the Unix epoch.
    pub now_ms: u64,
}

/// What the approving device sends, in this order.
#[derive(Debug, Clone)]
pub struct Approved {
    /// `PUT /v1/devices`: the next list with the new device.
    pub put: PutDevices,
    /// `POST /v1/pairings/{id}/approve`.
    pub approval: PairingApproval,
    /// The new device's ID.
    pub device: DeviceId,
}

/// Builds the next list and the approval for a pending pairing.
///
/// # Errors
///
/// [`PairingError::KeysMismatch`] when the server's request is not for the keys in the code,
/// [`PairingError::AlreadyListed`], [`PairingError::WrongList`],
/// [`PairingError::NoAccountKey`], or a sealing/wrapping failure.
pub fn approve<R: CryptoRng>(
    rng: &mut R,
    input: &ApproveInput<'_>,
) -> Result<Approved, PairingError> {
    let request = input.request;
    if keys_hash(&request.verifying_key, &request.kem_key) != input.code.keys_hash {
        return Err(PairingError::KeysMismatch);
    }
    let list = input.list;
    if list.account != input.account || list.format != DEVICE_FORMAT {
        return Err(PairingError::WrongList);
    }
    let newest = input
        .account_keys
        .iter()
        .max_by_key(|key| key.epoch())
        .ok_or(PairingError::NoAccountKey)?;
    let certificate = DeviceCertificate::new(
        input.account,
        (request.verifying_key.clone(), request.kem_key.clone()),
        input.device_name,
        &newest.meta(),
        rng,
        input.now_ms,
    )?;
    let device = certificate.device;
    if list.revoked.contains(&device) || list.devices.iter().any(|e| e.device == device) {
        return Err(PairingError::AlreadyListed);
    }
    let certificate = Signed::sign(input.signing_key.signing_key(), &certificate);
    let mut next = list.clone();
    next.version = list.version.saturating_add(1);
    next.devices.push(DeviceEntry {
        device,
        certificate: CertificateHash(certificate.hash()),
    });
    let next = Signed::sign(input.signing_key.signing_key(), &next);
    let mut envelopes = Vec::with_capacity(input.account_keys.len());
    for key in input.account_keys {
        let mut envelope = Envelope {
            kind: EnvelopeKind::AccountKeyToDevice,
            epoch: key.epoch(),
            device: Some(device),
            collection: None,
            wrapped: Vec::new(),
        };
        envelope.wrapped = wrap_to(
            rng,
            &request.kem_key,
            WrapContext::AccountKeyToDevice,
            &envelope.aad(input.account),
            key,
        )
        .map_err(|_| PairingError::Wrap)?;
        envelopes.push(envelope);
    }
    let signing_public = input.signing_key.verifying_key();
    let mac = input
        .code
        .secret()
        .mac(&approval_mac_data(input.account, &signing_public));
    Ok(Approved {
        put: PutDevices {
            list: next,
            new_certificates: vec![certificate.clone()],
            envelopes: envelopes.clone(),
        },
        approval: PairingApproval {
            account: input.account,
            signing_key: signing_public,
            certificate,
            envelopes,
            mac: mac.into(),
        },
        device,
    })
}

/// What the new device learns from a checked approval.
#[derive(Debug)]
pub struct Joined {
    /// The account it joined.
    pub account: AccountId,
    /// The account signing key to pin.
    pub signing_key: VerifyingKey,
    /// Its certificate.
    pub certificate: DeviceCertificate,
    /// The account keys it received, oldest epoch first.
    pub account_keys: Vec<AccountKey>,
}

/// Checks an approval on the new device: the MAC first (only a device that saw the code can
/// make it, so a server-forged approval stops here), then the certificate (for exactly this
/// device's keys, signed by the account key the MAC covers), then every envelope opens.
///
/// # Errors
///
/// [`PairingError::BadMac`], [`PairingError::Certificate`], [`PairingError::Envelope`] (also
/// for an approval with no account key at all).
pub fn accept_approval(
    device: &DeviceIdentity,
    secret: &PairingSecret,
    approval: &PairingApproval,
) -> Result<Joined, PairingError> {
    secret
        .verify(
            &approval_mac_data(approval.account, &approval.signing_key),
            &approval.mac.into(),
        )
        .map_err(|_| PairingError::BadMac)?;
    let certificate = DeviceCertificate::verify(
        &approval.certificate,
        approval.account,
        &approval.signing_key,
    )
    .map_err(|e| PairingError::Certificate(e.to_string()))?;
    if certificate.verifying_key != device.verifying_key()
        || certificate.kem_key != device.kem_public_key()
    {
        return Err(PairingError::Certificate("other keys".into()));
    }
    let mut account_keys = Vec::with_capacity(approval.envelopes.len());
    for envelope in &approval.envelopes {
        if envelope.kind != EnvelopeKind::AccountKeyToDevice
            || envelope.device != Some(certificate.device)
            || envelope.collection.is_some()
        {
            return Err(PairingError::Envelope);
        }
        let key: AccountKey = unwrap_with(
            device.kem_secret_key(),
            WrapContext::AccountKeyToDevice,
            &envelope.aad(approval.account),
            &envelope.wrapped,
        )
        .map_err(|_| PairingError::Envelope)?;
        if key.epoch() != envelope.epoch {
            return Err(PairingError::Envelope);
        }
        account_keys.push(key);
    }
    if account_keys.is_empty() {
        return Err(PairingError::Envelope);
    }
    account_keys.sort_by_key(AccountKey::epoch);
    Ok(Joined {
        account: approval.account,
        signing_key: approval.signing_key.clone(),
        certificate,
        account_keys,
    })
}

#[cfg(test)]
mod tests;
