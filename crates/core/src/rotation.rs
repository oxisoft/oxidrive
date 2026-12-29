//! Key rotation after a revoke (docs/device-revoke.md §4, steps 3 and 4): a new account key
//! epoch wrapped only to devices the account-signed list still trusts, plus recovery, linked to
//! the previous epoch, and a new collection key of the same epoch for every collection.
//!
//! Everything a revoked device could unwrap stays at the old epoch; everything written after
//! the rotation uses keys it never received. The server is not trusted for any input: the
//! device list must verify against the pinned account key, and a device's KEM key is taken
//! only from a certificate that verifies and whose hash the list holds for that device, so a
//! server swapping in its own KEM key gets no envelope.

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::kem::{WrapContext, wrap_to};
use oxisoft_drive_crypto::keys::{
    AccountKemKey, AccountKey, AccountSigningKey, CollectionKey, RecoveryWrapKey,
};
use oxisoft_drive_crypto::sign::VerifyingKey;
use oxisoft_drive_proto::api::PutKeys;
use oxisoft_drive_proto::{
    AccountId, CertificateHash, CollectionId, DEVICE_FORMAT, DeviceCertificate, DeviceList,
    Envelope, EnvelopeKind, ProtoError, Signed,
};

/// Why no rotation batch was built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RotationError {
    /// The device list or a certificate does not verify.
    #[error("rotation input doesn't verify: {0}")]
    Rejected(#[from] ProtoError),
    /// The list is for another account or in an unknown format.
    #[error("device list is not this account's")]
    WrongAccount,
    /// A trusted device has no certificate matching the hash the list holds for it.
    #[error("no matching certificate for a trusted device")]
    MissingCertificate,
    /// The current account key epoch is the last one.
    #[error("no epoch left after {0}")]
    EpochExhausted(u32),
    /// Wrapping failed (an invalid KEM key).
    #[error("wrapping failed")]
    Wrap,
}

/// What a rotation needs. `current` is the newest account key epoch this device holds.
#[derive(Debug)]
pub struct RotationInput<'a> {
    /// The account.
    pub account: AccountId,
    /// The pinned account signing key (public half).
    pub account_key: &'a VerifyingKey,
    /// The current signed device list, revoking the lost device.
    pub list: &'a Signed<DeviceList>,
    /// Certificates as the server delivered them (any order, extras ignored).
    pub certificates: &'a [Signed<DeviceCertificate>],
    /// The newest account key.
    pub current: &'a AccountKey,
    /// The recovery wrap key.
    pub recovery: &'a RecoveryWrapKey,
    /// The account signing key, re-wrapped under the new epoch.
    pub signing_key: &'a AccountSigningKey,
    /// The account KEM key, re-wrapped under the new epoch.
    pub kem_key: &'a AccountKemKey,
    /// Every collection of the account.
    pub collections: &'a [CollectionId],
}

/// A rotation batch, ready for `PUT /v1/keys`, and the new keys it holds.
pub struct RotatedKeys {
    /// The request.
    pub request: PutKeys,
    /// The new account key.
    pub account_key: AccountKey,
    /// The new key of every collection, same epoch as the account key.
    pub collection_keys: Vec<(CollectionId, CollectionKey)>,
    /// The device list version the batch was built for.
    pub for_list: u64,
}

impl std::fmt::Debug for RotatedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotatedKeys")
            .field("epoch", &self.request.epoch)
            .field("envelopes", &self.request.envelopes.len())
            .field("collections", &self.collection_keys.len())
            .field("for_list", &self.for_list)
            .finish_non_exhaustive()
    }
}

/// Builds the next account key epoch and a new key for every collection.
///
/// # Errors
///
/// [`RotationError::Rejected`] for a list not signed by `account_key`,
/// [`RotationError::WrongAccount`] for another account's list or an unknown format,
/// [`RotationError::MissingCertificate`] when a trusted device lacks a verifying certificate
/// with the hash the list holds, [`RotationError::EpochExhausted`] at `u32::MAX`,
/// [`RotationError::Wrap`] if wrapping fails.
pub fn rotate_keys<R: CryptoRng>(
    rng: &mut R,
    input: &RotationInput<'_>,
) -> Result<RotatedKeys, RotationError> {
    let list = input.list.verify(input.account_key)?;
    if list.format != DEVICE_FORMAT || list.account != input.account {
        return Err(RotationError::WrongAccount);
    }
    let previous = input.current.epoch();
    let epoch = previous
        .checked_add(1)
        .ok_or(RotationError::EpochExhausted(previous))?;
    let account_key = AccountKey::generate(rng, epoch);
    let envelope = |kind, device, collection| Envelope {
        kind,
        epoch,
        device,
        collection,
        wrapped: Vec::new(),
    };
    let mut envelopes = Vec::new();
    for entry in list.devices.iter().filter(|e| list.is_trusted(&e.device)) {
        let certificate = input
            .certificates
            .iter()
            .find(|signed| CertificateHash(signed.hash()) == entry.certificate)
            .ok_or(RotationError::MissingCertificate)?;
        let certificate = DeviceCertificate::verify(certificate, input.account, input.account_key)?;
        if certificate.device != entry.device {
            return Err(RotationError::MissingCertificate);
        }
        let mut sealed = envelope(EnvelopeKind::AccountKeyToDevice, Some(entry.device), None);
        sealed.wrapped = wrap_to(
            rng,
            &certificate.kem_key,
            WrapContext::AccountKeyToDevice,
            &sealed.aad(input.account),
            &account_key,
        )
        .map_err(|_| RotationError::Wrap)?;
        envelopes.push(sealed);
    }
    let mut recovery = envelope(EnvelopeKind::AccountKeyToRecovery, None, None);
    recovery.wrapped = input
        .recovery
        .wrap_account_key(rng, &recovery.aad(input.account), &account_key)
        .map_err(|_| RotationError::Wrap)?;
    envelopes.push(recovery);
    let mut older = envelope(EnvelopeKind::OlderAccountKey, None, None);
    older.wrapped = account_key
        .wrap(rng, &older.aad(input.account), input.current)
        .map_err(|_| RotationError::Wrap)?;
    envelopes.push(older);
    let mut signing = envelope(EnvelopeKind::AccountSigningKey, None, None);
    signing.wrapped = account_key
        .wrap(rng, &signing.aad(input.account), input.signing_key)
        .map_err(|_| RotationError::Wrap)?;
    envelopes.push(signing);
    let mut kem = envelope(EnvelopeKind::AccountKemKey, None, None);
    kem.wrapped = account_key
        .wrap(rng, &kem.aad(input.account), input.kem_key)
        .map_err(|_| RotationError::Wrap)?;
    envelopes.push(kem);
    let mut collection_keys = Vec::with_capacity(input.collections.len());
    for collection in input.collections {
        let key = CollectionKey::generate(rng, epoch);
        let mut sealed = envelope(EnvelopeKind::CollectionKey, None, Some(*collection));
        sealed.wrapped = account_key
            .wrap(rng, &sealed.aad(input.account), &key)
            .map_err(|_| RotationError::Wrap)?;
        envelopes.push(sealed);
        collection_keys.push((*collection, key));
    }
    Ok(RotatedKeys {
        request: PutKeys { epoch, envelopes },
        account_key,
        collection_keys,
        for_list: list.version,
    })
}

#[cfg(test)]
mod tests;
