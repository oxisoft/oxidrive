//! A new account from an admin's invite (crypto design §3, §5): every key the account needs,
//! the first device's certificate and list, and the epoch 0 envelopes the server stores, as one
//! `POST /v1/accounts` request.
//!
//! Sans-I/O like the rest of the core: the caller sends the request and keeps the secrets. The
//! recovery key is returned once; the user writes its words down, it is never stored.

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::kem::{WrapContext, wrap_to};
use oxisoft_drive_crypto::keys::{AccountKemKey, AccountKey, AccountSigningKey, DeviceIdentity};
use oxisoft_drive_crypto::recovery::RecoveryKey;
use oxisoft_drive_proto::api::CreateAccount;
use oxisoft_drive_proto::{
    AccountId, CertificateHash, DEVICE_FORMAT, DeviceCertificate, DeviceEntry, DeviceList,
    Envelope, EnvelopeKind, KemKeyPublication, ProtoError, Signed,
};

/// The epoch of a new account's keys (the server refuses any other for a new account).
pub const FIRST_EPOCH: u32 = 0;

/// What [`new_account`] needs.
#[derive(Debug)]
pub struct SignupInput<'a> {
    /// The admin's one-time invite code.
    pub invite: &'a str,
    /// This device's identity.
    pub device: &'a DeviceIdentity,
    /// This device's display name (sealed in its certificate).
    pub device_name: &'a str,
    /// Now, milliseconds since the Unix epoch.
    pub now_ms: u64,
}

/// A new account: the request for the server and the secrets the device keeps.
pub struct NewAccount {
    /// The request for `POST /v1/accounts`.
    pub request: CreateAccount,
    /// The account key, epoch [`FIRST_EPOCH`].
    pub account_key: AccountKey,
    /// The account signing key.
    pub signing_key: AccountSigningKey,
    /// The account KEM key.
    pub kem_key: AccountKemKey,
    /// The recovery key: show its words once, never store it.
    pub recovery: RecoveryKey,
}

impl std::fmt::Debug for NewAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAccount")
            .field("account", &self.request.account)
            .field("envelopes", &self.request.envelopes.len())
            .finish_non_exhaustive()
    }
}

/// Why no account was built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignupError {
    /// Sealing the device name failed.
    #[error("device certificate: {0}")]
    Certificate(#[from] ProtoError),
    /// Wrapping a key failed.
    #[error("wrapping failed")]
    Wrap,
}

/// Builds a new account around this device.
///
/// # Errors
///
/// [`SignupError::Certificate`] or [`SignupError::Wrap`]; neither happens with valid keys.
pub fn new_account<R: CryptoRng>(
    rng: &mut R,
    input: &SignupInput<'_>,
) -> Result<NewAccount, SignupError> {
    let account = AccountId::random(rng);
    let signing_key = AccountSigningKey::generate(rng);
    let kem_key = AccountKemKey::generate(rng);
    let account_key = AccountKey::generate(rng, FIRST_EPOCH);
    let recovery = RecoveryKey::generate(rng);
    let certificate = DeviceCertificate::new(
        account,
        (input.device.verifying_key(), input.device.kem_public_key()),
        input.device_name,
        &account_key.meta(),
        rng,
        input.now_ms,
    )?;
    let device = certificate.device;
    let device_kem = certificate.kem_key.clone();
    let first_device = Signed::sign(signing_key.signing_key(), &certificate);
    let list = DeviceList {
        format: DEVICE_FORMAT,
        account,
        version: 1,
        devices: vec![DeviceEntry {
            device,
            certificate: CertificateHash(first_device.hash()),
        }],
        revoked: Vec::new(),
    };
    let list = Signed::sign(signing_key.signing_key(), &list);
    let kem_publication = Signed::sign(
        signing_key.signing_key(),
        &KemKeyPublication {
            format: DEVICE_FORMAT,
            account,
            kem_key: kem_key.public_key(),
        },
    );
    let envelope = |kind, device| Envelope {
        kind,
        epoch: FIRST_EPOCH,
        device,
        collection: None,
        wrapped: Vec::new(),
    };
    let mut to_device = envelope(EnvelopeKind::AccountKeyToDevice, Some(device));
    to_device.wrapped = wrap_to(
        rng,
        &device_kem,
        WrapContext::AccountKeyToDevice,
        &to_device.aad(account),
        &account_key,
    )
    .map_err(|_| SignupError::Wrap)?;
    let mut to_recovery = envelope(EnvelopeKind::AccountKeyToRecovery, None);
    to_recovery.wrapped = recovery
        .wrap_key()
        .wrap_account_key(rng, &to_recovery.aad(account), &account_key)
        .map_err(|_| SignupError::Wrap)?;
    let mut signing = envelope(EnvelopeKind::AccountSigningKey, None);
    signing.wrapped = account_key
        .wrap(rng, &signing.aad(account), &signing_key)
        .map_err(|_| SignupError::Wrap)?;
    let mut kem = envelope(EnvelopeKind::AccountKemKey, None);
    kem.wrapped = account_key
        .wrap(rng, &kem.aad(account), &kem_key)
        .map_err(|_| SignupError::Wrap)?;
    Ok(NewAccount {
        request: CreateAccount {
            invite: input.invite.to_owned(),
            account,
            signing_key: signing_key.verifying_key(),
            kem_key: kem_publication,
            first_device,
            list,
            envelopes: vec![to_device, to_recovery, signing, kem],
        },
        account_key,
        signing_key,
        kem_key,
        recovery,
    })
}

#[cfg(test)]
mod tests;
