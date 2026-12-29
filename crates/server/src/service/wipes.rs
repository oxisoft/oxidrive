//! Remote wipe (DR-124, `docs/device-revoke.md` §2): a trusted device stores a signed wipe of
//! a revoked one; the revoked device, which can no longer sign in, fetches it by answering a
//! sign-in challenge. The server holds no signing key: it only checks and delivers.

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::sign::{SignContext, Signature};
use oxisoft_drive_proto::api::{PutWipe, WipeAnswer, WipeOrder};
use oxisoft_drive_proto::{
    DeviceCertificate, DeviceId, DeviceList, DeviceWipe, Signed, auth_message,
};
use oxisoft_drive_server_store::{MetaStore, StoreError, StoredWipe};

use super::{Caller, Clock, Service, ServiceError, decode, encode, invalid};
use crate::blob::BlobStore;

impl<M, B, C, R> Service<M, B, C, R>
where
    M: MetaStore,
    B: BlobStore,
    C: Clock,
    R: CryptoRng + Send,
{
    /// Stores a wipe of `target`, sent by the signed-in device that signed it. The wipe must
    /// verify ([`DeviceWipe::verify`]) against the account key, the caller's stored
    /// certificate and the CURRENT device list, which must revoke `target`. What is stored
    /// is the [`WipeOrder`]: the wipe with that certificate and that list, so the target can
    /// verify it even after newer lists.
    ///
    /// # Errors
    ///
    /// [`ServiceError::Forbidden`] for a wipe of another account or not issued by the
    /// caller; [`ServiceError::Invalid`] for one that doesn't verify or names another
    /// device than `target`; [`ServiceError::NotFound`] for a device the account never had;
    /// [`ServiceError::Conflict`] if a wipe bound to a newer list is stored.
    pub async fn put_wipe(
        &self,
        caller: Caller,
        target: DeviceId,
        request: &PutWipe,
    ) -> Result<(), ServiceError> {
        let claimed = request.wipe.decode_unverified().map_err(invalid)?;
        if claimed.account != caller.account {
            return Err(ServiceError::Forbidden("another account's wipe".into()));
        }
        if claimed.issuer != caller.device {
            return Err(ServiceError::Forbidden(
                "a wipe is sent by the device that signed it".into(),
            ));
        }
        if claimed.target != target {
            return Err(invalid("the wipe names another device"));
        }
        let row = self.active_account(caller.account).await?;
        let key = Self::account_key(&row)?;
        let list: Signed<DeviceList> = decode(
            &self
                .meta
                .device_list(caller.account)
                .await?
                .ok_or(ServiceError::NotFound)?
                .signed,
        )?;
        let issuer: Signed<DeviceCertificate> = decode(
            &self
                .meta
                .certificate(caller.account, caller.device)
                .await?
                .ok_or(ServiceError::Untrusted)?
                .signed,
        )?;
        let wipe = DeviceWipe::verify(&request.wipe, caller.account, &key, &issuer, &list)
            .map_err(invalid)?;
        let order = WipeOrder {
            wipe: request.wipe.clone(),
            issuer,
            list,
        };
        let stored = StoredWipe {
            target: wipe.target,
            list_version: wipe.list_version,
            signed: encode(&order)?,
        };
        match self.meta.put_device_wipe(caller.account, &stored).await {
            Ok(()) => Ok(()),
            Err(StoreError::NotFound) => Err(ServiceError::NotFound),
            Err(StoreError::Conflict) => Err(ServiceError::Conflict(None)),
            Err(error) => Err(error.into()),
        }
    }

    /// What a revoked device learns about itself: its wipe, or the current list that revokes
    /// it. It proves who it is like a sign-in, with its unused, unexpired challenge signed
    /// for this server's `origin`; no session is created. An unknown device, a device the
    /// account still trusts and a bad answer all get the same
    /// [`ServiceError::Unauthorized`] as a failed sign-in, so nobody else learns whether a
    /// device was revoked or wiped.
    ///
    /// # Errors
    ///
    /// [`ServiceError::Unauthorized`] as above; [`ServiceError::Disabled`] for a disabled
    /// account.
    pub async fn fetch_wipe(
        &self,
        device: DeviceId,
        nonce: &[u8; 32],
        signature: &Signature,
        origin: &str,
    ) -> Result<WipeAnswer, ServiceError> {
        // Used up whatever happens next, as for a sign-in: no replay.
        let challenge = self.meta.take_challenge(device).await?;
        let now = self.clock.now_ms();
        if !challenge.is_some_and(|(stored, expires)| stored == *nonce && now < expires) {
            return Err(ServiceError::Unauthorized);
        }
        let account = self
            .meta
            .account_of_device(device)
            .await?
            .ok_or(ServiceError::Unauthorized)?;
        let row = self.active_account(account).await?;
        let key = Self::account_key(&row)?;
        let certificate = self
            .meta
            .certificate(account, device)
            .await?
            .ok_or(ServiceError::Unauthorized)?;
        let certificate = DeviceCertificate::verify(&decode(&certificate.signed)?, account, &key)
            .map_err(invalid)?;
        // The signature first: only the device itself may learn anything below.
        certificate
            .verifying_key
            .verify(
                SignContext::AuthChallenge,
                &auth_message(origin, nonce, device),
                signature,
            )
            .map_err(|_| ServiceError::Unauthorized)?;
        let stored = self
            .meta
            .device_list(account)
            .await?
            .ok_or(ServiceError::Unauthorized)?;
        let signed: Signed<DeviceList> = decode(&stored.signed)?;
        let list = signed.verify(&key).map_err(invalid)?;
        if !list.revoked.contains(&device) {
            return Err(ServiceError::Unauthorized);
        }
        match self.meta.device_wipe(account, device).await? {
            Some(wipe) => Ok(WipeAnswer::Wipe(Box::new(decode(&wipe.signed)?))),
            None => Ok(WipeAnswer::Revoked(Box::new(signed))),
        }
    }
}
