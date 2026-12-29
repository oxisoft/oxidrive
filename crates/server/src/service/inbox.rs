//! The photo inbox (`docs/photo-inbox.md`): a locked device signs in with its inbox key and
//! may only create items and upload their declared chunks; a full session of the account
//! grants inbox keys, lists complete items and deletes them after a claim.

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::sign::{SignContext, Signature};
use oxisoft_drive_proto::api::Session;
use oxisoft_drive_proto::{
    ChunkId, CollectionId, DeviceCertificate, DeviceId, InboxGrant, InboxItem, InboxItemId, Signed,
    auth_message,
};
use oxisoft_drive_server_store::{
    InboxGrantRow, ListedInboxItem, MetaStore, NewInboxGrant, NewInboxItem, SessionRow,
    SessionScope, StoreError,
};

use super::accounts::{hex, secret_hash};
use super::{Caller, Clock, Service, ServiceError, decode, encode, invalid};
use crate::blob::BlobStore;

/// The longest an inbox session lives, whatever the session setting says.
const INBOX_SESSION_CAP_MS: u64 = 24 * 3_600_000;

/// A device signed in with its inbox key: it may write to one collection's inbox only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboxCaller {
    /// Its account.
    pub account: oxisoft_drive_proto::AccountId,
    /// The device.
    pub device: DeviceId,
    /// The collection its active grant names.
    pub collection: CollectionId,
    /// The serial of that grant.
    pub grant: u64,
}

impl<M, B, C, R> Service<M, B, C, R>
where
    M: MetaStore,
    B: BlobStore,
    C: Clock,
    R: CryptoRng + Send,
{
    /// The device's active grant, decoded (verified when it was taken).
    async fn active_grant(
        &self,
        account: oxisoft_drive_proto::AccountId,
        device: DeviceId,
    ) -> Result<Option<(InboxGrantRow, InboxGrant)>, ServiceError> {
        match self.meta.inbox_grant(account, device).await? {
            Some(row) if row.active => {
                let grant = decode::<Signed<InboxGrant>>(&row.grant.signed)?
                    .decode_unverified()
                    .map_err(invalid)?;
                Ok(Some((row, grant)))
            }
            _ => Ok(None),
        }
    }

    /// Takes an inbox grant from the signed-in device that made it: signed by that device's
    /// identity key, the device trusted, for one of the account's collections. Replaces the
    /// device's earlier grant. Returns the grant's serial.
    ///
    /// # Errors
    ///
    /// [`ServiceError::Invalid`] for a bad signature or a grant of another account or
    /// device; [`ServiceError::Untrusted`] if the device isn't trusted;
    /// [`ServiceError::NotFound`] for another account's collection.
    pub async fn put_inbox_grant(
        &self,
        caller: Caller,
        signed: &Signed<InboxGrant>,
    ) -> Result<u64, ServiceError> {
        let unverified = signed.decode_unverified().map_err(invalid)?;
        if unverified.account != caller.account || unverified.device != caller.device {
            return Err(ServiceError::Invalid("grant of another device".into()));
        }
        let (row, _) = self.owned(caller.account, unverified.collection).await?;
        let key = Self::account_key(&row)?;
        let list = self
            .current_list(caller.account, &key)
            .await?
            .filter(|list| list.is_trusted(&caller.device))
            .ok_or(ServiceError::Untrusted)?;
        let certificate = self
            .meta
            .certificate(caller.account, caller.device)
            .await?
            .ok_or(ServiceError::Untrusted)?;
        let certificate =
            DeviceCertificate::verify(&decode(&certificate.signed)?, caller.account, &key)
                .map_err(invalid)?;
        let grant = InboxGrant::verify(
            signed,
            caller.account,
            unverified.collection,
            &certificate,
            &list,
        )
        .map_err(invalid)?;
        let serial = self
            .meta
            .put_inbox_grant(&NewInboxGrant {
                account: caller.account,
                device: caller.device,
                collection: grant.collection,
                inbox_key: grant.inbox_key.to_bytes().to_vec(),
                signed: encode(signed)?,
                created_ms: self.clock.now_ms(),
            })
            .await
            .map_err(|error| match error {
                StoreError::NotFound => ServiceError::NotFound,
                other => ServiceError::Store(other),
            })?;
        Ok(serial)
    }

    /// Signs a device in with its inbox key: its unused, unexpired challenge, signed with the
    /// key of its active grant for this server's `origin` (`SignContext::InboxAuth`), the
    /// device trusted. Returns an inbox session, at most 24 hours long.
    ///
    /// # Errors
    ///
    /// [`ServiceError::Unauthorized`] for anything wrong with the answer, the device or its
    /// grant; [`ServiceError::Disabled`] for a disabled account.
    pub async fn inbox_sign_in(
        &self,
        device: DeviceId,
        nonce: &[u8; 32],
        signature: &Signature,
        origin: &str,
    ) -> Result<Session, ServiceError> {
        // Used up whatever happens next.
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
        if !self
            .current_list(account, &key)
            .await?
            .is_some_and(|list| list.is_trusted(&device))
        {
            return Err(ServiceError::Unauthorized);
        }
        let (_, grant) = self
            .active_grant(account, device)
            .await?
            .ok_or(ServiceError::Unauthorized)?;
        grant
            .inbox_key
            .verify(
                SignContext::InboxAuth,
                &auth_message(origin, nonce, device),
                signature,
            )
            .map_err(|_| ServiceError::Unauthorized)?;
        let token = hex(&self.random::<32>());
        let expires_ms = now.saturating_add(self.settings.session_ms.min(INBOX_SESSION_CAP_MS));
        self.meta
            .create_session(
                secret_hash(&token),
                &SessionRow {
                    account,
                    device,
                    expires_ms,
                    scope: SessionScope::Inbox,
                },
            )
            .await?;
        Ok(Session { token, expires_ms })
    }

    /// The device behind an inbox session token, with its active grant. A grant replaced or
    /// revoked since sign-in ends the session's use: the current grant is looked up each time.
    ///
    /// # Errors
    ///
    /// [`ServiceError::Unauthorized`] for an unknown, expired or full session's token, or a
    /// device without an active grant; [`ServiceError::Disabled`] for a disabled account.
    pub async fn authenticate_inbox(&self, token: &str) -> Result<InboxCaller, ServiceError> {
        let session = self
            .meta
            .session(secret_hash(token))
            .await?
            .filter(|session| {
                session.scope == SessionScope::Inbox && self.clock.now_ms() < session.expires_ms
            })
            .ok_or(ServiceError::Unauthorized)?;
        self.active_account(session.account).await?;
        let (row, grant) = self
            .active_grant(session.account, session.device)
            .await?
            .ok_or(ServiceError::Unauthorized)?;
        Ok(InboxCaller {
            account: session.account,
            device: session.device,
            collection: grant.collection,
            grant: row.serial,
        })
    }

    /// Opens an inbox item: signed by the caller's inbox key for its grant's account,
    /// collection and device, declaring its chunks up front. They count against the quota as
    /// they are uploaded; the item is dropped with them unless complete within the lease time.
    ///
    /// # Errors
    ///
    /// [`ServiceError::Invalid`] for a bad signature or header, [`ServiceError::TooLarge`]
    /// past the batch limit, [`ServiceError::QuotaExceeded`] for a full account,
    /// [`ServiceError::StorageFull`] for a full server,
    /// [`ServiceError::Conflict`] for an item ID in use.
    pub async fn create_inbox_item(
        &self,
        caller: InboxCaller,
        signed: &Signed<InboxItem>,
    ) -> Result<InboxItemId, ServiceError> {
        let (row, _) = self.owned(caller.account, caller.collection).await?;
        let (grant_row, grant) = self
            .active_grant(caller.account, caller.device)
            .await?
            .filter(|(grant_row, _)| grant_row.serial == caller.grant)
            .ok_or(ServiceError::Unauthorized)?;
        let item = InboxItem::verify(signed, &grant).map_err(invalid)?;
        if item.chunks.is_empty() {
            return Err(ServiceError::Invalid("item without chunks".into()));
        }
        if item.chunks.len() > self.settings.limits.max_batch as usize {
            return Err(ServiceError::TooLarge);
        }
        if row.used_bytes >= row.quota_bytes {
            return Err(ServiceError::QuotaExceeded);
        }
        self.ensure_room(0).await?;
        let now = self.clock.now_ms();
        self.meta
            .create_inbox_item(&NewInboxItem {
                collection: caller.collection,
                item: item.item,
                grant: grant_row.serial,
                device: caller.device,
                signed: encode(signed)?,
                chunks: item.chunks.clone(),
                created_ms: now,
                expires_ms: now.saturating_add(self.settings.lease_ms),
            })
            .await
            .map_err(|error| match error {
                StoreError::Duplicate => ServiceError::Conflict(None),
                StoreError::NotFound => ServiceError::Unauthorized,
                other => ServiceError::Store(other),
            })?;
        Ok(item.item)
    }

    /// Stores one chunk of the caller's open item, if the item declares it (a chunk the
    /// collection has is answered without storing). Returns whether the item is complete now.
    ///
    /// # Errors
    ///
    /// [`ServiceError::NotFound`] for no such open item of this device,
    /// [`ServiceError::BadLease`] for a chunk the item doesn't declare, and the errors of a
    /// chunk upload ([`ServiceError::TooLarge`], [`ServiceError::Invalid`],
    /// [`ServiceError::QuotaExceeded`], [`ServiceError::StorageFull`]).
    pub async fn put_inbox_chunk(
        &self,
        caller: InboxCaller,
        item: InboxItemId,
        id: ChunkId,
        object: &[u8],
    ) -> Result<bool, ServiceError> {
        let (row, _) = self.owned(caller.account, caller.collection).await?;
        let now = self.clock.now_ms();
        let found = self
            .meta
            .inbox_item(caller.collection, item)
            .await?
            .filter(|found| {
                found.device == caller.device
                    && found.expires_ms.is_some_and(|expires| now < expires)
            })
            .ok_or(ServiceError::NotFound)?;
        if !found.chunks.contains(&id) {
            return Err(ServiceError::BadLease);
        }
        self.store_chunk(&row, caller.collection, id, object, now)
            .await?;
        let missing = self
            .meta
            .complete_inbox_item(caller.collection, item)
            .await?;
        Ok(missing.is_empty())
    }

    /// Bytes the caller's account may still store (nothing else about the account).
    ///
    /// # Errors
    ///
    /// [`ServiceError::Disabled`] for a disabled account.
    pub async fn inbox_quota(&self, caller: InboxCaller) -> Result<u64, ServiceError> {
        let row = self.active_account(caller.account).await?;
        Ok(row.quota_bytes.saturating_sub(row.used_bytes))
    }

    /// Up to `limit` complete items of the caller's collection after `after`, oldest first,
    /// each with its grant (for a claiming device, full session).
    ///
    /// # Errors
    ///
    /// [`ServiceError::NotFound`] for another account's collection.
    pub async fn inbox_items(
        &self,
        caller: Caller,
        collection: CollectionId,
        after: Option<(u64, InboxItemId)>,
        limit: u32,
    ) -> Result<Vec<ListedInboxItem>, ServiceError> {
        self.owned(caller.account, collection).await?;
        let limit = limit.clamp(1, self.settings.limits.max_batch);
        Ok(self.meta.inbox_items(collection, after, limit).await?)
    }

    /// Deletes an inbox item after a claim (full session).
    ///
    /// # Errors
    ///
    /// [`ServiceError::NotFound`] for no such item or another account's collection.
    pub async fn delete_inbox_item(
        &self,
        caller: Caller,
        collection: CollectionId,
        item: InboxItemId,
    ) -> Result<(), ServiceError> {
        self.owned(caller.account, collection).await?;
        if self.meta.delete_inbox_item(collection, item).await? {
            Ok(())
        } else {
            Err(ServiceError::NotFound)
        }
    }
}
