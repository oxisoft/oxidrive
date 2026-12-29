//! [`HttpServer`]: core's [`ServerApi`] over the HTTP API (client foundation §4).

use std::sync::Arc;

use oxisoft_drive_core::{
    DevicesApi, HeadAttestApi, InboxClaimApi, InboxUploadApi, ServerApi, ServerError,
};
use oxisoft_drive_proto::api::{
    AppendResult, Commits, Devices, ErrorCode, Head, InboxItems, Missing,
};
use oxisoft_drive_proto::{
    ChunkId, CollectionId, Commit, HeadAttestation, InboxItem, InboxItemId, LeaseId, Seq, Signed,
};

use super::{ApiError, Scope, Session};

/// The engine's server, reached over HTTPS with a device's session.
#[derive(Debug, Clone)]
pub struct HttpServer {
    session: Arc<Session>,
}

impl HttpServer {
    /// The server behind `session`.
    #[must_use]
    pub const fn new(session: Arc<Session>) -> Self {
        Self { session }
    }

    /// The session.
    #[must_use]
    pub const fn session(&self) -> &Arc<Session> {
        &self.session
    }
}

/// What the engine makes of an API error: unreachable, overloaded or failing servers are
/// tried again later; a refusal is reported.
fn server_error(error: ApiError) -> ServerError {
    match error {
        ApiError::Server {
            code: ErrorCode::NotFound,
            ..
        } => ServerError::NotFound,
        ApiError::Server {
            code: ErrorCode::KeyEpochMoved,
            ..
        } => ServerError::KeyEpochMoved,
        // Full account or server (HTTP 507): before the >= 500 rule, or the engine would
        // retry a full account for ever (`docs/storage-usage.md` §5).
        ApiError::Server {
            code: ErrorCode::QuotaExceeded,
            ..
        } => ServerError::QuotaExceeded,
        ApiError::Server {
            code: ErrorCode::StorageFull,
            ..
        } => ServerError::StorageFull,
        ApiError::Server {
            status,
            code,
            message,
            ..
        } if status >= 500 || code == ErrorCode::RateLimited => {
            ServerError::Unavailable(format!("{code:?}: {message}"))
        }
        ApiError::Server { code, message, .. } => {
            ServerError::Rejected(format!("{code:?}: {message}"))
        }
        ApiError::Network(message) => ServerError::Unavailable(message),
        other @ (ApiError::Tls(_) | ApiError::Decode(_)) => {
            ServerError::Rejected(other.to_string())
        }
    }
}

impl ServerApi for HttpServer {
    async fn head(&self, collection: CollectionId) -> Result<Option<Head>, ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                async move { session.api().head(&token, collection).await }
            })
            .await
            .map_err(server_error)
    }

    async fn commits_after(
        &self,
        collection: CollectionId,
        after: Seq,
        limit: u32,
    ) -> Result<Commits, ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                async move {
                    session
                        .api()
                        .commits(&token, collection, after, limit)
                        .await
                }
            })
            .await
            .map_err(server_error)
    }

    async fn append(
        &self,
        collection: CollectionId,
        expected: Option<Head>,
        commit: Commit,
    ) -> Result<AppendResult, ServerError> {
        self.session
            .with_token(|token| {
                let (session, commit) = (Arc::clone(&self.session), commit.clone());
                async move {
                    session
                        .api()
                        .append(&token, collection, expected, commit)
                        .await
                }
            })
            .await
            .map_err(server_error)
    }

    async fn missing(
        &self,
        collection: CollectionId,
        ids: Vec<ChunkId>,
    ) -> Result<Missing, ServerError> {
        self.session
            .with_token(|token| {
                let (session, ids) = (Arc::clone(&self.session), ids.clone());
                async move { session.api().missing(&token, collection, ids).await }
            })
            .await
            .map_err(server_error)
    }

    async fn put_chunk(
        &self,
        collection: CollectionId,
        lease: LeaseId,
        id: ChunkId,
        object: Vec<u8>,
    ) -> Result<(), ServerError> {
        self.session
            .with_token(|token| {
                let (session, object) = (Arc::clone(&self.session), object.clone());
                async move {
                    session
                        .api()
                        .put_chunk(&token, collection, lease, id, object)
                        .await
                }
            })
            .await
            .map_err(server_error)
    }

    async fn get_chunk(
        &self,
        collection: CollectionId,
        id: ChunkId,
    ) -> Result<Vec<u8>, ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                async move { session.api().get_chunk(&token, collection, id).await }
            })
            .await
            .map_err(server_error)
    }
}

impl HeadAttestApi for HttpServer {
    async fn attest(
        &self,
        collection: CollectionId,
        attestation: &Signed<HeadAttestation>,
    ) -> Result<(), ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                let attestation = attestation.clone();
                async move { session.api().attest(&token, collection, &attestation).await }
            })
            .await
            .map_err(server_error)
    }

    async fn attestations(
        &self,
        collection: CollectionId,
    ) -> Result<Vec<Signed<HeadAttestation>>, ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                async move { session.api().attestations(&token, collection).await }
            })
            .await
            .map_err(server_error)
    }
}

impl DevicesApi for HttpServer {
    async fn devices(&self) -> Result<Devices, ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                async move { session.api().devices(&token).await }
            })
            .await
            .map_err(server_error)
    }
}

impl InboxClaimApi for HttpServer {
    async fn inbox_items(
        &self,
        collection: CollectionId,
        after: Option<(u64, InboxItemId)>,
        limit: u32,
    ) -> Result<InboxItems, ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                async move {
                    session
                        .api()
                        .inbox_items(&token, collection, after, limit)
                        .await
                }
            })
            .await
            .map_err(server_error)
    }

    async fn delete_inbox_item(
        &self,
        collection: CollectionId,
        item: InboxItemId,
    ) -> Result<(), ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                async move {
                    session
                        .api()
                        .delete_inbox_item(&token, collection, item)
                        .await
                }
            })
            .await
            .map_err(server_error)
    }
}

/// The locked device's side of the photo inbox (docs/photo-inbox.md): core's
/// [`InboxUploadApi`] over an inbox-scoped [`Session`] ([`Session::inbox`]). It reaches the
/// inbox write routes only, so a locked device holding it can add photos and read nothing.
#[derive(Debug, Clone)]
pub struct InboxHttp {
    session: Arc<Session>,
}

impl InboxHttp {
    /// The inbox behind `session`, or `None` if `session` is not inbox-scoped: a full
    /// session would sign the locked device in with its identity key, which it must not hold.
    #[must_use]
    pub fn new(session: Arc<Session>) -> Option<Self> {
        (session.scope() == Scope::Inbox).then_some(Self { session })
    }

    /// The session.
    #[must_use]
    pub const fn session(&self) -> &Arc<Session> {
        &self.session
    }
}

impl InboxUploadApi for InboxHttp {
    async fn create_inbox_item(&self, item: &Signed<InboxItem>) -> Result<(), ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                let item = item.clone();
                async move { session.api().create_inbox_item(&token, &item).await }
            })
            .await
            .map_err(server_error)
    }

    async fn put_inbox_chunk(
        &self,
        item: InboxItemId,
        chunk: ChunkId,
        object: Vec<u8>,
    ) -> Result<bool, ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                let object = object.clone();
                async move {
                    session
                        .api()
                        .put_inbox_chunk(&token, item, chunk, object)
                        .await
                }
            })
            .await
            .map_err(server_error)
    }

    async fn inbox_quota(&self) -> Result<u64, ServerError> {
        self.session
            .with_token(|token| {
                let session = Arc::clone(&self.session);
                async move { session.api().inbox_quota(&token).await }
            })
            .await
            .map_err(server_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(status: u16, code: ErrorCode) -> ApiError {
        ApiError::Server {
            status,
            code,
            message: "m".into(),
            head: None,
            retry_after: None,
        }
    }

    #[test]
    fn a_moved_key_epoch_is_its_own_engine_error() {
        // DR-124: never a plain refusal or a stale head, so the engine refreshes its keys
        // instead of giving up or retrying the same commit.
        assert_eq!(
            server_error(refusal(409, ErrorCode::KeyEpochMoved)),
            ServerError::KeyEpochMoved
        );
        assert_eq!(
            server_error(refusal(409, ErrorCode::Conflict)),
            ServerError::Rejected("Conflict: m".into())
        );
        assert_eq!(
            server_error(refusal(404, ErrorCode::NotFound)),
            ServerError::NotFound
        );
    }

    #[test]
    fn a_full_account_or_server_is_not_unavailable() {
        // DR-134: both come as HTTP 507; mapped by the >= 500 rule they were retried for ever.
        assert_eq!(
            server_error(refusal(507, ErrorCode::QuotaExceeded)),
            ServerError::QuotaExceeded
        );
        assert_eq!(
            server_error(refusal(507, ErrorCode::StorageFull)),
            ServerError::StorageFull
        );
        assert!(matches!(
            server_error(refusal(507, ErrorCode::Internal)),
            ServerError::Unavailable(_)
        ));
    }
}
