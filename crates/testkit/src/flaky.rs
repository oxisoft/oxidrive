//! Failure injection for any server (server storage H1): [`Flaky`] wraps a [`ServerApi`] and
//! makes chosen requests fail, lose their answers or run into another device's commit, and
//! runs hooks at exact moments of a sync.

use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};

use oxisoft_drive_core::{DevicesApi, HeadAttestApi, InboxClaimApi, ServerApi, ServerError};
use oxisoft_drive_proto::api::{AppendResult, Commits, Devices, Head, InboxItems, Missing};
use oxisoft_drive_proto::{
    ChunkId, CollectionId, Commit, HeadAttestation, InboxItemId, LeaseId, Seq, Signed,
};

/// A server operation, for failure injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerOp {
    /// `head`.
    Head,
    /// `commits_after`.
    CommitsAfter,
    /// `append`.
    Append,
    /// `missing`.
    Missing,
    /// `put_chunk`.
    PutChunk,
    /// `get_chunk`.
    GetChunk,
    /// `inbox_items` (DR-123).
    InboxItems,
    /// `delete_inbox_item` (DR-123).
    DeleteInboxItem,
    /// `attest` (DR-136).
    Attest,
    /// `attestations` (DR-136).
    Attestations,
    /// `devices` (DR-137).
    Devices,
}

/// How an injected failure behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerFailure {
    /// The request never arrived: nothing changes.
    Unavailable,
    /// The server applied the request, but the answer was lost.
    LostResponse,
    /// For `append`: another device committed first (the request is refused as a conflict).
    Conflict,
    /// For `append`: nothing is appended, yet the answer says `Appended` with the current
    /// head, which isn't the new commit's (a stale or confused answer the client must not
    /// trust).
    WrongHead,
}

/// Something that happens elsewhere at an exact moment of a device's conversation with the
/// server, such as another device syncing.
pub type Hook = Box<dyn FnOnce() + Send>;

struct PendingHook(Hook);

impl std::fmt::Debug for PendingHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingHook")
    }
}

#[derive(Debug, Default)]
struct State {
    failures: Vec<(ServerOp, ServerFailure)>,
    operations: usize,
    calls: [usize; ServerOp::Devices as usize + 1],
    fail_at: Option<(usize, ServerFailure)>,
    fail_call: Option<(ServerOp, usize, ServerFailure)>,
    hook_at: Option<(usize, PendingHook)>,
    full: Option<ServerError>,
    refusals: usize,
    limits: Vec<u32>,
}

/// A server whose requests fail on demand.
#[derive(Debug, Default)]
pub struct Flaky<S> {
    inner: S,
    state: Mutex<State>,
}

fn unavailable() -> ServerError {
    ServerError::Unavailable("injected failure".into())
}

impl<S> Flaky<S> {
    /// Wraps a server; nothing fails until asked to.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            state: Mutex::default(),
        }
    }

    /// The wrapped server.
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes the next call of `op` fail.
    pub fn fail_next(&self, op: ServerOp, failure: ServerFailure) {
        self.lock().failures.push((op, failure));
    }

    /// Makes the operation `count` operations from now fail (whatever it is).
    pub fn fail_after(&self, count: usize, failure: ServerFailure) {
        let mut state = self.lock();
        let at = state.operations + count;
        state.fail_at = Some((at, failure));
    }

    /// Makes the call of `op` that comes `skip` calls of `op` from now fail (0 = the next one,
    /// as [`Flaky::fail_next`]): e.g. the second commit of a sync.
    pub fn fail_nth(&self, op: ServerOp, skip: usize, failure: ServerFailure) {
        let mut state = self.lock();
        let at = state.calls[op as usize] + skip + 1;
        state.fail_call = Some((op, at, failure));
    }

    /// Runs `hook` right before the operation `count` operations from now: another device
    /// syncing, or a user editing, at an exact point of this device's sync. The hook may use
    /// the server itself.
    pub fn interleave_after(&self, count: usize, hook: Hook) {
        let mut state = self.lock();
        let at = state.operations + count;
        state.hook_at = Some((at, PendingHook(hook)));
    }

    /// Makes the server full until `None` (DR-134): `missing` is refused with `full` when any
    /// chunk is missing and every `put_chunk` is refused, as the real server does for a full
    /// account ([`ServerError::QuotaExceeded`]) or volume ([`ServerError::StorageFull`]).
    /// Commits, downloads and deletes keep working.
    pub fn set_full(&self, full: Option<ServerError>) {
        self.lock().full = full;
    }

    fn full(&self) -> Option<ServerError> {
        self.lock().full.clone()
    }

    /// Counts a request refused because the server is full.
    fn refused(&self, full: ServerError) -> ServerError {
        self.lock().refusals += 1;
        full
    }

    /// How many requests were refused because the server was full ([`Flaky::set_full`]).
    #[must_use]
    pub fn full_refusals(&self) -> usize {
        self.lock().refusals
    }

    /// Cancels every injected failure and hook that hasn't fired.
    pub fn cancel_failures(&self) {
        let mut state = self.lock();
        state.fail_at = None;
        state.fail_call = None;
        state.hook_at = None;
        state.failures.clear();
    }

    /// How many operations ran so far.
    #[must_use]
    pub fn operations(&self) -> usize {
        self.lock().operations
    }

    /// The `limit` of every `commits_after` call so far, in order.
    pub fn commit_limits(&self) -> Vec<u32> {
        self.lock().limits.clone()
    }

    /// How many calls of `op` ran so far.
    #[must_use]
    pub fn calls(&self, op: ServerOp) -> usize {
        self.lock().calls[op as usize]
    }

    /// Runs a due hook, counts the operation, and says whether (and how) it fails.
    fn failure(&self, op: ServerOp) -> Option<ServerFailure> {
        let hook = {
            let mut state = self.lock();
            let due = state
                .hook_at
                .as_ref()
                .is_some_and(|(at, _)| *at == state.operations);
            if due { state.hook_at.take() } else { None }
        };
        // Outside the lock: the hook may call the server.
        if let Some((_, PendingHook(hook))) = hook {
            hook();
        }
        let mut state = self.lock();
        state.operations += 1;
        state.calls[op as usize] += 1;
        if state
            .fail_at
            .is_some_and(|(at, _)| at + 1 == state.operations)
            && let Some((_, failure)) = state.fail_at.take()
        {
            return Some(failure);
        }
        if state
            .fail_call
            .is_some_and(|(failing, at, _)| failing == op && at == state.calls[op as usize])
            && let Some((_, _, failure)) = state.fail_call.take()
        {
            return Some(failure);
        }
        let index = state
            .failures
            .iter()
            .position(|(failing, _)| *failing == op)?;
        Some(state.failures.remove(index).1)
    }
}

impl<S: ServerApi> ServerApi for Flaky<S> {
    fn head(
        &self,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Option<Head>, ServerError>> + Send {
        let failed = self.failure(ServerOp::Head).is_some();
        async move {
            if failed {
                return Err(unavailable());
            }
            self.inner.head(collection).await
        }
    }

    fn commits_after(
        &self,
        collection: CollectionId,
        after: Seq,
        limit: u32,
    ) -> impl Future<Output = Result<Commits, ServerError>> + Send {
        let failed = self.failure(ServerOp::CommitsAfter).is_some();
        self.lock().limits.push(limit);
        async move {
            if failed {
                return Err(unavailable());
            }
            self.inner.commits_after(collection, after, limit).await
        }
    }

    fn append(
        &self,
        collection: CollectionId,
        expected: Option<Head>,
        commit: Commit,
    ) -> impl Future<Output = Result<AppendResult, ServerError>> + Send {
        let failure = self.failure(ServerOp::Append);
        async move {
            match failure {
                Some(ServerFailure::Unavailable) => Err(unavailable()),
                Some(ServerFailure::Conflict) => {
                    Ok(AppendResult::Conflict(self.inner.head(collection).await?))
                }
                Some(ServerFailure::WrongHead) => match self.inner.head(collection).await? {
                    Some(head) => Ok(AppendResult::Appended(head)),
                    None => Ok(AppendResult::Conflict(None)),
                },
                Some(ServerFailure::LostResponse) => {
                    self.inner.append(collection, expected, commit).await?;
                    Err(unavailable())
                }
                None => self.inner.append(collection, expected, commit).await,
            }
        }
    }

    fn missing(
        &self,
        collection: CollectionId,
        ids: Vec<ChunkId>,
    ) -> impl Future<Output = Result<Missing, ServerError>> + Send {
        let failed = self.failure(ServerOp::Missing).is_some();
        let full = self.full();
        async move {
            if failed {
                return Err(unavailable());
            }
            let missing = self.inner.missing(collection, ids).await?;
            match full {
                Some(full) if !missing.ids.is_empty() => Err(self.refused(full)),
                _ => Ok(missing),
            }
        }
    }

    fn put_chunk(
        &self,
        collection: CollectionId,
        lease: LeaseId,
        id: ChunkId,
        object: Vec<u8>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        let failure = self.failure(ServerOp::PutChunk);
        let full = self.full();
        async move {
            if let Some(full) = full {
                return Err(self.refused(full));
            }
            match failure {
                Some(
                    ServerFailure::Unavailable | ServerFailure::Conflict | ServerFailure::WrongHead,
                ) => Err(unavailable()),
                Some(ServerFailure::LostResponse) => {
                    self.inner.put_chunk(collection, lease, id, object).await?;
                    Err(unavailable())
                }
                None => self.inner.put_chunk(collection, lease, id, object).await,
            }
        }
    }

    fn get_chunk(
        &self,
        collection: CollectionId,
        id: ChunkId,
    ) -> impl Future<Output = Result<Vec<u8>, ServerError>> + Send {
        let failed = self.failure(ServerOp::GetChunk).is_some();
        async move {
            if failed {
                return Err(unavailable());
            }
            self.inner.get_chunk(collection, id).await
        }
    }
}

impl<S: HeadAttestApi> HeadAttestApi for Flaky<S> {
    fn attest(
        &self,
        collection: CollectionId,
        attestation: &Signed<HeadAttestation>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        let failure = self.failure(ServerOp::Attest);
        async move {
            match failure {
                Some(ServerFailure::LostResponse) => {
                    self.inner.attest(collection, attestation).await?;
                    Err(unavailable())
                }
                Some(_) => Err(unavailable()),
                None => self.inner.attest(collection, attestation).await,
            }
        }
    }

    fn attestations(
        &self,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Vec<Signed<HeadAttestation>>, ServerError>> + Send {
        let failed = self.failure(ServerOp::Attestations).is_some();
        async move {
            if failed {
                return Err(unavailable());
            }
            self.inner.attestations(collection).await
        }
    }
}

impl<S: DevicesApi> DevicesApi for Flaky<S> {
    fn devices(&self) -> impl Future<Output = Result<Devices, ServerError>> + Send {
        let failed = self.failure(ServerOp::Devices).is_some();
        async move {
            if failed {
                return Err(unavailable());
            }
            self.inner.devices().await
        }
    }
}

impl<S: InboxClaimApi> InboxClaimApi for Flaky<S> {
    fn inbox_items(
        &self,
        collection: CollectionId,
        after: Option<(u64, InboxItemId)>,
        limit: u32,
    ) -> impl Future<Output = Result<InboxItems, ServerError>> + Send {
        let failed = self.failure(ServerOp::InboxItems).is_some();
        async move {
            if failed {
                return Err(unavailable());
            }
            self.inner.inbox_items(collection, after, limit).await
        }
    }

    fn delete_inbox_item(
        &self,
        collection: CollectionId,
        item: InboxItemId,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        let failure = self.failure(ServerOp::DeleteInboxItem);
        async move {
            match failure {
                Some(ServerFailure::LostResponse) => {
                    self.inner.delete_inbox_item(collection, item).await?;
                    Err(unavailable())
                }
                Some(_) => Err(unavailable()),
                None => self.inner.delete_inbox_item(collection, item).await,
            }
        }
    }
}
