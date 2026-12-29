//! A malicious server for the freshness and fork checks (DR-136, `docs/head-attestations.md`):
//! [`MaliciousServer`] is the in-memory server with one victim device that the server can
//! freeze (serve no commit after a seq, refuse its commits) or fork (serve it its own chain
//! from now on), and optionally hide attestations between the victim and the others.
//!
//! One server, two kinds of handles: [`MaliciousServer::new`] is the honest view every other
//! device uses, [`MaliciousServer::victim`] the victim's view of the same state. Give the
//! victim its view with [`World::set_view`](crate::World::set_view).
//!
//! The server can also serve the victim another account device list than the real one,
//! e.g. the list from before a revoke ([`MaliciousServer::serve_victim_devices`], DR-137).

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use oxisoft_drive_core::{DevicesApi, HeadAttestApi, ServerApi, ServerError};
use oxisoft_drive_proto::api::{AppendResult, Commits, Devices, Head, Missing};
use oxisoft_drive_proto::{
    ChunkId, CollectionId, Commit, DeviceId, HeadAttestation, LeaseId, Seq, Signed,
};

use crate::MemServer;

/// What the server does to its victim.
#[derive(Debug, Default)]
enum Mode {
    /// Nothing: the victim sees what everyone sees.
    #[default]
    Honest,
    /// The victim sees no commit after this seq and its commits are refused.
    Frozen(Seq),
    /// The victim talks to its own copy of the server, made at the fork.
    Forked(Arc<MemServer>),
}

#[derive(Debug, Default)]
struct Shared {
    main: MemServer,
    mode: Mutex<Mode>,
    /// The victim's attestations reach nobody else, and it sees only its own.
    hide: AtomicBool,
    victim: Mutex<Option<DeviceId>>,
    /// The device list the victim is served instead of the real one (DR-137).
    victim_devices: Mutex<Option<Devices>>,
}

/// The in-memory server, honest until told to freeze or fork one victim device.
#[derive(Debug, Clone, Default)]
pub struct MaliciousServer {
    shared: Arc<Shared>,
    is_victim: bool,
}

/// Where a victim's request goes.
enum Route {
    Main,
    Frozen(Seq),
    Branch(Arc<MemServer>),
}

fn frozen() -> ServerError {
    ServerError::Unavailable("frozen by the server".into())
}

impl MaliciousServer {
    /// An honest server; this handle is the view of every device but the victim.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The victim's view of the same server. `device` is the victim's ID, so its
    /// attestations can be hidden from the others.
    #[must_use]
    pub fn victim(&self, device: DeviceId) -> Self {
        *self
            .shared
            .victim
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(device);
        Self {
            shared: Arc::clone(&self.shared),
            is_victim: true,
        }
    }

    /// The server everyone but a forked victim talks to.
    #[must_use]
    pub fn main(&self) -> &MemServer {
        &self.shared.main
    }

    fn mode(&self) -> MutexGuard<'_, Mode> {
        self.shared
            .mode
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// From now on the victim sees no commit after the current head of `collection`, and
    /// its commits are refused as if the server were down.
    pub fn freeze(&self, collection: CollectionId) {
        let seq = self.shared.main.commits(collection).len() as Seq;
        *self.mode() = Mode::Frozen(seq);
    }

    /// From now on the victim talks to its own copy of the server as it is now: its
    /// commits land there, the others' don't reach it.
    pub fn fork(&self) {
        *self.mode() = Mode::Forked(Arc::new(self.shared.main.duplicate()));
    }

    /// The victim's branch after [`MaliciousServer::fork`].
    #[must_use]
    pub fn branch(&self) -> Option<Arc<MemServer>> {
        match &*self.mode() {
            Mode::Forked(branch) => Some(Arc::clone(branch)),
            Mode::Honest | Mode::Frozen(_) => None,
        }
    }

    /// Whether the victim's attestations and the others' stay apart (the server hiding the
    /// evidence: only the freshness age shows it).
    pub fn hide_attestations(&self, hide: bool) {
        self.shared.hide.store(hide, Ordering::SeqCst);
    }

    /// From now on the victim is served `devices` as the account's device list (e.g. the
    /// list from before a revoke) while everyone else gets the real one; `None` ends it.
    pub fn serve_victim_devices(&self, devices: Option<Devices>) {
        *self
            .shared
            .victim_devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = devices;
    }

    fn route(&self) -> Route {
        if !self.is_victim {
            return Route::Main;
        }
        match &*self.mode() {
            Mode::Honest => Route::Main,
            Mode::Frozen(seq) => Route::Frozen(*seq),
            Mode::Forked(branch) => Route::Branch(Arc::clone(branch)),
        }
    }

    fn victim_id(&self) -> Option<DeviceId> {
        *self
            .shared
            .victim
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The commits the victim may see when frozen at `seq`.
    fn frozen_commits(&self, collection: CollectionId, seq: Seq) -> Vec<Commit> {
        let mut commits = self.shared.main.commits(collection);
        commits.truncate(usize::try_from(seq).unwrap_or(usize::MAX));
        commits
    }
}

fn head_of(commits: &[Commit]) -> Option<Head> {
    commits.last().map(|commit| Head {
        seq: commits.len() as Seq,
        hash: commit.hash(),
    })
}

impl ServerApi for MaliciousServer {
    async fn head(&self, collection: CollectionId) -> Result<Option<Head>, ServerError> {
        match self.route() {
            Route::Main => self.shared.main.head(collection).await,
            Route::Frozen(seq) => Ok(head_of(&self.frozen_commits(collection, seq))),
            Route::Branch(branch) => branch.head(collection).await,
        }
    }

    async fn commits_after(
        &self,
        collection: CollectionId,
        after: Seq,
        limit: u32,
    ) -> Result<Commits, ServerError> {
        match self.route() {
            Route::Main => {
                self.shared
                    .main
                    .commits_after(collection, after, limit)
                    .await
            }
            Route::Frozen(seq) => {
                let all = self.frozen_commits(collection, seq);
                let start = usize::try_from(after).unwrap_or(usize::MAX).min(all.len());
                let end = start.saturating_add(limit as usize).min(all.len());
                Ok(Commits {
                    commits: all[start..end].to_vec(),
                    more: end < all.len(),
                })
            }
            Route::Branch(branch) => branch.commits_after(collection, after, limit).await,
        }
    }

    async fn append(
        &self,
        collection: CollectionId,
        expected: Option<Head>,
        commit: Commit,
    ) -> Result<AppendResult, ServerError> {
        match self.route() {
            Route::Main => self.shared.main.append(collection, expected, commit).await,
            Route::Frozen(_) => Err(frozen()),
            Route::Branch(branch) => branch.append(collection, expected, commit).await,
        }
    }

    async fn missing(
        &self,
        collection: CollectionId,
        ids: Vec<ChunkId>,
    ) -> Result<Missing, ServerError> {
        match self.route() {
            Route::Main | Route::Frozen(_) => self.shared.main.missing(collection, ids).await,
            Route::Branch(branch) => branch.missing(collection, ids).await,
        }
    }

    async fn put_chunk(
        &self,
        collection: CollectionId,
        lease: LeaseId,
        id: ChunkId,
        object: Vec<u8>,
    ) -> Result<(), ServerError> {
        match self.route() {
            Route::Main | Route::Frozen(_) => {
                self.shared
                    .main
                    .put_chunk(collection, lease, id, object)
                    .await
            }
            Route::Branch(branch) => branch.put_chunk(collection, lease, id, object).await,
        }
    }

    async fn get_chunk(
        &self,
        collection: CollectionId,
        id: ChunkId,
    ) -> Result<Vec<u8>, ServerError> {
        match self.route() {
            Route::Main | Route::Frozen(_) => self.shared.main.get_chunk(collection, id).await,
            Route::Branch(branch) => branch.get_chunk(collection, id).await,
        }
    }
}

impl DevicesApi for MaliciousServer {
    /// The main server's list, except for a victim given another one with
    /// [`MaliciousServer::serve_victim_devices`].
    fn devices(&self) -> impl Future<Output = Result<Devices, ServerError>> + Send {
        let served = if self.is_victim {
            self.shared
                .victim_devices
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        } else {
            None
        };
        let main = self.shared.main.devices();
        async move {
            match served {
                Some(devices) => Ok(devices),
                None => main.await,
            }
        }
    }
}

impl HeadAttestApi for MaliciousServer {
    /// Every attestation is stored in one place, whoever's view it came through: a forking
    /// server that doesn't hide them shows both sides each other's signed heads.
    fn attest(
        &self,
        collection: CollectionId,
        attestation: &Signed<HeadAttestation>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        self.shared.main.attest(collection, attestation)
    }

    /// With [`MaliciousServer::hide_attestations`] the victim sees only its own and the
    /// others never see the victim's.
    fn attestations(
        &self,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Vec<Signed<HeadAttestation>>, ServerError>> + Send {
        let mut all = self.shared.main.stored_attestations(collection);
        if self.shared.hide.load(Ordering::SeqCst) {
            let victim = self.victim_id();
            let is_victim = self.is_victim;
            all.retain(|signed| {
                let from_victim = signed
                    .decode_unverified()
                    .is_ok_and(|stated| Some(stated.device) == victim);
                from_victim == is_victim
            });
        }
        std::future::ready(Ok(all))
    }
}
