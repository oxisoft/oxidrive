//! A locked phone's inbox session on the in-memory server (DR-123): core's
//! [`InboxUploadApi`] over [`MemServer`], so [`oxisoft_drive_core::InboxUploader`] runs
//! unchanged in tests and the simulator.
//!
//! Like the real server it takes only the chunks an open item declared, and the item turns
//! complete (listed for claimers) once every declared chunk is stored. It checks no
//! signature: [`MemServer`] stores whatever it is given and the claimer must verify.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use oxisoft_drive_core::{InboxUploadApi, ServerError};
use oxisoft_drive_proto::api::InboxListing;
use oxisoft_drive_proto::{ChunkId, CollectionId, InboxGrant, InboxItem, InboxItemId, Signed};

use crate::Flaky;
use crate::server::MemServer;

/// An open item: the signed header and the declared chunks received so far.
#[derive(Debug)]
struct Open {
    item: Signed<InboxItem>,
    created_ms: u64,
    /// By the chunk ID's bytes (`ChunkId` has no order).
    declared: BTreeSet<[u8; 32]>,
    received: BTreeMap<[u8; 32], (ChunkId, Vec<u8>)>,
}

/// One device's inbox session on a [`MemServer`] (behind [`Flaky`], as in a
/// [`World`](crate::World)).
#[derive(Debug)]
pub struct MemInbox {
    server: Arc<Flaky<MemServer>>,
    collection: CollectionId,
    grant: Signed<InboxGrant>,
    open: Mutex<BTreeMap<InboxItemId, Open>>,
    /// Chunk puts that still go through before the connection breaks (`None` = never).
    interrupt: Mutex<Option<usize>>,
}

impl MemInbox {
    /// A session for the device holding `grant`, uploading into `collection`.
    #[must_use]
    pub fn new(
        server: Arc<Flaky<MemServer>>,
        collection: CollectionId,
        grant: Signed<InboxGrant>,
    ) -> Self {
        Self {
            server,
            collection,
            grant,
            open: Mutex::new(BTreeMap::new()),
            interrupt: Mutex::new(None),
        }
    }

    /// Breaks the connection after `puts` more chunk puts: the next one fails with
    /// [`ServerError::Unavailable`] and the item it belonged to stays open (an upload the
    /// phone gave up on: locked again, killed, out of network). Once only.
    pub fn interrupt_after(&self, puts: usize) {
        *self
            .interrupt
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(puts);
    }

    /// The server's lease on every open item runs out: they are dropped with the chunks they
    /// received, never listed (server `drop_expired_inbox_items`). Returns how many.
    pub fn expire_open(&self) -> usize {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = open.len();
        open.clear();
        expired
    }

    /// Items created but not complete yet (an interrupted upload leaves one).
    #[must_use]
    pub fn open_items(&self) -> usize {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn create(&self, item: &Signed<InboxItem>) -> Result<(), ServerError> {
        let header = item
            .decode_unverified()
            .map_err(|error| ServerError::Rejected(error.to_string()))?;
        if header.collection != self.collection || header.chunks.is_empty() {
            return Err(ServerError::Rejected("not an item of this inbox".into()));
        }
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if open.contains_key(&header.item) {
            return Err(ServerError::Rejected("item exists".into()));
        }
        open.insert(
            header.item,
            Open {
                item: item.clone(),
                created_ms: header.created_ms,
                declared: header.chunks.iter().map(|id| *id.0.as_bytes()).collect(),
                received: BTreeMap::new(),
            },
        );
        Ok(())
    }

    fn put(&self, item: InboxItemId, chunk: ChunkId, object: Vec<u8>) -> Result<bool, ServerError> {
        {
            let mut interrupt = self
                .interrupt
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match *interrupt {
                Some(0) => {
                    *interrupt = None;
                    return Err(ServerError::Unavailable("connection lost".into()));
                }
                Some(left) => *interrupt = Some(left - 1),
                None => {}
            }
        }
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = open.get_mut(&item).ok_or(ServerError::NotFound)?;
        let key = *chunk.0.as_bytes();
        if !entry.declared.contains(&key) {
            return Err(ServerError::Rejected("chunk not declared".into()));
        }
        entry.received.insert(key, (chunk, object));
        if entry.received.len() < entry.declared.len() {
            return Ok(false);
        }
        let Some(done) = open.remove(&item) else {
            return Ok(false);
        };
        let listing = InboxListing {
            created_ms: done.created_ms,
            item: done.item,
            grant: self.grant.clone(),
        };
        self.server
            .inner()
            .put_inbox_item(
                self.collection,
                listing,
                done.received.into_values().collect(),
            )
            .map_err(|error| ServerError::Rejected(error.to_string()))?;
        Ok(true)
    }
}

impl InboxUploadApi for MemInbox {
    fn create_inbox_item(
        &self,
        item: &Signed<InboxItem>,
    ) -> impl Future<Output = Result<(), ServerError>> + Send {
        std::future::ready(self.create(item))
    }

    fn put_inbox_chunk(
        &self,
        item: InboxItemId,
        chunk: ChunkId,
        object: Vec<u8>,
    ) -> impl Future<Output = Result<bool, ServerError>> + Send {
        std::future::ready(self.put(item, chunk, object))
    }

    fn inbox_quota(&self) -> impl Future<Output = Result<u64, ServerError>> + Send {
        std::future::ready(Ok(u64::MAX))
    }
}
