//! The locked side of the photo inbox (DR-123, docs/photo-inbox.md, "What the locked device
//! holds"): seal one photo to the account KEM key and upload it through an inbox session.
//!
//! The uploader holds only public data and its own inbox signing key: the target (account,
//! collection, device, epochs), the account KEM public key and the chunking parameters. Each
//! photo gets a fresh [`FileKey`] that lives only inside [`InboxUploader::upload`] and is
//! wiped when it returns, so nothing on the device can read an earlier upload, not even its
//! own. An interrupted upload is never resumed (that would need the file key kept): the open
//! item expires on the server and the next attempt makes a new one.

use std::collections::BTreeSet;
use std::ops::Range;

use oxisoft_drive_chunking::{ChunkKeys, ChunkParams, Chunker, seal_chunk};
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_crypto::kem::KemPublicKey;
use oxisoft_drive_crypto::keys::FileKey;
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::api::Limits;
use oxisoft_drive_proto::{
    ChunkId, ChunkRef, InboxItem, InboxItemId, InboxKind, InboxPayload, InboxTarget, Name, Signed,
};

use crate::error::EngineError;
use crate::traits::{InboxUploadApi, ServerError};

/// One photo to upload.
#[derive(Debug, Clone, Copy)]
pub struct Photo<'a> {
    /// The file name.
    pub name: &'a Name,
    /// What it is.
    pub kind: InboxKind,
    /// Modification time, milliseconds since the Unix epoch.
    pub mtime_ms: i64,
    /// When it was taken, if known.
    pub taken_ms: Option<i64>,
    /// The content.
    pub content: &'a [u8],
}

/// What one upload left on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uploaded {
    /// The item; the app keeps a local list of these and checks on unlock that their nodes
    /// appeared (a server that drops items is noticed there).
    pub item: InboxItemId,
    /// The chunk epoch it was sealed under; with the item ID it gives the item's node
    /// ([`crate::item_node`]), so the unlock check can find it in the collection.
    pub chunk_epoch: u32,
    /// Chunks sent (distinct; a repeated chunk is sent once).
    pub chunks_sent: usize,
}

/// Uploads photos into one collection's inbox while the device is locked.
#[derive(Debug)]
pub struct InboxUploader {
    target: InboxTarget,
    account_kem: KemPublicKey,
    inbox_key: SigningKey,
    chunk_params: ChunkParams,
    /// Most chunks per item (the server's batch limit); `None` = not known, the server checks.
    max_chunks: Option<usize>,
}

impl InboxUploader {
    /// An uploader for `target`, sealing to `account_kem` (the pinned, verified account KEM
    /// public key of `target.kem_epoch`) and signing with this device's inbox key.
    #[must_use]
    pub const fn new(
        target: InboxTarget,
        account_kem: KemPublicKey,
        inbox_key: SigningKey,
        chunk_params: ChunkParams,
    ) -> Self {
        Self {
            target,
            account_kem,
            inbox_key,
            chunk_params,
            max_chunks: None,
        }
    }

    /// Checks photos against the server's advertised limits (`GET /v1/info`) before anything
    /// is sent: a video past the batch limit is refused locally, so it never costs quota for
    /// chunks of an item the server would refuse.
    #[must_use]
    pub const fn with_limits(mut self, limits: Limits) -> Self {
        self.max_chunks = Some(limits.max_batch as usize);
        self
    }

    /// The target items go to.
    #[must_use]
    pub const fn target(&self) -> InboxTarget {
        self.target
    }

    /// Encrypts `photo` under a fresh file key, seals its key and metadata to the account,
    /// creates the item (declaring its chunks) and uploads every chunk.
    ///
    /// # Errors
    ///
    /// [`EngineError::EmptyPhoto`] for empty content (the server takes no item without
    /// chunks), [`EngineError::PhotoTooLarge`] past the server's batch limit (see
    /// [`Self::with_limits`]; nothing is sent), [`EngineError::Chunk`] or [`EngineError::Proto`] if the photo can't be sealed (too
    /// large), [`EngineError::Server`] if the server refuses or can't be reached, and
    /// [`ServerError::Rejected`] if the server doesn't call the item complete after its last
    /// chunk.
    pub async fn upload<A: InboxUploadApi, R: CryptoRng>(
        &self,
        api: &A,
        rng: &mut R,
        photo: Photo<'_>,
        now_ms: u64,
    ) -> Result<Uploaded, EngineError> {
        if photo.content.is_empty() {
            return Err(EngineError::EmptyPhoto);
        }
        let file_key = FileKey::generate(rng);
        let chunk_keys = ChunkKeys::new(&file_key, self.target.chunk_epoch);
        let chunker = Chunker::new(&file_key.chunking(), self.chunk_params);
        let mut payload = InboxPayload::new(
            &file_key,
            photo.name.clone(),
            photo.kind,
            photo.content.len() as u64,
            photo.mtime_ms,
        );
        payload.taken_ms = photo.taken_ms;
        // First pass: chunk IDs only, so the header can declare them; each chunk is sealed
        // just before it is sent, so at most one sealed chunk is in memory.
        let mut ranges: Vec<Range<usize>> = Vec::new();
        let mut start = 0;
        for chunk in chunker.chunks(photo.content) {
            let range = start..start + chunk.len();
            start = range.end;
            payload.chunks.push(ChunkRef {
                id: ChunkId(chunk_keys.chunk_id(chunk)),
                len: u32::try_from(chunk.len())
                    .map_err(|_| ServerError::Rejected("chunk over 4 GiB".into()))?,
            });
            ranges.push(range);
        }
        if let Some(max) = self.max_chunks
            && payload.chunks.len() > max
        {
            return Err(EngineError::PhotoTooLarge {
                chunks: payload.chunks.len(),
                max,
            });
        }
        let item = InboxItem::seal(&self.target, &self.account_kem, &payload, rng, now_ms)?;
        let signed = Signed::sign(&self.inbox_key, &item);
        api.create_inbox_item(&signed).await?;

        let mut sent = BTreeSet::new();
        let mut complete = false;
        for (chunk, range) in payload.chunks.iter().zip(ranges) {
            if !sent.insert(*chunk.id.0.as_bytes()) {
                continue;
            }
            let part = photo.content.get(range).unwrap_or_default();
            let sealed = seal_chunk(&chunk_keys, rng, self.target.collection.as_bytes(), part)?;
            complete = api
                .put_inbox_chunk(item.item, chunk.id, sealed.object)
                .await?;
        }
        if !complete {
            return Err(
                ServerError::Rejected("item not complete after its last chunk".into()).into(),
            );
        }
        Ok(Uploaded {
            item: item.item,
            chunk_epoch: self.target.chunk_epoch,
            chunks_sent: sent.len(),
        })
    }
}

#[cfg(test)]
mod tests;
