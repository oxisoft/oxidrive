use oxisoft_drive_chunking::ChunkError;
use oxisoft_drive_proto::ProtoError;

use crate::traits::{FsError, IndexError, ServerError};

/// Why a sync attempt failed. The engine's state stays consistent; a later attempt resumes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EngineError {
    /// The local file system failed.
    #[error(transparent)]
    Fs(#[from] FsError),
    /// The server failed or refused.
    #[error(transparent)]
    Server(#[from] ServerError),
    /// The index failed.
    #[error(transparent)]
    Index(#[from] IndexError),
    /// A commit or record didn't verify or decode.
    #[error(transparent)]
    Proto(#[from] ProtoError),
    /// A chunk object didn't verify or decode.
    #[error(transparent)]
    Chunk(#[from] ChunkError),
    /// A commit uses a key epoch this device doesn't have.
    #[error("missing key for epoch {epoch}")]
    MissingKey {
        /// The epoch.
        epoch: u32,
    },
    /// An inbox item is sealed to an account KEM key epoch this device doesn't have.
    #[error("missing account KEM key for epoch {epoch}")]
    MissingAccountKey {
        /// The epoch.
        epoch: u32,
    },
    /// A record names a parent folder whose key this device doesn't know (DR-121).
    #[error("no key for parent folder {node:?}")]
    MissingNodeKey {
        /// The parent folder.
        node: oxisoft_drive_proto::NodeId,
    },
    /// A downloaded file doesn't match its content hash.
    #[error("downloaded content doesn't match its hash")]
    ContentMismatch,
    /// A photo without content: the server takes no inbox item without chunks.
    #[error("an empty photo can't go into the inbox")]
    EmptyPhoto,
    /// A photo or video with more chunks than the server takes in one inbox item: it waits
    /// for the normal sync on unlock instead (nothing was sent).
    #[error("{chunks} chunks, the server takes at most {max} per inbox item")]
    PhotoTooLarge {
        /// Chunks the content was cut into.
        chunks: usize,
        /// The server's limit.
        max: usize,
    },
    /// Another trusted device signed a head that shows the server forks or withholds this
    /// collection (DR-136): it is halted, nothing syncs until the user resumes it.
    #[error(
        "collection halted, the server serves a different chain than another device signed: {0:?}"
    )]
    Halted(crate::attest::Alarm),
    /// A chain backfill (DR-136) didn't end at the commit this device recorded at `seq`.
    #[error("chain backfill does not end at the recorded commit {seq}")]
    BackfillAnchor {
        /// The recorded sequence number.
        seq: oxisoft_drive_proto::Seq,
    },
    /// The served device list was refused (DR-137): the remembered list stays, nothing syncs
    /// until a later device list pass accepts a list.
    #[error(transparent)]
    DeviceList(#[from] crate::devices::DeviceListError),
    /// A device list pass needs the account's verifying key (`EngineConfig::account`).
    #[error("no account key to verify the device list with")]
    NoAccountKey,
    /// Other devices kept committing first; try again later.
    #[error("gave up after repeated commit conflicts")]
    TooManyRetries,
}
