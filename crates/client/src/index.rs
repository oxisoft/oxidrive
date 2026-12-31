//! [`SqliteIndex`]: core's [`IndexStore`] in a SQLite file, one per collection (client
//! foundation §3, decision L3).
//!
//! Entries are CBOR with fixed field numbers (decision B3), so core's types carry no
//! encoding. The database holds the decrypted metadata of a folder that is decrypted on this
//! disk anyway, and no keys.

use std::future::Future;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use minicbor::{Decode, Encode};
use oxisoft_drive_core::{
    Alarm, Attested, BaseEntry, BaseKind, FileMeta, IndexError, IndexState, IndexStore, IndexTxn,
    RelPath, RemoteEntry, RemoteKind, RemoteNode, Stat,
};
use oxisoft_drive_crypto::hash::Digest;
use oxisoft_drive_proto::api::Head;
use oxisoft_drive_proto::{
    ChunkRef, CommitHash, ContentHash, DeviceId, Name, NodeId, RecordKey, Version,
};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};

/// The entry encoding this code reads and writes.
const FORMAT: i64 = 1;
/// How long a writer waits for the lock.
const BUSY_TIMEOUT: Duration = Duration::from_secs(30);

/// A collection's index on this device.
#[derive(Debug, Clone)]
pub struct SqliteIndex {
    pool: SqlitePool,
}

fn index_error(error: impl std::fmt::Display) -> IndexError {
    IndexError(error.to_string())
}

impl SqliteIndex {
    /// Opens (creating if needed) the index at `path` and brings its schema up to date.
    ///
    /// # Errors
    ///
    /// [`IndexError`] if it can't be opened, or was written by a newer version.
    pub async fn open(path: &Path) -> Result<Self, IndexError> {
        create_private(path)?;
        let options = SqliteConnectOptions::from_str("sqlite:")
            .map_err(index_error)?
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(BUSY_TIMEOUT)
            // Freed rows are zeroed, so the names of deleted files don't linger in free pages
            // (DR-138, threat model "Client data on disk").
            .pragma("secure_delete", "ON");
        let pool = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await
            .map_err(index_error)?;
        // SQLite gives the -wal and -shm files the database's mode; files left by an older
        // version may still be wider.
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = path.as_os_str().to_owned();
            sidecar.push(suffix);
            restrict(Path::new(&sidecar))?;
        }
        sqlx::migrate!().run(&pool).await.map_err(index_error)?;
        let format = sqlx::query_scalar!("SELECT format FROM state WHERE one = 1")
            .fetch_one(&pool)
            .await
            .map_err(index_error)?;
        if format != FORMAT {
            return Err(IndexError(format!(
                "index format {format}, this version reads {FORMAT}"
            )));
        }
        Ok(Self { pool })
    }

    async fn load_now(&self) -> Result<IndexState, IndexError> {
        let mut connection = self.pool.acquire().await.map_err(index_error)?;
        let state = sqlx::query!("SELECT head_seq, head_hash, counter FROM state WHERE one = 1")
            .fetch_one(&mut *connection)
            .await
            .map_err(index_error)?;
        let head = match (state.head_seq, state.head_hash) {
            (Some(seq), Some(hash)) => Some(Head {
                seq: u64::try_from(seq).map_err(index_error)?,
                hash: CommitHash(digest(&hash)?),
            }),
            _ => None,
        };
        let mut loaded = IndexState {
            head,
            counter: u64::try_from(state.counter).map_err(index_error)?,
            ..IndexState::default()
        };
        for row in sqlx::query!("SELECT node, entry FROM base")
            .fetch_all(&mut *connection)
            .await
            .map_err(index_error)?
        {
            let entry: StoredBase = minicbor::decode(&row.entry).map_err(index_error)?;
            loaded.base.insert(node_id(&row.node)?, entry.into_core());
        }
        for row in sqlx::query!("SELECT node, entry FROM remote")
            .fetch_all(&mut *connection)
            .await
            .map_err(index_error)?
        {
            let entry: StoredRemote = minicbor::decode(&row.entry).map_err(index_error)?;
            loaded.remote.insert(node_id(&row.node)?, entry.into_core());
        }
        for row in sqlx::query!("SELECT seq, hash FROM chain")
            .fetch_all(&mut *connection)
            .await
            .map_err(index_error)?
        {
            loaded.chain.insert(
                u64::try_from(row.seq).map_err(index_error)?,
                CommitHash(digest(&row.hash)?),
            );
        }
        for row in sqlx::query!("SELECT device, seq, hash, time_ms FROM attested")
            .fetch_all(&mut *connection)
            .await
            .map_err(index_error)?
        {
            loaded.attested.insert(
                device_id(&row.device)?,
                Attested {
                    seq: u64::try_from(row.seq).map_err(index_error)?,
                    hash: CommitHash(digest(&row.hash)?),
                    time_ms: u64::try_from(row.time_ms).map_err(index_error)?,
                },
            );
        }
        loaded.halted = load_alarm(&mut connection).await?;
        loaded.devices = sqlx::query_scalar!("SELECT devices FROM device_list WHERE one = 1")
            .fetch_optional(&mut *connection)
            .await
            .map_err(index_error)?
            .map(|bytes| minicbor::decode(&bytes))
            .transpose()
            .map_err(index_error)?;
        Ok(loaded)
    }

    async fn apply_now(&self, txn: IndexTxn) -> Result<(), IndexError> {
        if txn.is_empty() {
            return Ok(());
        }
        let removes = !txn.remove.is_empty();
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(index_error)?;
        for (node, entry) in &txn.put {
            let (key, value) = (
                node.as_bytes().as_slice(),
                minicbor::to_vec(StoredBase::from_core(entry)).map_err(index_error)?,
            );
            sqlx::query!(
                "INSERT INTO base (node, entry) VALUES (?, ?)
                 ON CONFLICT (node) DO UPDATE SET entry = excluded.entry",
                key,
                value
            )
            .execute(&mut *tx)
            .await
            .map_err(index_error)?;
        }
        for node in &txn.remove {
            let key = node.as_bytes().as_slice();
            sqlx::query!("DELETE FROM base WHERE node = ?", key)
                .execute(&mut *tx)
                .await
                .map_err(index_error)?;
        }
        for (node, entry) in &txn.remote {
            let (key, value) = (
                node.as_bytes().as_slice(),
                minicbor::to_vec(StoredRemote::from_core(entry)).map_err(index_error)?,
            );
            sqlx::query!(
                "INSERT INTO remote (node, entry) VALUES (?, ?)
                 ON CONFLICT (node) DO UPDATE SET entry = excluded.entry",
                key,
                value
            )
            .execute(&mut *tx)
            .await
            .map_err(index_error)?;
        }
        if let Some(head) = txn.head {
            let (seq, hash) = (
                i64::try_from(head.seq).map_err(index_error)?,
                head.hash.0.as_bytes().as_slice(),
            );
            sqlx::query!(
                "UPDATE state SET head_seq = ?, head_hash = ? WHERE one = 1",
                seq,
                hash
            )
            .execute(&mut *tx)
            .await
            .map_err(index_error)?;
        }
        if let Some(counter) = txn.counter {
            let counter = i64::try_from(counter).map_err(index_error)?;
            sqlx::query!("UPDATE state SET counter = ? WHERE one = 1", counter)
                .execute(&mut *tx)
                .await
                .map_err(index_error)?;
        }
        put_chain_and_attestations(&mut tx, &txn).await?;
        if let Some(devices) = &txn.devices {
            let bytes = minicbor::to_vec(&**devices).map_err(index_error)?;
            sqlx::query!(
                "INSERT INTO device_list (one, devices) VALUES (1, ?)
                 ON CONFLICT (one) DO UPDATE SET devices = excluded.devices",
                bytes
            )
            .execute(&mut *tx)
            .await
            .map_err(index_error)?;
        }
        tx.commit().await.map_err(index_error)?;
        if removes {
            // The WAL still holds the pages as they were before the delete: copy the zeroed
            // pages into the database and cut the WAL to nothing (DR-138).
            sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
                .execute(&self.pool)
                .await
                .map_err(index_error)?;
        }
        Ok(())
    }
}

/// Creates the index file readable by its owner only (DR-138), or narrows an existing one.
///
/// On Windows the file inherits the ACL of the user's profile directory it lives in, which
/// already keeps other users out; there is no mode to set.
fn create_private(path: &Path) -> Result<(), IndexError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    drop(options.open(path).map_err(index_error)?);
    restrict(path)
}

/// Narrows `path` to owner read/write if it exists (unix; a no-op elsewhere).
#[cfg_attr(
    not(unix),
    expect(
        clippy::unnecessary_wraps,
        reason = "fallible on unix, where it sets the mode; one signature for every platform"
    )
)]
fn restrict(path: &Path) -> Result<(), IndexError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(index_error(error));
            }
            _ => {}
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

impl IndexStore for SqliteIndex {
    fn load(&self) -> impl Future<Output = Result<IndexState, IndexError>> + Send {
        self.load_now()
    }

    fn apply(&self, txn: IndexTxn) -> impl Future<Output = Result<(), IndexError>> + Send {
        self.apply_now(txn)
    }
}

/// Writes the chain hashes and attestations of `txn` (DR-136), inside the caller's transaction.
async fn put_chain_and_attestations(
    connection: &mut sqlx::SqliteConnection,
    txn: &IndexTxn,
) -> Result<(), IndexError> {
    for head in &txn.chain {
        let (seq, hash) = (
            i64::try_from(head.seq).map_err(index_error)?,
            head.hash.0.as_bytes().as_slice(),
        );
        sqlx::query!(
            "INSERT INTO chain (seq, hash) VALUES (?, ?)
             ON CONFLICT (seq) DO UPDATE SET hash = excluded.hash",
            seq,
            hash
        )
        .execute(&mut *connection)
        .await
        .map_err(index_error)?;
    }
    for (device, attested) in &txn.attested {
        let (key, seq, hash, time_ms) = (
            device.as_bytes().as_slice(),
            i64::try_from(attested.seq).map_err(index_error)?,
            attested.hash.0.as_bytes().as_slice(),
            i64::try_from(attested.time_ms).map_err(index_error)?,
        );
        sqlx::query!(
            "INSERT INTO attested (device, seq, hash, time_ms) VALUES (?, ?, ?, ?)
             ON CONFLICT (device) DO UPDATE
             SET seq = excluded.seq, hash = excluded.hash, time_ms = excluded.time_ms",
            key,
            seq,
            hash,
            time_ms
        )
        .execute(&mut *connection)
        .await
        .map_err(index_error)?;
    }
    if let Some(alarm) = &txn.halt {
        put_alarm(connection, alarm).await?;
    }
    Ok(())
}

/// Reads the stored alarm that halted the collection (DR-136), if any.
async fn load_alarm(connection: &mut sqlx::SqliteConnection) -> Result<Option<Alarm>, IndexError> {
    let Some(row) = sqlx::query!(
        "SELECT kind, device, seq, attested, ours_hash, ours_seq FROM alarm WHERE one = 1"
    )
    .fetch_optional(&mut *connection)
    .await
    .map_err(index_error)?
    else {
        return Ok(None);
    };
    let device = device_id(&row.device)?;
    let seq = u64::try_from(row.seq).map_err(index_error)?;
    let alarm = match (row.kind.as_str(), row.attested, row.ours_hash) {
        ("fork", Some(attested), Some(ours)) => Alarm::Fork {
            device,
            seq,
            attested: CommitHash(digest(&attested)?),
            ours: CommitHash(digest(&ours)?),
        },
        ("withheld", None, None) => Alarm::Withheld {
            device,
            seq,
            ours: row
                .ours_seq
                .map(u64::try_from)
                .transpose()
                .map_err(index_error)?,
        },
        (kind, _, _) => return Err(IndexError(format!("stored alarm of kind {kind} is broken"))),
    };
    Ok(Some(alarm))
}

/// Stores `alarm` as the one that halted the collection, replacing an earlier one (DR-136).
async fn put_alarm(
    connection: &mut sqlx::SqliteConnection,
    alarm: &Alarm,
) -> Result<(), IndexError> {
    let (kind, device, seq, attested, ours_hash, ours_seq) = match alarm {
        Alarm::Fork {
            device,
            seq,
            attested,
            ours,
        } => (
            "fork",
            device,
            *seq,
            Some(attested.0.as_bytes().to_vec()),
            Some(ours.0.as_bytes().to_vec()),
            None,
        ),
        Alarm::Withheld { device, seq, ours } => ("withheld", device, *seq, None, None, *ours),
    };
    let device = device.as_bytes().as_slice();
    let seq = i64::try_from(seq).map_err(index_error)?;
    let ours_seq = ours_seq
        .map(i64::try_from)
        .transpose()
        .map_err(index_error)?;
    sqlx::query!(
        "INSERT INTO alarm (one, kind, device, seq, attested, ours_hash, ours_seq)
         VALUES (1, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (one) DO UPDATE SET kind = excluded.kind, device = excluded.device,
         seq = excluded.seq, attested = excluded.attested, ours_hash = excluded.ours_hash,
         ours_seq = excluded.ours_seq",
        kind,
        device,
        seq,
        attested,
        ours_hash,
        ours_seq
    )
    .execute(&mut *connection)
    .await
    .map_err(index_error)?;
    Ok(())
}

fn digest(bytes: &[u8]) -> Result<Digest, IndexError> {
    let fixed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| IndexError(format!("{} bytes where a hash belongs", bytes.len())))?;
    Ok(Digest::from_bytes(fixed))
}

fn node_id(bytes: &[u8]) -> Result<NodeId, IndexError> {
    let fixed = bytes
        .try_into()
        .map_err(|_| IndexError(format!("{} bytes where a node ID belongs", bytes.len())))?;
    Ok(NodeId::from_bytes(fixed))
}

fn device_id(bytes: &[u8]) -> Result<DeviceId, IndexError> {
    let fixed = bytes
        .try_into()
        .map_err(|_| IndexError(format!("{} bytes where a device ID belongs", bytes.len())))?;
    Ok(DeviceId::from_bytes(fixed))
}

// ── the stored forms ────────────────────────────────────────────────────────────────

#[derive(Encode, Decode)]
struct StoredStat {
    #[n(0)]
    size: u64,
    #[n(1)]
    mtime_ms: i64,
    #[n(2)]
    file_id: u64,
    #[n(3)]
    executable: bool,
    #[n(4)]
    change: u64,
}

impl StoredStat {
    const fn from_core(stat: &Stat) -> Self {
        Self {
            size: stat.size,
            mtime_ms: stat.mtime_ms,
            file_id: stat.file_id,
            executable: stat.executable,
            change: stat.change,
        }
    }

    const fn into_core(self) -> Stat {
        Stat {
            size: self.size,
            mtime_ms: self.mtime_ms,
            file_id: self.file_id,
            executable: self.executable,
            change: self.change,
        }
    }
}

#[derive(Encode, Decode)]
enum StoredBaseKind {
    #[n(0)]
    File {
        #[n(0)]
        stat: StoredStat,
        #[n(1)]
        content: ContentHash,
    },
    #[n(1)]
    Folder {
        #[n(0)]
        file_id: u64,
    },
}

#[derive(Encode, Decode)]
struct StoredBase {
    #[n(0)]
    path: Vec<Name>,
    #[n(1)]
    kind: StoredBaseKind,
    #[n(2)]
    version: Version,
}

impl StoredBase {
    fn from_core(entry: &BaseEntry) -> Self {
        Self {
            path: entry.path.components().to_vec(),
            kind: match &entry.kind {
                BaseKind::File { stat, content } => StoredBaseKind::File {
                    stat: StoredStat::from_core(stat),
                    content: *content,
                },
                BaseKind::Folder { file_id } => StoredBaseKind::Folder { file_id: *file_id },
            },
            version: entry.version,
        }
    }

    fn into_core(self) -> BaseEntry {
        let path = self
            .path
            .into_iter()
            .fold(RelPath::root(), |path, name| path.join(name));
        BaseEntry {
            path,
            kind: match self.kind {
                StoredBaseKind::File { stat, content } => BaseKind::File {
                    stat: stat.into_core(),
                    content,
                },
                StoredBaseKind::Folder { file_id } => BaseKind::Folder { file_id },
            },
            version: self.version,
        }
    }
}

#[derive(Encode, Decode)]
enum StoredRemoteKind {
    #[n(0)]
    File {
        #[n(0)]
        content: ContentHash,
        #[n(1)]
        size: u64,
    },
    #[n(1)]
    Folder,
    #[n(2)]
    Deleted,
}

#[derive(Encode, Decode)]
struct StoredFileMeta {
    #[n(0)]
    chunks: Vec<ChunkRef>,
    #[n(1)]
    mtime_ms: i64,
    #[n(2)]
    executable: bool,
    #[n(3)]
    epoch: u32,
    /// Added by DR-124 (key rotation); absent in older indexes.
    #[n(4)]
    content_key: Option<RecordKey>,
}

#[derive(Encode, Decode)]
struct StoredRemote {
    #[n(0)]
    parent: Option<NodeId>,
    #[n(1)]
    name: Name,
    #[n(2)]
    kind: StoredRemoteKind,
    #[n(3)]
    version: Version,
    #[n(4)]
    file: Option<StoredFileMeta>,
    #[n(5)]
    key: Option<RecordKey>,
    #[n(6)]
    key_gen: u32,
}

impl StoredRemote {
    fn from_core(entry: &RemoteEntry) -> Self {
        let node = &entry.node;
        Self {
            parent: node.parent,
            name: node.name.clone(),
            kind: match &node.kind {
                RemoteKind::File { content, size } => StoredRemoteKind::File {
                    content: *content,
                    size: *size,
                },
                RemoteKind::Folder => StoredRemoteKind::Folder,
                RemoteKind::Deleted => StoredRemoteKind::Deleted,
            },
            version: node.version,
            file: entry.file.as_ref().map(|file| StoredFileMeta {
                chunks: file.chunks.clone(),
                mtime_ms: file.mtime_ms,
                executable: file.executable,
                epoch: file.epoch,
                content_key: file.content_key.clone(),
            }),
            key: entry.key.clone(),
            key_gen: entry.key_gen,
        }
    }

    fn into_core(self) -> RemoteEntry {
        RemoteEntry {
            node: RemoteNode {
                parent: self.parent,
                name: self.name,
                kind: match self.kind {
                    StoredRemoteKind::File { content, size } => RemoteKind::File { content, size },
                    StoredRemoteKind::Folder => RemoteKind::Folder,
                    StoredRemoteKind::Deleted => RemoteKind::Deleted,
                },
                version: self.version,
            },
            file: self.file.map(|file| FileMeta {
                chunks: file.chunks,
                mtime_ms: file.mtime_ms,
                executable: file.executable,
                epoch: file.epoch,
                content_key: file.content_key,
            }),
            key: self.key,
            key_gen: self.key_gen,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `restrict` skips a sidecar that doesn't exist yet but reports any other failure to set
    /// the mode (DR-148): an index left readable by others must not open silently.
    #[cfg(unix)]
    #[test]
    fn restrict_reports_every_failure_but_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(restrict(&dir.path().join("index.sqlite-wal")).is_ok());
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        // A path under a regular file fails with ENOTDIR, not NotFound.
        assert!(restrict(&file.join("index.sqlite")).is_err());
    }
}
