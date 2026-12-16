//! The scanner: builds the local tree from the file system (core executor §1).

use std::collections::BTreeMap;

use oxisoft_drive_crypto::hash::KeyedHasher;
use oxisoft_drive_crypto::keys::IdKey;
use oxisoft_drive_proto::{ContentHash, Name};

use crate::model::{Base, BaseKind, LocalEntry, LocalTree, Stat};
use crate::path::RelPath;
use crate::traits::{FileSystem, FsEntry, FsError};

/// The engine's own folder at each synced root (decision X1); never scanned or synced.
pub const ENGINE_DIR: &str = ".oxidrive";
/// The folder marker inside it (sync protocol §10).
pub const MARKER: &str = "marker";

/// How much of a file is read per request while hashing.
const READ_BLOCK: usize = 1024 * 1024;

/// The scanned folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scan {
    /// Everything found (except the engine folder).
    pub local: LocalTree,
    /// Names the file system reported that can't be synced (not UTF-8, invalid names).
    pub unrepresentable: Vec<String>,
}

/// Whether `path` is the engine's own folder or inside it.
#[must_use]
pub fn is_engine_path(path: &RelPath) -> bool {
    path.components()
        .first()
        .is_some_and(|name| name.as_str() == ENGINE_DIR)
}

/// The marker path, `.oxidrive/marker`.
///
/// # Panics
///
/// Never: both names are fixed and valid.
#[must_use]
pub fn marker_path() -> RelPath {
    let engine = Name::new(ENGINE_DIR).unwrap_or_else(|_| unreachable!("valid constant"));
    let marker = Name::new(MARKER).unwrap_or_else(|_| unreachable!("valid constant"));
    RelPath::root().join(engine).join(marker)
}

/// Walks the folder. Files whose size or time differ from the base at the same path, and new
/// files, are hashed (keyed, whole file) so the reconciler can compare contents.
///
/// # Errors
///
/// File system failures. A file that disappears while being hashed is simply left out.
pub async fn scan<F: FileSystem>(fs: &F, base: &Base, id_key: &IdKey) -> Result<Scan, FsError> {
    let synced: BTreeMap<&RelPath, Stat> = base
        .values()
        .filter_map(|entry| match entry.kind {
            BaseKind::File { stat, .. } => Some((&entry.path, stat)),
            BaseKind::Folder { .. } => None,
        })
        .collect();
    let mut result = Scan::default();
    let mut pending = vec![RelPath::root()];
    while let Some(dir) = pending.pop() {
        let listing = match fs.list(&dir).await {
            Ok(listing) => listing,
            // Removed while scanning: it will show up as deleted.
            Err(FsError::NotFound) => continue,
            Err(error) => return Err(error),
        };
        result.unrepresentable.extend(
            listing
                .unrepresentable
                .into_iter()
                .map(|name| format!("{dir}/{name}")),
        );
        for entry in listing.entries {
            let path = dir.join(entry.name);
            if is_engine_path(&path) {
                continue;
            }
            match entry.entry {
                FsEntry::Folder { file_id } => {
                    result
                        .local
                        .insert(path.clone(), LocalEntry::Folder { file_id });
                    pending.push(path);
                }
                FsEntry::File(stat) => {
                    let unchanged = synced
                        .get(&path)
                        .is_some_and(|synced| synced.same_version(&stat));
                    let content = if unchanged {
                        None
                    } else {
                        match content_hash(fs, &path, stat.size, id_key).await {
                            Ok(hash) => Some(hash),
                            Err(FsError::NotFound) => continue,
                            Err(error) => return Err(error),
                        }
                    };
                    result
                        .local
                        .insert(path, LocalEntry::File { stat, content });
                }
            }
        }
    }
    Ok(result)
}

/// Keyed hash of a whole file, read in blocks.
///
/// # Errors
///
/// File system failures.
pub async fn content_hash<F: FileSystem>(
    fs: &F,
    path: &RelPath,
    size: u64,
    id_key: &IdKey,
) -> Result<ContentHash, FsError> {
    let mut hasher = KeyedHasher::new(id_key);
    let mut offset = 0;
    loop {
        let block = fs.read(path, offset, READ_BLOCK).await?;
        hasher.update(&block);
        offset += block.len() as u64;
        if block.len() < READ_BLOCK || offset >= size {
            break;
        }
    }
    Ok(ContentHash(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use std::future::{Future, ready};
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use oxisoft_drive_crypto::keys::CollectionKey;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    use super::*;
    use crate::reconcile::FsRules;
    use crate::traits::{DirList, TempId};

    /// The futures here never wait, so one poll finishes them.
    fn now<T>(future: impl Future<Output = T>) -> T {
        match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(value) => value,
            Poll::Pending => unreachable!("the test file system never waits"),
        }
    }

    /// One file, `data`, served in blocks; counts the reads.
    struct OneFile {
        data: Vec<u8>,
        reads: AtomicUsize,
    }

    fn unused<T>() -> std::future::Ready<Result<T, FsError>> {
        ready(Err(FsError::Io("not used by the scanner".into())))
    }

    impl FileSystem for OneFile {
        fn rules(&self) -> FsRules {
            FsRules::default()
        }
        fn list(&self, _: &RelPath) -> impl Future<Output = Result<DirList, FsError>> + Send {
            unused()
        }
        fn stat(
            &self,
            _: &RelPath,
        ) -> impl Future<Output = Result<Option<FsEntry>, FsError>> + Send {
            unused()
        }
        fn read(
            &self,
            _: &RelPath,
            offset: u64,
            len: usize,
        ) -> impl Future<Output = Result<Vec<u8>, FsError>> + Send {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(self.data.len());
            let end = start.saturating_add(len).min(self.data.len());
            ready(Ok(self.data[start..end].to_vec()))
        }
        fn create_dir(&self, _: &RelPath) -> impl Future<Output = Result<u64, FsError>> + Send {
            unused()
        }
        fn rename(
            &self,
            _: &RelPath,
            _: &RelPath,
        ) -> impl Future<Output = Result<(), FsError>> + Send {
            unused()
        }
        fn remove_file(
            &self,
            _: &RelPath,
            _: Stat,
        ) -> impl Future<Output = Result<(), FsError>> + Send {
            unused()
        }
        fn remove_dir(&self, _: &RelPath) -> impl Future<Output = Result<(), FsError>> + Send {
            unused()
        }
        fn create_temp(&self) -> impl Future<Output = Result<TempId, FsError>> + Send {
            unused()
        }
        fn append_temp(
            &self,
            _: TempId,
            _: &[u8],
        ) -> impl Future<Output = Result<(), FsError>> + Send {
            unused()
        }
        fn commit_temp(
            &self,
            _: TempId,
            _: &RelPath,
            _: Option<Stat>,
            _: i64,
            _: bool,
        ) -> impl Future<Output = Result<Stat, FsError>> + Send {
            unused()
        }
        fn discard_temp(&self, _: TempId) -> impl Future<Output = Result<(), FsError>> + Send {
            unused()
        }
    }

    fn id_key() -> IdKey {
        CollectionKey::generate(&mut ChaCha20Rng::from_seed([7; 32]), 1).id()
    }

    fn expected(key: &IdKey, data: &[u8]) -> ContentHash {
        ContentHash(KeyedHasher::new(key).update(data).finalize())
    }

    /// The block size, spelled out so a changed `READ_BLOCK` shows up as a different read count.
    const MIB: usize = 1 << 20;

    /// 2.5 MiB of non-repeating bytes, so a hash of the wrong range never matches.
    fn file() -> OneFile {
        let data = (0..MIB * 5 / 2)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        OneFile {
            data,
            reads: AtomicUsize::new(0),
        }
    }

    fn path() -> RelPath {
        RelPath::parse("a.bin").unwrap()
    }

    #[test]
    fn a_file_is_hashed_whole_in_one_megabyte_blocks() {
        let key = id_key();
        let fs = file();
        let size = fs.data.len() as u64;
        assert_eq!(
            now(content_hash(&fs, &path(), size, &key)).unwrap(),
            expected(&key, &fs.data)
        );
        // Three reads: two full blocks and the half block that ends it.
        assert_eq!(fs.reads.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn a_file_that_grew_since_its_stat_is_hashed_up_to_the_stat_size() {
        let key = id_key();
        let fs = file();
        let size = MIB as u64;
        // The stat said one block; the scan hashes what the stat describes and stops.
        assert_eq!(
            now(content_hash(&fs, &path(), size, &key)).unwrap(),
            expected(&key, &fs.data[..MIB])
        );
        assert_eq!(fs.reads.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_file_that_shrank_since_its_stat_ends_at_its_real_end() {
        let key = id_key();
        let fs = file();
        let size = fs.data.len() as u64 * 2;
        assert_eq!(
            now(content_hash(&fs, &path(), size, &key)).unwrap(),
            expected(&key, &fs.data)
        );
        assert_eq!(fs.reads.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn only_the_top_level_engine_folder_is_the_engine_path() {
        for engine in [".oxidrive", ".oxidrive/marker", ".oxidrive/tmp/x"] {
            assert!(is_engine_path(&RelPath::parse(engine).unwrap()), "{engine}");
        }
        for user in [
            "a.txt",
            "docs/.oxidrive",
            "docs/.oxidrive/marker",
            ".oxidrive2",
        ] {
            assert!(!is_engine_path(&RelPath::parse(user).unwrap()), "{user}");
        }
        assert_eq!(marker_path().to_string(), ".oxidrive/marker");
    }
}
