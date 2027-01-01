//! Where the daemon keeps this device's photo backup record (docs/ffi.md, stage 3e): one file
//! per collection in the data directory, `<collection id hex>.backup`, holding the
//! `BackupLedger::encode` record of `oxisoft-drive-ffi`'s backup module (the backup switch,
//! the last upload time, inbox item IDs and chunk epochs; no names or keys).
//!
//! Like the pins files: written atomically (a temporary file in the same directory, synced,
//! renamed over), the directory 0700 and the file 0600, since the record says when this user
//! uploaded. Errors are the name-free [`DriveError::Local`] texts: no path, collection ID or
//! OS message crosses into a front end.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use oxisoft_drive_ffi::DriveError;
use oxisoft_drive_ffi::backup::BackupStore;
use oxisoft_drive_proto::CollectionId;

use crate::config::{Paths, encode_hex};

/// The largest backup file read back. A record is at most 11 bytes plus 20 per inbox item,
/// so this allows over 800 000 items waiting for a claim; anything larger is damage.
const MAX_BACKUP_FILE: u64 = 16 * 1024 * 1024;

/// A [`BackupStore`] of files in one directory (the daemon's data directory).
#[derive(Debug, Clone)]
pub struct FileBackupStore {
    dir: PathBuf,
}

impl FileBackupStore {
    /// Backup files in `dir` (created 0700 on the first save).
    #[must_use]
    pub const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Backup files in the data directory of `paths`, next to the collections' indexes.
    #[must_use]
    pub fn for_paths(paths: &Paths) -> Self {
        Self::new(paths.data.clone())
    }

    /// The backup file of `collection`.
    #[must_use]
    pub fn path(&self, collection: CollectionId) -> PathBuf {
        backup_file(&self.dir, collection)
    }
}

/// `<dir>/<collection id hex>.backup`.
pub(crate) fn backup_file(dir: &Path, collection: CollectionId) -> PathBuf {
    dir.join(format!("{}.backup", encode_hex(collection.as_bytes())))
}

impl BackupStore for FileBackupStore {
    fn load(&self, collection: CollectionId) -> Result<Option<Vec<u8>>, DriveError> {
        let file = match std::fs::File::open(self.path(collection)) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(unreadable()),
        };
        let mut bytes = Vec::new();
        file.take(MAX_BACKUP_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| unreadable())?;
        if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_BACKUP_FILE) {
            return Err(DriveError::Local(
                "the stored backup record is too large".to_owned(),
            ));
        }
        Ok(Some(bytes))
    }

    fn save(&self, collection: CollectionId, ledger: &[u8]) -> Result<(), DriveError> {
        crate::secrets::write_private(&self.path(collection), &[ledger], true)
            .map_err(|_| DriveError::Local("the backup record could not be saved".to_owned()))
    }
}

fn unreadable() -> DriveError {
    DriveError::Local("the stored backup record could not be read".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collection(seed: u8) -> CollectionId {
        CollectionId::from_bytes([seed; 16])
    }

    fn local_text(error: &DriveError) -> String {
        match error {
            DriveError::Local(text) => text.clone(),
            other => panic!("expected Local, got {other:?}"),
        }
    }

    #[test]
    fn round_trips_replaces_and_keeps_collections_apart() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileBackupStore::new(dir.path().join("data"));
        assert_eq!(store.load(collection(1)).unwrap(), None);

        store.save(collection(1), b"one").unwrap();
        store.save(collection(2), b"two").unwrap();
        store.save(collection(1), b"newer").unwrap();
        assert_eq!(
            store.load(collection(1)).unwrap().as_deref(),
            Some(&b"newer"[..])
        );
        assert_eq!(
            store.load(collection(2)).unwrap().as_deref(),
            Some(&b"two"[..])
        );
        assert_eq!(
            store.path(collection(1)).file_name().unwrap(),
            "01010101010101010101010101010101.backup"
        );
        // Only the two records: the temporary file of each save was renamed over.
        assert_eq!(
            std::fs::read_dir(dir.path().join("data")).unwrap().count(),
            2
        );
    }

    #[test]
    fn a_ledger_round_trips_through_the_file() {
        use oxisoft_drive_ffi::backup::{load_ledger, update_ledger};
        let dir = tempfile::tempdir().unwrap();
        let store = FileBackupStore::new(dir.path().join("data"));
        assert!(!load_ledger(&store, collection(8)).unwrap().enabled());
        update_ledger(&store, collection(8), |ledger| ledger.set_enabled(true)).unwrap();
        assert!(load_ledger(&store, collection(8)).unwrap().enabled());
        // A damaged file is refused, and a change on top of it keeps the file as it was.
        std::fs::write(store.path(collection(8)), [1, 9]).unwrap();
        assert!(load_ledger(&store, collection(8)).is_err());
        assert!(update_ledger(&store, collection(8), |ledger| ledger.set_enabled(false)).is_err());
        assert_eq!(
            std::fs::read(store.path(collection(8))).unwrap(),
            vec![1, 9]
        );
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let store = FileBackupStore::new(dir.path().join("data"));
        store.save(collection(3), b"x").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&store.path(collection(3))), 0o600);
        assert_eq!(mode(&dir.path().join("data")), 0o700);
    }

    #[test]
    fn failures_name_no_path_or_collection() {
        let dir = tempfile::tempdir().unwrap();
        // The "directory" is a file: saving below it fails.
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"").unwrap();
        let saved = local_text(
            &FileBackupStore::new(blocker)
                .save(collection(4), b"x")
                .unwrap_err(),
        );
        // A backup path that is a directory cannot be read.
        let good = FileBackupStore::new(dir.path().join("data"));
        std::fs::create_dir_all(good.path(collection(5))).unwrap();
        let read = local_text(&good.load(collection(5)).unwrap_err());
        assert_eq!(saved, "the backup record could not be saved");
        assert_eq!(read, "the stored backup record could not be read");
        for text in [saved, read] {
            assert!(!text.contains(dir.path().to_str().unwrap()), "{text}");
            assert!(!text.contains("0505") && !text.contains("0404"), "{text}");
        }
    }

    #[test]
    fn refuses_an_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileBackupStore::new(dir.path().to_path_buf());
        let file = std::fs::File::create(store.path(collection(6))).unwrap();
        file.set_len(MAX_BACKUP_FILE + 1).unwrap();
        let text = local_text(&store.load(collection(6)).unwrap_err());
        assert_eq!(text, "the stored backup record is too large");
        // Exactly the limit still loads.
        file.set_len(MAX_BACKUP_FILE).unwrap();
        assert_eq!(
            store.load(collection(6)).unwrap().map(|b| b.len() as u64),
            Some(MAX_BACKUP_FILE)
        );
    }

    #[test]
    fn for_paths_uses_the_data_directory() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config: dir.path().join("config.toml"),
            data: dir.path().join("data"),
            socket: dir.path().join("daemon.sock"),
        };
        assert_eq!(
            FileBackupStore::for_paths(&paths).path(collection(7)),
            dir.path()
                .join("data")
                .join("07070707070707070707070707070707.backup")
        );
    }
}
