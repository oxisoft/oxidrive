//! Where the daemon keeps this device's offline pins (docs/ffi.md, stage 3b): one file per
//! collection in the data directory, `<collection id hex>.pins`, holding the
//! `Pins::encode` record of `oxisoft-drive-ffi`'s tree module (node IDs only, no names or
//! keys).
//!
//! Writes are atomic (a temporary file in the same directory, synced, renamed over), the
//! directory is 0700 and the file 0600, so a crash leaves the earlier pins and no other user
//! learns what this one keeps offline. Errors are the name-free [`DriveError::Local`] texts:
//! no path, collection ID or OS message crosses into a front end.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use oxisoft_drive_ffi::DriveError;
use oxisoft_drive_ffi::tree::PinStore;
use oxisoft_drive_proto::CollectionId;

use crate::config::{Paths, encode_hex};

/// The largest pins file read back. A record is 2 bytes plus 16 per pinned node, so this
/// allows about a million pins; anything larger is damage, not pins.
const MAX_PINS_FILE: u64 = 16 * 1024 * 1024;

/// A [`PinStore`] of files in one directory (the daemon's data directory).
#[derive(Debug, Clone)]
pub struct FilePinStore {
    dir: PathBuf,
}

impl FilePinStore {
    /// Pins files in `dir` (created 0700 on the first save).
    #[must_use]
    pub const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Pins files in the data directory of `paths`, next to the collections' indexes.
    #[must_use]
    pub fn for_paths(paths: &Paths) -> Self {
        Self::new(paths.data.clone())
    }

    /// The pins file of `collection`.
    #[must_use]
    pub fn path(&self, collection: CollectionId) -> PathBuf {
        pins_file(&self.dir, collection)
    }
}

/// `<dir>/<collection id hex>.pins`.
pub(crate) fn pins_file(dir: &Path, collection: CollectionId) -> PathBuf {
    dir.join(format!("{}.pins", encode_hex(collection.as_bytes())))
}

impl PinStore for FilePinStore {
    fn load(&self, collection: CollectionId) -> Result<Option<Vec<u8>>, DriveError> {
        let file = match std::fs::File::open(self.path(collection)) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(unreadable()),
        };
        let mut bytes = Vec::new();
        file.take(MAX_PINS_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| unreadable())?;
        if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_PINS_FILE) {
            return Err(DriveError::Local(
                "the stored pins are too large".to_owned(),
            ));
        }
        Ok(Some(bytes))
    }

    fn save(&self, collection: CollectionId, pins: &[u8]) -> Result<(), DriveError> {
        crate::secrets::write_private(&self.path(collection), &[pins], true)
            .map_err(|_| DriveError::Local("the pins could not be saved".to_owned()))
    }
}

fn unreadable() -> DriveError {
    DriveError::Local("the stored pins could not be read".to_owned())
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
        let store = FilePinStore::new(dir.path().join("data"));
        assert_eq!(store.load(collection(1)).unwrap(), None);

        store.save(collection(1), b"one").unwrap();
        store.save(collection(2), b"two").unwrap();
        assert_eq!(
            store.load(collection(1)).unwrap().as_deref(),
            Some(&b"one"[..])
        );
        assert_eq!(
            store.load(collection(2)).unwrap().as_deref(),
            Some(&b"two"[..])
        );

        store.save(collection(1), b"newer").unwrap();
        assert_eq!(
            store.load(collection(1)).unwrap().as_deref(),
            Some(&b"newer"[..])
        );
        assert_eq!(
            store.path(collection(1)).file_name().unwrap(),
            "01010101010101010101010101010101.pins"
        );
        // Only the two records: the temporary file of each save was renamed over.
        assert_eq!(
            std::fs::read_dir(dir.path().join("data")).unwrap().count(),
            2
        );
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let store = FilePinStore::new(dir.path().join("data"));
        store.save(collection(3), b"x").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&store.path(collection(3))), 0o600);
        assert_eq!(mode(&dir.path().join("data")), 0o700);
    }

    #[test]
    fn failures_name_no_path_or_collection() {
        let dir = tempfile::tempdir().unwrap();
        // The "directory" is a file: saving and reading below it both fail.
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"").unwrap();
        let store = FilePinStore::new(blocker.clone());
        let saved = local_text(&store.save(collection(4), b"x").unwrap_err());
        // A pins path that is a directory cannot be read.
        let good = FilePinStore::new(dir.path().join("data"));
        std::fs::create_dir_all(good.path(collection(5))).unwrap();
        let read = local_text(&good.load(collection(5)).unwrap_err());
        for text in [saved, read] {
            assert!(
                !text.contains("blocker") && !text.contains("data"),
                "{text}"
            );
            assert!(!text.contains("0505") && !text.contains("0404"), "{text}");
            assert!(!text.contains(dir.path().to_str().unwrap()), "{text}");
        }
    }

    #[test]
    fn refuses_an_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = FilePinStore::new(dir.path().to_path_buf());
        let file = std::fs::File::create(store.path(collection(6))).unwrap();
        file.set_len(MAX_PINS_FILE + 1).unwrap();
        let text = local_text(&store.load(collection(6)).unwrap_err());
        assert_eq!(text, "the stored pins are too large");
        // Exactly the limit still loads.
        file.set_len(MAX_PINS_FILE).unwrap();
        assert_eq!(
            store.load(collection(6)).unwrap().map(|b| b.len() as u64),
            Some(MAX_PINS_FILE)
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
        let store = FilePinStore::for_paths(&paths);
        assert_eq!(
            store.path(collection(7)),
            dir.path()
                .join("data")
                .join("07070707070707070707070707070707.pins")
        );
    }
}
