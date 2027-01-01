//! Photo backup status over the inbox (DR-125 stage 3, docs/ffi.md; inbox: DR-123,
//! docs/photo-inbox.md).
//!
//! While locked, a phone uploads photos into its library's inbox and keeps a local list of
//! what it sent ([`Uploaded`]). That list is all a locked device can know: an inbox session
//! cannot list the inbox, not even its own items. [`BackupLedger`] is that list plus the
//! backup switch and the time of the last upload, and [`BackupLedger::status`] turns it into
//! the [`BackupStatus`] the app shows. On unlock, after the claim pass, the app runs the
//! core's `Engine::check_uploads` over [`BackupLedger::uploads`] and hands the answer to
//! [`BackupLedger::apply_check`]: claimed items leave the list, missing ones (dropped by the
//! server, or expired before their last chunk) leave it too and come back to the app, which
//! uploads those photos again through the normal sync.
//!
//! The ledger holds item IDs, chunk epochs and times only: no photo name, no local asset ID,
//! no key. The device keeps it in a [`BackupStore`] (one record per library collection,
//! [`BackupLedger::encode`] form).

use std::collections::BTreeMap;
use std::sync::Mutex;

use oxisoft_drive_core::{
    EngineError, InboxUploadApi, InboxUploader, Photo, ServerError, UploadCheck, Uploaded,
};
use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_proto::{CollectionId, ID_LEN, InboxItemId};

use crate::{BackupStatus, DriveError};

/// This device's photo backup record for one library collection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupLedger {
    enabled: bool,
    last_upload_ms: Option<u64>,
    /// Uploaded and not yet seen claimed: item -> the chunk epoch it was sealed under.
    pending: BTreeMap<InboxItemId, u32>,
}

impl BackupLedger {
    /// An empty ledger: backup off, nothing uploaded.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether backup is turned on.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Turns backup on or off. Turning it off keeps the pending items: photos already in the
    /// inbox still get claimed and checked.
    pub const fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Records one finished upload at `now_ms` (milliseconds since the Unix epoch). The last
    /// upload time never goes back, so a clock step backwards can't hide a later upload.
    pub fn record(&mut self, upload: &Uploaded, now_ms: u64) {
        self.pending.insert(upload.item, upload.chunk_epoch);
        self.last_upload_ms = Some(self.last_upload_ms.map_or(now_ms, |last| last.max(now_ms)));
    }

    /// The uploads not seen claimed yet, for `Engine::check_uploads`.
    #[must_use]
    pub fn uploads(&self) -> Vec<Uploaded> {
        self.pending
            .iter()
            .map(|(item, chunk_epoch)| Uploaded {
                item: *item,
                chunk_epoch: *chunk_epoch,
                chunks_sent: 0,
            })
            .collect()
    }

    /// Applies the unlock check: claimed and missing items leave the list, waiting ones stay.
    /// Returns the missing items, whose photos the app uploads again through the normal sync
    /// (and tells the user the server lost them). Items the check doesn't name are kept.
    pub fn apply_check(&mut self, check: &UploadCheck) -> Vec<InboxItemId> {
        for item in &check.claimed {
            self.pending.remove(item);
        }
        check
            .missing
            .iter()
            .copied()
            .filter(|item| self.pending.remove(item).is_some())
            .collect()
    }

    /// The status the app shows: `waiting` is the app's own count of photos not uploaded yet
    /// (its queue of local assets, which this crate never sees).
    #[must_use]
    pub fn status(&self, waiting: u32) -> BackupStatus {
        BackupStatus {
            enabled: self.enabled,
            waiting,
            in_inbox: u32::try_from(self.pending.len()).unwrap_or(u32::MAX),
            last_upload: self
                .last_upload_ms
                .map(|ms| i64::try_from(ms / 1000).unwrap_or(i64::MAX)),
        }
    }

    /// The stored form, version 1: the version byte, `1`/`0` for the backup switch, `1` and
    /// the last upload time (u64 big endian, milliseconds) or `0` when there was none, then
    /// per pending item its ID ([`ID_LEN`] bytes) and chunk epoch (u32 big endian), by
    /// ascending item ID. IDs, epochs and a time only: no names, no keys.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(11 + self.pending.len() * (ID_LEN + 4));
        bytes.push(LEDGER_VERSION);
        bytes.push(u8::from(self.enabled));
        match self.last_upload_ms {
            Some(ms) => {
                bytes.push(1);
                bytes.extend_from_slice(&ms.to_be_bytes());
            }
            None => bytes.push(0),
        }
        for (item, epoch) in &self.pending {
            bytes.extend_from_slice(item.as_bytes());
            bytes.extend_from_slice(&epoch.to_be_bytes());
        }
        bytes
    }

    /// Reads the [`BackupLedger::encode`] form. Only the canonical form is accepted (known
    /// version, flags `0` or `1`, whole entries, item IDs strictly ascending), so one ledger
    /// has one encoding.
    ///
    /// # Errors
    ///
    /// [`DriveError::Local`] for anything else (damaged or foreign data).
    pub fn decode(bytes: &[u8]) -> Result<Self, DriveError> {
        let damaged = || DriveError::Local("the backup record is damaged".to_owned());
        let [version, enabled, has_last, rest @ ..] = bytes else {
            return Err(damaged());
        };
        if *version != LEDGER_VERSION {
            return Err(damaged());
        }
        let enabled = flag(*enabled).ok_or_else(damaged)?;
        let (last_upload_ms, entries) = if flag(*has_last).ok_or_else(damaged)? {
            let (ms, entries) = rest.split_first_chunk::<8>().ok_or_else(damaged)?;
            (Some(u64::from_be_bytes(*ms)), entries)
        } else {
            (None, rest)
        };
        let (entries, tail) = entries.as_chunks::<ENTRY_LEN>();
        if !tail.is_empty() {
            return Err(damaged());
        }
        let mut pending = BTreeMap::new();
        let mut last: Option<InboxItemId> = None;
        for entry in entries {
            let (id, epoch) = entry.split_at(ID_LEN);
            let item = InboxItemId::from_bytes(id.try_into().map_err(|_| damaged())?);
            if last.is_some_and(|last| last >= item) {
                return Err(damaged());
            }
            last = Some(item);
            pending.insert(
                item,
                u32::from_be_bytes(epoch.try_into().map_err(|_| damaged())?),
            );
        }
        Ok(Self {
            enabled,
            last_upload_ms,
            pending,
        })
    }
}

const fn flag(byte: u8) -> Option<bool> {
    match byte {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// The version byte of [`BackupLedger::encode`].
const LEDGER_VERSION: u8 = 1;
/// One pending item in the stored form: its ID and its chunk epoch.
const ENTRY_LEN: usize = ID_LEN + 4;

/// Where a front end keeps this device's [`BackupLedger`], one record per library collection
/// (the mobile app its own storage; the daemon a file). Not secret, but it says when the user
/// took photos, so a store keeps it on the device.
pub trait BackupStore: Send + Sync {
    /// The stored [`BackupLedger::encode`] bytes of `collection`, or `None`.
    ///
    /// # Errors
    ///
    /// [`DriveError::Local`] if the store fails.
    fn load(&self, collection: CollectionId) -> Result<Option<Vec<u8>>, DriveError>;

    /// Replaces the stored bytes of `collection`; a failed save keeps the earlier ones.
    ///
    /// # Errors
    ///
    /// [`DriveError::Local`] if the store fails.
    fn save(&self, collection: CollectionId, ledger: &[u8]) -> Result<(), DriveError>;
}

/// A [`BackupStore`] in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryBackupStore {
    records: Mutex<BTreeMap<CollectionId, Vec<u8>>>,
}

impl BackupStore for MemoryBackupStore {
    fn load(&self, collection: CollectionId) -> Result<Option<Vec<u8>>, DriveError> {
        let records = self.records.lock().map_err(|_| poisoned())?;
        Ok(records.get(&collection).cloned())
    }

    fn save(&self, collection: CollectionId, ledger: &[u8]) -> Result<(), DriveError> {
        let mut records = self.records.lock().map_err(|_| poisoned())?;
        records.insert(collection, ledger.to_vec());
        Ok(())
    }
}

fn poisoned() -> DriveError {
    DriveError::Local("the backup store lock is poisoned".to_owned())
}

/// The ledger of `collection` from `store` (nothing stored = an empty ledger, backup off).
///
/// # Errors
///
/// [`DriveError::Local`] if the store fails or holds damaged data.
pub fn load_ledger(
    store: &impl BackupStore,
    collection: CollectionId,
) -> Result<BackupLedger, DriveError> {
    store.load(collection)?.map_or_else(
        || Ok(BackupLedger::new()),
        |bytes| BackupLedger::decode(&bytes),
    )
}

/// Loads the ledger of `collection`, applies `change` and stores the result; returns what
/// `change` returned. A failed load stores nothing.
///
/// # Errors
///
/// [`DriveError::Local`] if the store fails or holds damaged data.
pub fn update_ledger<T>(
    store: &impl BackupStore,
    collection: CollectionId,
    change: impl FnOnce(&mut BackupLedger) -> T,
) -> Result<T, DriveError> {
    let mut ledger = load_ledger(store, collection)?;
    let out = change(&mut ledger);
    store.save(collection, &ledger.encode())?;
    Ok(out)
}

/// The mobile upload path: uploads `photo` into the inbox of `uploader`'s collection and
/// records it in that collection's ledger, so the backup status counts it and the unlock
/// check looks for it.
///
/// The ledger is read before anything is sent: a damaged record stops the upload, so no photo
/// goes out that the device could not account for. Whether backup is on is the app's call
/// (it reads [`BackupLedger::status`] before it queues photos); this function uploads what it
/// is given. If the upload succeeds but the record cannot be stored, the error says so: the
/// item still reaches the library through the next claim pass, only the status misses it.
///
/// # Errors
///
/// [`DriveError::Local`] if the ledger is damaged or cannot be stored, or the photo is empty,
/// too large for one inbox item or cannot be sealed; [`DriveError::Full`] if the account or the
/// server is full; [`DriveError::Refused`] if the server refuses the item;
/// [`DriveError::Transport`] if it cannot be reached. No error names the photo.
pub async fn upload_photo<A: InboxUploadApi, R: CryptoRng>(
    store: &impl BackupStore,
    uploader: &InboxUploader,
    api: &A,
    rng: &mut R,
    photo: Photo<'_>,
    now_ms: u64,
) -> Result<Uploaded, DriveError> {
    let collection = uploader.target().collection;
    let mut ledger = load_ledger(store, collection)?;
    let sent = uploader
        .upload(api, rng, photo, now_ms)
        .await
        .map_err(|error| upload_error(&error))?;
    ledger.record(&sent, now_ms);
    store.save(collection, &ledger.encode()).map_err(|_| {
        DriveError::Local("the photo was uploaded but the backup record was not stored".to_owned())
    })?;
    Ok(sent)
}

/// A name-free [`DriveError`] for a failed inbox upload. The server's own reason text is
/// dropped: it may echo a host or a request, and errors end up in logs.
fn upload_error(error: &EngineError) -> DriveError {
    let local = |reason: &str| DriveError::Local(reason.to_owned());
    match error {
        EngineError::Server(ServerError::QuotaExceeded | ServerError::StorageFull) => {
            DriveError::Full
        }
        EngineError::Server(ServerError::Unavailable(_)) => {
            DriveError::Transport("the inbox could not be reached".to_owned())
        }
        EngineError::Server(ServerError::KeyEpochMoved) => {
            DriveError::Refused("the library key moved on: unlock to refresh".to_owned())
        }
        EngineError::Server(_) => DriveError::Refused("the inbox refused the photo".to_owned()),
        EngineError::EmptyPhoto => local("the photo is empty"),
        EngineError::PhotoTooLarge { .. } => {
            local("the photo is larger than the server takes in one inbox item")
        }
        EngineError::Chunk(_) | EngineError::Proto(_) => local("the photo could not be sealed"),
        _ => local("the photo upload failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(n: u8) -> InboxItemId {
        InboxItemId::from_bytes([n; ID_LEN])
    }

    fn uploaded(n: u8, epoch: u32) -> Uploaded {
        Uploaded {
            item: item(n),
            chunk_epoch: epoch,
            chunks_sent: 3,
        }
    }

    #[test]
    fn status_counts_pending_items_and_the_last_upload() {
        let mut ledger = BackupLedger::new();
        assert_eq!(
            ledger.status(4),
            BackupStatus {
                enabled: false,
                waiting: 4,
                in_inbox: 0,
                last_upload: None
            }
        );
        ledger.set_enabled(true);
        ledger.record(&uploaded(2, 0), 5_000_999);
        ledger.record(&uploaded(1, 1), 3_000);
        // The same item again (a retry that reused the record) counts once.
        ledger.record(&uploaded(2, 0), 6_000_500);
        let status = ledger.status(0);
        assert!(status.enabled);
        assert_eq!(status.in_inbox, 2);
        // Never back, whole seconds.
        assert_eq!(status.last_upload, Some(6_000));
        let uploads = ledger.uploads();
        assert_eq!(
            uploads
                .iter()
                .map(|u| (u.item, u.chunk_epoch))
                .collect::<Vec<_>>(),
            vec![(item(1), 1), (item(2), 0)]
        );
    }

    #[test]
    fn the_unlock_check_drops_claimed_and_returns_missing() {
        let mut ledger = BackupLedger::new();
        for n in 1..=4 {
            ledger.record(&uploaded(n, 0), 1_000);
        }
        let missing = ledger.apply_check(&UploadCheck {
            claimed: vec![item(1), item(9)],
            waiting: vec![item(2)],
            // item(8) was never on this list: not returned.
            missing: vec![item(3), item(8)],
        });
        assert_eq!(missing, vec![item(3)]);
        // item(2) waits, item(4) was not named: both stay.
        assert_eq!(
            ledger.uploads().iter().map(|u| u.item).collect::<Vec<_>>(),
            vec![item(2), item(4)]
        );
        assert_eq!(ledger.status(0).in_inbox, 2);
        // Turning backup off keeps what is in the inbox.
        ledger.set_enabled(false);
        assert_eq!(ledger.status(0).in_inbox, 2);
    }

    #[test]
    fn the_stored_form_round_trips_and_is_canonical() {
        let empty = BackupLedger::new();
        assert_eq!(empty.encode(), vec![1, 0, 0]);
        assert_eq!(BackupLedger::decode(&empty.encode()).ok(), Some(empty));

        let mut ledger = BackupLedger::new();
        ledger.set_enabled(true);
        ledger.record(&uploaded(7, 3), 0x0102_0304_0506);
        ledger.record(&uploaded(5, 0x0A0B_0C0D), 10);
        let bytes = ledger.encode();
        assert_eq!(bytes.len(), 3 + 8 + 2 * ENTRY_LEN);
        assert_eq!(&bytes[..11], &[1, 1, 1, 0, 0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(&bytes[11..11 + ID_LEN], &[5; ID_LEN]);
        assert_eq!(
            &bytes[11 + ID_LEN..11 + ENTRY_LEN],
            &[0x0A, 0x0B, 0x0C, 0x0D]
        );
        assert_eq!(BackupLedger::decode(&bytes).ok(), Some(ledger.clone()));

        let bad = |bytes: &[u8]| BackupLedger::decode(bytes).is_err();
        assert!(bad(&[]));
        assert!(bad(&[1, 0]));
        assert!(bad(&[2, 0, 0]), "unknown version");
        assert!(bad(&[1, 2, 0]), "switch not 0/1");
        assert!(bad(&[1, 0, 2]), "time flag not 0/1");
        assert!(bad(&[1, 0, 1, 0, 0, 0]), "short time");
        assert!(bad(&bytes[..bytes.len() - 1]), "partial entry");
        // Items out of order, or twice.
        let mut swapped = bytes[..11].to_vec();
        swapped.extend_from_slice(&bytes[11 + ENTRY_LEN..]);
        swapped.extend_from_slice(&bytes[11..11 + ENTRY_LEN]);
        assert!(bad(&swapped));
        let mut twice = bytes[..11 + ENTRY_LEN].to_vec();
        twice.extend_from_slice(&bytes[11..11 + ENTRY_LEN]);
        assert!(bad(&twice));
        // The error names nothing.
        assert_eq!(
            BackupLedger::decode(&[9]).err().map(|e| e.to_string()),
            Some(DriveError::Local("the backup record is damaged".to_owned()).to_string())
        );
    }

    #[test]
    fn the_store_keeps_one_ledger_per_collection() {
        let store = MemoryBackupStore::default();
        let library = CollectionId::from_bytes([1; ID_LEN]);
        let other = CollectionId::from_bytes([2; ID_LEN]);
        assert_eq!(load_ledger(&store, library).ok(), Some(BackupLedger::new()));
        let added = update_ledger(&store, library, |ledger| {
            ledger.set_enabled(true);
            ledger.record(&uploaded(1, 0), 2_000);
            ledger.status(0).in_inbox
        });
        assert_eq!(added.ok(), Some(1));
        let loaded = load_ledger(&store, library).ok();
        assert_eq!(
            loaded
                .map(|l| l.status(3))
                .map(|s| (s.enabled, s.waiting, s.in_inbox, s.last_upload)),
            Some((true, 3, 1, Some(2)))
        );
        assert_eq!(load_ledger(&store, other).ok(), Some(BackupLedger::new()));
        // Damaged data is refused and a change on top of it stores nothing.
        assert!(store.save(other, &[1, 7]).is_ok());
        assert!(update_ledger(&store, other, |ledger| ledger.set_enabled(true)).is_err());
        assert_eq!(store.load(other).ok().flatten(), Some(vec![1, 7]));
    }

    /// A locked phone's inbox session that takes every item at once, or fails with `fail`.
    #[derive(Default)]
    struct FakeInbox {
        fail: Option<ServerError>,
        created: Mutex<usize>,
    }

    impl InboxUploadApi for FakeInbox {
        fn create_inbox_item(
            &self,
            _item: &oxisoft_drive_proto::Signed<oxisoft_drive_proto::InboxItem>,
        ) -> impl Future<Output = Result<(), ServerError>> + Send {
            let result = self.fail.clone().map_or(Ok(()), Err);
            if result.is_ok()
                && let Ok(mut created) = self.created.lock()
            {
                *created += 1;
            }
            std::future::ready(result)
        }

        fn put_inbox_chunk(
            &self,
            _item: InboxItemId,
            _chunk: oxisoft_drive_proto::ChunkId,
            _object: Vec<u8>,
        ) -> impl Future<Output = Result<bool, ServerError>> + Send {
            std::future::ready(Ok(true))
        }

        fn inbox_quota(&self) -> impl Future<Output = Result<u64, ServerError>> + Send {
            std::future::ready(Ok(u64::MAX))
        }
    }

    /// A store whose saves fail.
    struct ReadOnlyStore;

    impl BackupStore for ReadOnlyStore {
        fn load(&self, _collection: CollectionId) -> Result<Option<Vec<u8>>, DriveError> {
            Ok(None)
        }

        fn save(&self, _collection: CollectionId, _ledger: &[u8]) -> Result<(), DriveError> {
            Err(DriveError::Local("read only".to_owned()))
        }
    }

    const LIBRARY: CollectionId = CollectionId::from_bytes([5; ID_LEN]);

    fn uploader() -> InboxUploader {
        use oxisoft_drive_crypto::keys::AccountKemKey;
        use oxisoft_drive_crypto::sign::SigningKey;
        use rand_core::SeedableRng;
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x44; 32]);
        let target = oxisoft_drive_proto::InboxTarget {
            account: oxisoft_drive_proto::AccountId::from_bytes([1; ID_LEN]),
            collection: LIBRARY,
            device: oxisoft_drive_proto::DeviceId::from_bytes([2; ID_LEN]),
            kem_epoch: 0,
            chunk_epoch: 3,
        };
        let params = oxisoft_drive_chunking::ChunkParams::new(64, 256, 1024)
            .unwrap_or_else(|_| unreachable!("valid chunk params"));
        InboxUploader::new(
            target,
            AccountKemKey::generate(&mut rng).public_key(),
            SigningKey::generate(&mut rng),
            params,
        )
    }

    async fn send(
        store: &impl BackupStore,
        inbox: &FakeInbox,
        content: &[u8],
        now_ms: u64,
    ) -> Result<Uploaded, DriveError> {
        use rand_core::SeedableRng;
        // A fresh item ID per upload time.
        let mut seed = [0x55; 32];
        seed[..8].copy_from_slice(&now_ms.to_le_bytes());
        let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed);
        let name = oxisoft_drive_proto::Name::new("IMG_0001.jpg")
            .unwrap_or_else(|_| unreachable!("valid name"));
        let photo = Photo {
            name: &name,
            kind: oxisoft_drive_proto::InboxKind::Photo,
            mtime_ms: 1,
            taken_ms: None,
            content,
        };
        upload_photo(store, &uploader(), inbox, &mut rng, photo, now_ms).await
    }

    #[tokio::test]
    async fn an_upload_is_recorded_in_its_collections_ledger() {
        let store = MemoryBackupStore::default();
        let inbox = FakeInbox::default();
        assert!(update_ledger(&store, LIBRARY, |ledger| ledger.set_enabled(true)).is_ok());
        let first = send(&store, &inbox, &[7; 900], 4_000).await;
        let Ok(first) = first else {
            panic!("upload failed: {first:?}")
        };
        assert_eq!(first.chunk_epoch, 3);
        let second = send(&store, &inbox, &[8; 300], 9_000).await;
        assert!(second.is_ok());
        let ledger = load_ledger(&store, LIBRARY).ok();
        let status = ledger.as_ref().map(|l| l.status(0));
        assert_eq!(
            status.map(|s| (s.enabled, s.in_inbox, s.last_upload)),
            Some((true, 2, Some(9)))
        );
        // The unlock check gets exactly what was sent (item ID + chunk epoch).
        assert!(
            ledger
                .map(|l| l.uploads())
                .is_some_and(|u| u.iter().any(|x| x.item == first.item && x.chunk_epoch == 3))
        );
        // The record names no photo.
        let bytes = store.load(LIBRARY).ok().flatten().unwrap_or_default();
        assert!(!bytes.windows(3).any(|w| w == b"IMG"));
    }

    #[tokio::test]
    async fn a_damaged_ledger_stops_the_upload_before_anything_is_sent() {
        let store = MemoryBackupStore::default();
        assert!(store.save(LIBRARY, &[1, 9]).is_ok());
        let inbox = FakeInbox::default();
        assert!(matches!(
            send(&store, &inbox, &[7; 900], 1).await,
            Err(DriveError::Local(_))
        ));
        assert_eq!(inbox.created.lock().map(|c| *c).ok(), Some(0));
        assert_eq!(store.load(LIBRARY).ok().flatten(), Some(vec![1, 9]));
    }

    #[tokio::test]
    async fn failed_uploads_record_nothing_and_name_nothing() {
        let cases = [
            (Some(ServerError::QuotaExceeded), DriveError::Full),
            (Some(ServerError::StorageFull), DriveError::Full),
            (
                Some(ServerError::Unavailable(
                    "https://drive.example/IMG_0001.jpg".into(),
                )),
                DriveError::Transport("the inbox could not be reached".to_owned()),
            ),
            (
                Some(ServerError::Rejected("IMG_0001.jpg refused".into())),
                DriveError::Refused("the inbox refused the photo".to_owned()),
            ),
            (
                Some(ServerError::KeyEpochMoved),
                DriveError::Refused("the library key moved on: unlock to refresh".to_owned()),
            ),
        ];
        for (fail, expected) in cases {
            let store = MemoryBackupStore::default();
            let inbox = FakeInbox {
                fail,
                ..FakeInbox::default()
            };
            let error = send(&store, &inbox, &[7; 900], 1).await.err();
            assert_eq!(error.as_ref(), Some(&expected));
            assert!(error.is_some_and(|e| !e.to_string().contains("IMG")));
            assert_eq!(store.load(LIBRARY).ok().flatten(), None);
        }
        let store = MemoryBackupStore::default();
        assert_eq!(
            send(&store, &FakeInbox::default(), &[], 1).await.err(),
            Some(DriveError::Local("the photo is empty".to_owned()))
        );
        assert_eq!(store.load(LIBRARY).ok().flatten(), None);
    }

    #[tokio::test]
    async fn an_unstored_record_is_reported() {
        assert_eq!(
            send(&ReadOnlyStore, &FakeInbox::default(), &[7; 900], 1)
                .await
                .err(),
            Some(DriveError::Local(
                "the photo was uploaded but the backup record was not stored".to_owned()
            ))
        );
    }
}
