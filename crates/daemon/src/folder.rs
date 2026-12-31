//! One synced folder on real disks: the engine of a configured folder, built from the keys
//! [`crate::account::open_folder`] returns, its folder ([`OsFs`]), its index file
//! ([`SqliteIndex`] at [`Paths::index`]) and the server ([`HttpServer`] over the device's
//! session), wrapped in an [`EnginePass`] for [`crate::schedule::run_folder`].

use std::path::Path;

use oxisoft_drive_client::http::HttpServer;
use oxisoft_drive_client::{OsFs, SqliteIndex};
use oxisoft_drive_core::{
    Clock, ConflictTag, Engine, EngineConfig, EngineError, FsError, IndexError, MassDeleteBrake,
};
use oxisoft_drive_proto::CollectionId;

use crate::account::FolderKeys;
use crate::config::Paths;
use crate::pass::EnginePass;
use crate::secrets::{OsRng, os_rng};

/// The wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            })
    }
}

/// The engine of one folder on this device.
pub type FolderEngine = Engine<OsFs, HttpServer, SqliteIndex, SystemClock, OsRng>;

/// The pass the scheduler runs for one folder.
pub type FolderPass = EnginePass<OsFs, HttpServer, SqliteIndex, SystemClock, OsRng>;

/// Why a folder's engine couldn't be opened.
#[derive(Debug, thiserror::Error)]
pub enum FolderError {
    /// The data directory (indexes) can't be created.
    #[error("the data directory can't be created: {0}")]
    DataDir(std::io::Error),
    /// The folder can't be opened (missing, not a directory, no access).
    #[error("the folder can't be opened: {0}")]
    Folder(FsError),
    /// The index file can't be opened or read.
    #[error("the folder's index can't be opened: {0}")]
    Index(IndexError),
    /// The engine refused its index or couldn't mark the folder.
    #[error("the folder's engine can't start: {0}")]
    Engine(EngineError),
}

/// The text a conflict copy carries for a moment, in UTC: `conflict 2026-09-29 14.30 laptop`
/// (the file becomes `report (conflict 2026-09-29 14.30 laptop).txt`). Characters a file name
/// can't hold are dropped from the device name.
pub fn conflict_tag(device: &str) -> ConflictTag {
    let device: String = device
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':' | '(' | ')'))
        .collect();
    let device = device.trim().to_owned();
    Box::new(move |ms| {
        let stamp = utc_minute(ms);
        if device.is_empty() {
            format!("conflict {stamp}")
        } else {
            format!("conflict {stamp} {device}")
        }
    })
}

/// `YYYY-MM-DD HH.MM` in UTC for milliseconds since the Unix epoch.
fn utc_minute(ms: u64) -> String {
    let minutes = ms / 60_000;
    let (hour, minute) = ((minutes / 60) % 24, minutes % 60);
    let days = i64::try_from(minutes / (60 * 24)).unwrap_or(i64::MAX / 2);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}.{minute:02}")
}

/// The Gregorian date of a day count since 1970-01-01 (Howard Hinnant's `civil_from_days`).
const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "day 1..=31 and month 1..=12 fit"
    )]
    let (day, month) = (
        (doy - (153 * mp + 2) / 5 + 1) as u32,
        if mp < 10 { mp + 3 } else { mp - 9 } as u32,
    );
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// The engine config of `collection` from its opened keys. No ignore rules yet beyond the
/// engine's own `.oxidrive/`; the default mass-delete brake; the account's device list
/// keeps deciding which devices are trusted.
#[must_use]
pub fn engine_config(collection: CollectionId, keys: FolderKeys, device: &str) -> EngineConfig {
    EngineConfig {
        collection,
        signing_key: keys.signing_key,
        keys: keys.keys,
        trusted: keys.trusted,
        chunk_params: keys.config.chunk_params,
        conflict_tag: conflict_tag(device),
        is_ignored: Box::new(|_, _| false),
        brake: MassDeleteBrake::default(),
        account: Some(keys.account),
    }
}

/// Opens the engine of the folder at `root` syncing `collection` and marks the folder as
/// synced (`.oxidrive/`), ready for [`crate::schedule::run_folder`].
///
/// # Errors
///
/// [`FolderError`] when the folder, its index or the engine can't be opened.
pub async fn open_pass(
    paths: &Paths,
    root: &Path,
    collection: CollectionId,
    keys: FolderKeys,
    device: &str,
) -> Result<FolderPass, FolderError> {
    let server = HttpServer::new(std::sync::Arc::clone(&keys.session));
    let fs = OsFs::open(root).map_err(FolderError::Folder)?;
    std::fs::create_dir_all(&paths.data).map_err(FolderError::DataDir)?;
    let index = SqliteIndex::open(&paths.index(&collection))
        .await
        .map_err(FolderError::Index)?;
    let engine = Engine::open(
        fs,
        server,
        index,
        SystemClock,
        os_rng(),
        engine_config(collection, keys, device),
    )
    .await
    .map_err(FolderError::Engine)?;
    engine.init_folder().await.map_err(FolderError::Engine)?;
    Ok(EnginePass::new(engine))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_minutes_match_known_dates() {
        assert_eq!(utc_minute(0), "1970-01-01 00.00");
        // 2026-09-29 14:30:59 UTC.
        assert_eq!(utc_minute(1_790_692_259_000), "2026-09-29 14.30");
        // 2000-02-29 23:59 UTC (leap day, century leap year).
        assert_eq!(utc_minute(951_868_740_000), "2000-02-29 23.59");
        // 2027-01-01 00:00 UTC.
        assert_eq!(utc_minute(1_798_761_600_000), "2027-01-01 00.00");
    }

    #[test]
    fn the_conflict_tag_names_the_moment_and_the_device() {
        let tag = conflict_tag("laptop");
        assert_eq!(tag(1_790_692_259_000), "conflict 2026-09-29 14.30 laptop");
        // Characters a name can't hold are dropped; an empty name leaves just the moment.
        assert_eq!(
            conflict_tag(" my/lap:top (2)\n")(0),
            "conflict 1970-01-01 00.00 mylaptop 2"
        );
        assert_eq!(conflict_tag("/:()")(0), "conflict 1970-01-01 00.00");
    }

    #[test]
    fn the_system_clock_is_after_2026() {
        assert!(SystemClock.now_ms() > 1_767_225_600_000);
    }
}
