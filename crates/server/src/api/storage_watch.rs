//! Storage thresholds (DR-134, `docs/storage-usage.md` §3-§4): remembers which of the bands
//! 80/90/95/100 the server and each account were last seen in, and reports a crossing once,
//! in either direction, so the API can log it and send `Event::Storage`.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use oxisoft_drive_proto::AccountId;

/// The percentages where clients and the admin are told.
pub(crate) const THRESHOLDS: [u8; 4] = [80, 90, 95, 100];

/// The highest threshold `percent` reached; 0 under the first one or without a percentage.
#[must_use]
pub(crate) fn band(percent: Option<u8>) -> u8 {
    let percent = percent.unwrap_or(0);
    THRESHOLDS
        .iter()
        .copied()
        .filter(|&threshold| percent >= threshold)
        .max()
        .unwrap_or(0)
}

/// A band change: from, to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Crossing {
    pub(crate) from: u8,
    pub(crate) to: u8,
}

#[derive(Debug, Default)]
struct Bands {
    server: u8,
    /// Only accounts at 80% or more: everything else is band 0.
    accounts: HashMap<AccountId, u8>,
}

/// The last band of the server and of every account.
#[derive(Debug, Default)]
pub(crate) struct StorageWatch {
    bands: Mutex<Bands>,
}

impl StorageWatch {
    fn lock(&self) -> MutexGuard<'_, Bands> {
        self.bands.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the server's percentage; a crossing if its band changed (the first sighting
    /// counts from 0, so a server that starts full warns at once).
    pub(crate) fn server(&self, percent: Option<u8>) -> Option<Crossing> {
        let to = band(percent);
        let mut bands = self.lock();
        let from = std::mem::replace(&mut bands.server, to);
        (from != to).then_some(Crossing { from, to })
    }

    /// Records an account's percentage; a crossing if its band changed.
    pub(crate) fn account(&self, account: AccountId, percent: Option<u8>) -> Option<Crossing> {
        let to = band(percent);
        let mut bands = self.lock();
        let from = if to == 0 {
            bands.accounts.remove(&account)
        } else {
            bands.accounts.insert(account, to)
        }
        .unwrap_or(0);
        (from != to).then_some(Crossing { from, to })
    }
}

/// Logs a server crossing once: `warn` up to 80 and 90, `error` up to 95 and 100, `info` on
/// the way down.
pub(crate) fn log_server_crossing(crossing: Crossing, percent: Option<u8>) {
    let percent = percent.unwrap_or(0);
    if crossing.to < crossing.from {
        tracing::info!(
            percent,
            below = crossing.from,
            "server storage use went down"
        );
    } else if crossing.to >= 95 {
        tracing::error!(
            percent,
            threshold = crossing.to,
            "server storage almost full: uploads are refused at 100%"
        );
    } else {
        tracing::warn!(
            percent,
            threshold = crossing.to,
            "server storage filling up"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(byte: u8) -> AccountId {
        AccountId::from_bytes([byte; 16])
    }

    #[test]
    fn band_is_the_highest_threshold_reached() {
        for (percent, expected) in [
            (None, 0),
            (Some(0), 0),
            (Some(79), 0),
            (Some(80), 80),
            (Some(89), 80),
            (Some(90), 90),
            (Some(94), 90),
            (Some(95), 95),
            (Some(99), 95),
            (Some(100), 100),
            (Some(255), 100),
        ] {
            assert_eq!(band(percent), expected, "{percent:?}");
        }
    }

    #[test]
    fn server_crossings_are_reported_once_in_both_directions() {
        let watch = StorageWatch::default();
        assert_eq!(watch.server(Some(50)), None);
        assert_eq!(watch.server(Some(81)), Some(Crossing { from: 0, to: 80 }));
        assert_eq!(watch.server(Some(85)), None);
        assert_eq!(
            watch.server(Some(100)),
            Some(Crossing { from: 80, to: 100 })
        );
        assert_eq!(watch.server(Some(100)), None);
        assert_eq!(watch.server(Some(91)), Some(Crossing { from: 100, to: 90 }));
        assert_eq!(watch.server(None), Some(Crossing { from: 90, to: 0 }));
        assert_eq!(watch.server(None), None);
    }

    #[test]
    fn a_server_that_starts_full_crosses_at_once() {
        let watch = StorageWatch::default();
        assert_eq!(watch.server(Some(96)), Some(Crossing { from: 0, to: 95 }));
    }

    #[test]
    fn accounts_are_tracked_apart_and_forgotten_under_80() {
        let watch = StorageWatch::default();
        assert_eq!(
            watch.account(account(1), Some(90)),
            Some(Crossing { from: 0, to: 90 })
        );
        assert_eq!(watch.account(account(2), Some(10)), None);
        assert_eq!(watch.account(account(1), Some(92)), None);
        assert_eq!(
            watch.account(account(2), Some(80)),
            Some(Crossing { from: 0, to: 80 })
        );
        assert_eq!(
            watch.account(account(1), Some(5)),
            Some(Crossing { from: 90, to: 0 })
        );
        assert!(!watch.lock().accounts.contains_key(&account(1)));
        assert_eq!(watch.account(account(1), None), None);
        assert_eq!(watch.lock().accounts.len(), 1);
    }
}
