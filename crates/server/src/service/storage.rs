//! Storage usage and full-disk handling (DR-134, `docs/storage-usage.md` §1-§4): the server
//! keeps a reserve free on the blob store's volume, refuses uploads that would eat into it,
//! and tells accounts how full they and the server are.

use oxisoft_drive_crypto::CryptoRng;
use oxisoft_drive_proto::AccountId;
use oxisoft_drive_proto::api::{ServerBytes, StorageUsage, storage_percent};
use oxisoft_drive_server_store::MetaStore;

use super::{Clock, Service, ServiceError};
use crate::blob::{BlobStore, Space};

/// How long one measurement of the volume is trusted (§4).
pub const SPACE_CACHE_MS: u64 = 5_000;

/// Quotas from here up are unlimited: the stores' signed 64-bit integers keep `u64::MAX` as
/// `i64::MAX`.
const UNLIMITED_STORED: u64 = i64::MAX.unsigned_abs();

/// The server's volume as the service sees it: measured, less the reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerStorage {
    /// The volume's size.
    pub total: u64,
    /// Bytes in use (`total - available`), including what was written since the measurement.
    pub used: u64,
    /// What the server keeps free: `max(reserve_percent of total, reserve_min)`, at most
    /// `total`.
    pub reserve: u64,
    /// Bytes uploads may fill: `total - reserve`.
    pub usable: u64,
    /// `used / usable` in whole percent; 100 = uploads are refused.
    pub percent: u8,
}

impl ServerStorage {
    /// The volume `space` under the reserve settings.
    #[must_use]
    pub fn new(space: Space, reserve_percent: u8, reserve_min: u64) -> Self {
        let reserve = reserve(space.total, reserve_percent, reserve_min);
        let used = space.total.saturating_sub(space.available);
        let usable = space.total - reserve;
        Self {
            total: space.total,
            used,
            reserve,
            usable,
            percent: storage_percent(used, usable),
        }
    }

    /// Bytes the server may still write before it reaches the reserve.
    #[must_use]
    pub const fn room(&self) -> u64 {
        self.usable.saturating_sub(self.used)
    }
}

/// `max(percent of total, min)`, capped at `total`.
#[must_use]
pub fn reserve(total: u64, percent: u8, min: u64) -> u64 {
    let share = u128::from(total) * u128::from(percent.min(100)) / 100;
    // share <= total, so it fits.
    u64::try_from(share).unwrap_or(total).max(min).min(total)
}

/// One measurement of the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Measurement {
    /// When.
    at: u64,
    /// What; `None` = the store has no volume.
    space: Option<Space>,
}

/// The last measurement and what was written since.
#[derive(Debug, Default)]
pub(super) struct SpaceCache {
    measured: Option<Measurement>,
    /// Bytes stored since the measurement.
    written: u64,
}

impl SpaceCache {
    /// The measurement if still fresh at `now`, less what was written since; `None` =
    /// measure again.
    fn fresh(&self, now: u64) -> Option<Measurement> {
        let measured = self.measured?;
        (now.saturating_sub(measured.at) < SPACE_CACHE_MS && now >= measured.at).then(|| {
            Measurement {
                at: measured.at,
                space: measured.space.map(|space| Space {
                    total: space.total,
                    available: space.available.saturating_sub(self.written),
                }),
            }
        })
    }
}

impl<M, B, C, R> Service<M, B, C, R>
where
    M: MetaStore,
    B: BlobStore,
    C: Clock,
    R: CryptoRng + Send,
{
    fn space_cache(&self) -> std::sync::MutexGuard<'_, SpaceCache> {
        self.space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The server's volume now (cached for [`SPACE_CACHE_MS`]); `None` if the blob store
    /// has no volume to measure.
    ///
    /// # Errors
    ///
    /// [`ServiceError::Blob`] if measuring fails.
    pub async fn server_storage(&self) -> Result<Option<ServerStorage>, ServiceError> {
        let now = self.clock.now_ms();
        let cached = self.space_cache().fresh(now);
        let space = if let Some(cached) = cached {
            cached.space
        } else {
            let space = self.blobs.space().await?;
            let mut cache = self.space_cache();
            cache.measured = Some(Measurement { at: now, space });
            cache.written = 0;
            space
        };
        Ok(space.map(|space| {
            ServerStorage::new(
                space,
                self.settings.reserve_percent,
                self.settings.reserve_min,
            )
        }))
    }

    /// Refuses with [`ServiceError::StorageFull`] unless the server can store `size` more
    /// bytes (at least one) above its reserve.
    pub(super) async fn ensure_room(&self, size: u64) -> Result<(), ServiceError> {
        match self.server_storage().await? {
            Some(storage) if storage.room() < size.max(1) => Err(ServiceError::StorageFull),
            _ => Ok(()),
        }
    }

    /// Counts `size` bytes stored since the last measurement.
    pub(super) fn wrote(&self, size: u64) {
        let mut cache = self.space_cache();
        cache.written = cache.written.saturating_add(size);
    }

    /// How full the account and the server are (`GET /v1/storage`): bytes of the server only
    /// for accounts marked as admin.
    ///
    /// # Errors
    ///
    /// [`ServiceError::NotFound`], [`ServiceError::Disabled`], store and blob failures.
    pub async fn storage_usage(&self, account: AccountId) -> Result<StorageUsage, ServiceError> {
        let row = self.active_account(account).await?;
        let server = self.server_storage().await?;
        Ok(StorageUsage {
            account_used: row.used_bytes,
            // The databases keep `unlimited` (u64::MAX) as i64::MAX; the wire says u64::MAX.
            account_quota: if row.quota_bytes >= UNLIMITED_STORED {
                u64::MAX
            } else {
                row.quota_bytes
            },
            server_percent: server.map(|server| server.percent),
            server_bytes: server.filter(|_| row.admin).map(|server| ServerBytes {
                used: server.used,
                usable: server.usable,
                total: server.total,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    #[test]
    fn reserve_is_the_larger_of_share_and_minimum_capped_at_total() {
        assert_eq!(reserve(100 * GIB, 2, GIB), 2 * GIB);
        assert_eq!(reserve(10 * GIB, 2, GIB), GIB);
        assert_eq!(reserve(GIB / 2, 2, GIB), GIB / 2);
        assert_eq!(reserve(1000, 0, 0), 0);
        assert_eq!(reserve(1000, 200, 0), 1000);
        assert_eq!(reserve(u64::MAX, 100, 0), u64::MAX);
        assert_eq!(reserve(1000, 2, 0), 20);
        assert_eq!(reserve(1049, 2, 0), 20);
        assert_eq!(reserve(1050, 2, 0), 21);
    }

    #[test]
    fn server_storage_counts_against_total_less_reserve() {
        let storage = ServerStorage::new(
            Space {
                total: 1000,
                available: 300,
            },
            10,
            0,
        );
        assert_eq!(
            storage,
            ServerStorage {
                total: 1000,
                used: 700,
                reserve: 100,
                usable: 900,
                percent: 77,
            }
        );
        assert_eq!(storage.room(), 200);
        // Exactly at the reserve: 100%, no room.
        let full = ServerStorage::new(
            Space {
                total: 1000,
                available: 100,
            },
            10,
            0,
        );
        assert_eq!((full.percent, full.room()), (100, 0));
        // Past it (root wrote on): still 100, no room, no underflow.
        let past = ServerStorage::new(
            Space {
                total: 1000,
                available: 10,
            },
            10,
            0,
        );
        assert_eq!((past.percent, past.room(), past.used), (100, 0, 990));
        // A volume reporting more available than total (odd file systems) is empty.
        let odd = ServerStorage::new(
            Space {
                total: 1000,
                available: 2000,
            },
            10,
            0,
        );
        assert_eq!((odd.used, odd.percent, odd.room()), (0, 0, 900));
    }

    #[test]
    fn the_cache_is_fresh_for_five_seconds_and_subtracts_writes() {
        let space = Space {
            total: 1000,
            available: 500,
        };
        let mut cache = SpaceCache::default();
        assert_eq!(cache.fresh(0), None);
        cache.measured = Some(Measurement {
            at: 10_000,
            space: Some(space),
        });
        cache.written = 120;
        let space_at = |cache: &SpaceCache, now| cache.fresh(now).map(|fresh| fresh.space);
        assert_eq!(
            space_at(&cache, 10_000),
            Some(Some(Space {
                total: 1000,
                available: 380,
            }))
        );
        assert!(cache.fresh(10_000 + SPACE_CACHE_MS - 1).is_some());
        assert_eq!(cache.fresh(10_000 + SPACE_CACHE_MS), None);
        // A clock that went back measures again.
        assert_eq!(cache.fresh(9_999), None);
        cache.written = 900;
        assert_eq!(
            space_at(&cache, 10_001),
            Some(Some(Space {
                total: 1000,
                available: 0,
            }))
        );
        cache.measured = Some(Measurement {
            at: 10_000,
            space: None,
        });
        assert_eq!(space_at(&cache, 10_001), Some(None));
    }
}
