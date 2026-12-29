# Storage usage and full-disk handling (DR-134)

Status: design, before code. Source: Alex's request in the OxiDrive room (2026-12-27): users
must see how full the server is, so nobody gets stuck on new files. Client behaviour comes from
oxidrive-app `docs/architecture.md` ("Storage warning", approved 2026-12-27); the app side is
DR-135.

## What is wrong today

- The server only knows the account quota. A disk that fills up first fails a blob write with an
  I/O error (`Internal`, 500), and the metadata database may be the next thing that cannot
  write. Nothing warns the admin before that.
- There is no way for a client to ask how full anything is.
- `QuotaExceeded` is sent as HTTP 507. The client maps every status >= 500 to
  `ServerError::Unavailable`, so a full account is retried with backoff for ever: a retry storm
  that can never succeed.

## 1. Two numbers: account and server

**Account:** `used_bytes` and `quota_bytes` of the account (already stored). Unlimited quota is
`u64::MAX`; the account then has no percentage of its own.

**Server:** the volume that holds the blob store, measured with `statvfs` (rustix) on Unix and
`GetDiskFreeSpaceExW` on Windows, on the blob root directory. A blob store without a volume of
its own (the in-memory store of the tests, a future object store) reports nothing, and only the
account number applies.

**Reserve:** the server keeps `max(reserve_percent of total, reserve_min)` free, by default 2% or
1 GiB, whichever is larger, so the metadata database (SQLite next to the blobs, or PostgreSQL
logs on the same disk) never runs out of space. Configurable:

```toml
[storage]
reserve_percent = 2
reserve_min = "1 GiB"
```

The usable size of the server is `total - reserve`, and its percentage is
`used / (total - reserve)` with `used = total - free`. So 100% is exactly the point where the
server starts refusing uploads, and what clients show matches what happens.

**One percentage for the user:** the higher of the account and the server percentage, with the
source (`account` or `server`), so the banner can say which one is full. Rounded down to whole
percent, except that anything at or past the limit is 100.

## 2. Who sees what

The account's own bytes are the user's data: every signed-in device gets them.

The server's size is the admin's business. A normal account gets the server percentage only
(whole percent). An account the admin marked as admin gets bytes too:

```sh
oxidrive-server user admin 3f2a on     # or off; shown in `user list`
```

This is a flag on the account row (SQLite + PostgreSQL migration, conformance case). It grants
nothing else: there is still no admin API and no admin login (R3). Inbox sessions (DR-123) keep
their own `GET /v1/inbox/quota` and learn nothing new.

## 3. API

`GET /v1/storage` (device session) returns:

```text
StorageUsage {
  account_used: u64,
  account_quota: u64,          // u64::MAX = unlimited
  server_percent: Option<u8>,  // None: the store has no volume to measure
  server_bytes: Option<ServerBytes { used: u64, usable: u64, total: u64 }>,  // admins only
}
```

`StorageUsage::level()` (in proto, shared by every client) returns `(percent, source)` as in §1.

New error `ErrorCode::StorageFull` (n = 11, HTTP 507), next to `QuotaExceeded`. Both mean: do
not retry this upload now; nothing is wrong with the request.

New event on `GET /v1/events`:

```text
Event::Storage { account_percent: Option<u8>, server_percent: Option<u8> }   // n = 6
```

Sent when a value crosses 80, 90, 95 or 100 in either direction: an account crossing goes to that
account's sockets, a server crossing to every socket. Clients refresh their banner from it
without polling; admins call `GET /v1/storage` for bytes. A newly opened socket gets one
`Storage` event at once when either value is at 80 or more, so a client that was offline still
learns it.

## 4. Server behaviour

- Free space is measured at most once every 5 seconds (cached); every chunk write checks
  `free - size >= reserve` against the cache minus what was written since the measurement.
  Below that: `ServiceError::StorageFull`, nothing written. Same check for inbox chunk uploads
  and for `missing` (a lease is refused when chunks are missing and the server is full, as for
  quota today).
- Commits, deletes, sign-in and downloads keep working on a full server: they are small, the
  reserve is there for them, and deleting is how users free space.
- A background check every minute (and each measurement) compares the server percentage with
  80/90/95/100 and, on a crossing, logs once (`warn` at 80 and 90, `error` at 95 and 100, `info`
  on the way down) and sends the event.
- `oxidrive-server fsck` prints a storage line (used, usable, reserve, percent) and a warning at
  80% and 90%. Its exit code still means integrity only.
- `QuotaExceeded` behaviour is unchanged; it also triggers the account events.

## 5. Client engine

- `ServerError` gets `QuotaExceeded` and `StorageFull` (mapped before the >= 500 rule, so they
  are never `Unavailable`).
- The upload pass stops at the first such error and reports `Outcome::Full { source }`. Local
  changes stay in the queue (index unchanged, nothing dropped); downloads, deletes, new folders,
  moves and renames of unchanged files (no chunk to send) and remote changes keep syncing.
- No backoff retries while full. Uploads resume when a `Storage` event shows the value under
  100, after a local delete was committed, or on a slow re-check (`GET /v1/storage` every
  10 minutes) in case an event was missed.
- The daemon reports it in `oxidrive status` and to the desktop notifier (one notification per
  threshold); the banner rules (5 points or 7 days for a closed yellow banner) live in the apps.
- As built (daemon `schedule.rs`): a pass that ends full is `PassOutcome::Full`, not a failure
  (no backoff); the folder shows `uploads paused: ...` with the source in `oxidrive status`
  (`state: full`, `storage: account|server` in `--json`). `Trigger::StorageFreed` (the event
  socket's `Storage` event under 100) or `FULL_RECHECK` (10 min) without one lets the uploads
  through on the next pass; the re-check simply tries the upload (one refused request per
  10 min if still full) instead of a separate `GET /v1/storage`. Entering the full state logs
  one warning per episode: that log line is the notifier hook until the desktop notifier exists.

## 6. Tests

- proto: frozen CBOR vectors for `StorageUsage`, `Event::Storage`, `ErrorCode::StorageFull`;
  `level()` unit + proptest (rounding, unlimited quota, `None` server, 100 at the limit).
- server: reserve maths, cache + written-since accounting, refusal before the blob write,
  crossings up and down sent once, admin vs normal view, on SQLite and PostgreSQL; a fake volume
  (`BlobStore::space`) so tests control free space.
- client: 507 + `StorageFull` / `QuotaExceeded` map to the new errors, not `Unavailable`.
- core: the pass stops, queue intact, resume on event, no request storm while full.
- sim: a "disk full" fault switched on and off mid-run: no data loss, bounded requests while
  full, everything converges once space returns.
  As built (`crates/sim`, own random stream so older seeds keep their timelines): about half
  the epochs fill the server (quota or disk) at a random tick and free it later or before the
  settle; each paused device resumes at once (event) or only at the settle (missed event, slow
  re-check). Bound checked on every plain sync of a paused device while full: at most one
  refused chunk request. The sim found that a file with the same size and time as its base
  (clock jumped back) passed the "unchanged" test, so every such file cost one refused
  request per pass; the engine now sends nothing more in a pass once content was refused.
- cargo-mutants on the diff, 0 missed; CI on Linux and Windows.

## Work order

1. This note.
2. proto types, error, event, vectors.
3. store: admin flag; `BlobStore::space` + volume measurement (Unix + Windows).
4. service: reserve, refusal, usage, crossings, events, logs; fsck line.
5. routes + client call + CLI `user admin`.
6. core: `QuotaExceeded`/`StorageFull` errors, paused uploads, resume.
7. daemon status + notifier hook.
8. sim fault + invariants.
9. mutants, CI, merge.
