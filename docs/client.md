# The oxidrive client runtime: design notes

`crates/client` holds the real-world implementations the sans-I/O sync engine
(`crates/core`) runs on: the local folder, the index, the HTTP remote and the folder
watcher. This file records the choices behind each piece, so a reviewer can read the why
without digging through the code. **Status: early development.**

## Folder watcher (`watch.rs`, DR-112)

**Role.** The engine's scan stays the source of truth (core executor, section 1). The
watcher only tells the daemon *when* to run a sync pass and *where* to look. A missed
event costs a later sync, never data, so the watcher prefers "rescan everything" over
guessing.

**Backend.** `notify` 8.2, the platform's native API: inotify on Linux, `FSEvents` on
macOS, `ReadDirectoryChangesW` on Windows, one recursive watch on the folder root.
Not 9.x: it pulls `xxhash-rust` (BSL-1.0), which is not on the license allow list in
`deny.toml`. No polling fallback: if the native watch can't start (a missing folder,
Linux's inotify watch limit), `FolderWatcher::new` returns an error and the daemon can
fall back to periodic scans.

**Batching.** Events are collected into one `Changes` batch until the folder has been
quiet for the debounce time, or at the latest after `MAX_BATCH_FACTOR` (10) debounce
periods, so a folder that never goes quiet (a long copy, a build) still syncs regularly.
Empty batches (only access events, only the engine's own folder) are dropped and the
watcher keeps waiting. The timing is unit-tested with tokio's paused clock, so the tests
check exact batch boundaries without sleeping.

**Renames.** Both paths of a rename always land in `Changes::paths`. A `Rename` pair is
reported only when the platform links the two halves: one event with both paths, the
same tracker on the old-name and new-name halves (inotify cookie), or (Windows, no
tracker) an old-name half followed directly by its new-name half. Anything else is just
two changed paths: the engine's scan works out what happened.

**Rescan.** `Changes::rescan` is set for a kernel queue overflow, a backend error, an
event on the root itself, a path outside the root, or a name that isn't a valid synced
name. The daemon then scans the whole folder.

**Engine folder.** Events under `.oxidrive` (the engine's temporary files and state)
are left out, so the engine's own writes never wake the daemon.

## Device keystore (DR-116)

Not built yet. It needs a new on-disk format and a passphrase KDF, which is a crypto and
storage decision: the format proposal goes to Alex first (DR-116).
