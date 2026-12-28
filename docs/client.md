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

## Daemon and command line (`crates/daemon`, DR-113)

No design document existed for this step, so the choices below come from the existing
code (core engine, client runtime, server binary). They are open for review: none of them
changes a wire format, the server protocol, a stored sync format or the crypto.

**Two binaries, one crate.** `oxidrived` runs in the background and does all the work;
`oxidrive` is a thin client that sends it one request and prints the answer. Only the
daemon opens the index, the config and the keys, so two processes never race on them and
the CLI needs no privileges of its own. Both build from `crates/daemon` so they always
speak the same version of the local protocol.

**Local socket.** The CLI talks to the daemon over a Unix domain socket on Linux and macOS
and a named pipe on Windows (both in tokio, no new dependency):

- Linux: `$XDG_RUNTIME_DIR/oxidrive/daemon.sock`, else `<data dir>/daemon.sock`.
- macOS: `~/Library/Application Support/oxidrive/daemon.sock`.
- Windows: `\\.\pipe\oxidrive-<user name>`, remote clients rejected, default ACL (the
  creating user and SYSTEM).

The socket's directory is created with mode 0700 and the socket with 0600: the file
permissions are the access control, there is no token. One request per connection:
one line of JSON in, one line of JSON out (`{"v":1,"cmd":"status"}`). JSON because it is
local, small, readable in a debugger and already in the workspace (`serde_json`); the `v`
field lets a newer CLI give a clear "restart the daemon" error instead of a parse failure.
This protocol is private to the two binaries and carries no stability promise.

**Config and state.** One TOML file, `<config dir>/oxidrive/client.toml` (as the server
has `server.toml`): the server origin, an optional certificate pin (`Trust`), and the
synced folders (path + collection ID). The daemon writes it, atomically (temp file +
rename); the CLI changes it only through requests, so a hand edit is picked up on the next
start and never half-read. Each folder's index is a `SqliteIndex` file per collection
under `<data dir>/oxidrive/`. Directories come
from the platform conventions (XDG on Linux, `~/Library` on macOS, `%APPDATA%` on Windows),
overridable with `--config` / `OXIDRIVE_CONFIG` for tests and headless setups.

**Keys.** The device identity and the account/collection keys go through a small
`SecretStore` trait in the daemon. DR-116 provides the real store (keyring / passphrase
file, its format is Alex's decision); until it lands the daemon only has the in-memory
store used by tests, so a signed-up device lasts one daemon run. DR-113 does not
invent a key file.

**Sync loop.** One task per folder, each owning its `Engine` (`OsFs` + `HttpServer` +
`SqliteIndex`). A pass (`Engine::sync_once`) runs when any trigger fires:

- the folder watcher reports a `Changes` batch (debounced, see above);
- the event socket reports a remote change for that collection, or reconnects (a
  missed event is covered by syncing after every reconnect);
- a periodic timer (10 minutes, and every minute while the event socket is down), the
  safety net for missed events and for folders where the watcher could not start;
- `oxidrive sync` from the CLI.

Passes never overlap: a trigger during a pass marks the folder dirty and one more pass
follows. The engine's scan is the source of truth, so the triggers only decide *when*.

**Offline and errors.** A failed pass is retried with exponential backoff from 1 s to
5 minutes with jitter, reset by the next success. The event socket already reconnects on
its own (`Notice::Disconnected`). The mass-delete brake is never lifted automatically:
the folder shows `blocked: mass delete` in `oxidrive status` until the user runs
`oxidrive sync --allow-mass-delete <folder>`. A folder that keeps failing does not stop
the others.

**Shutdown.** SIGTERM or SIGINT (Ctrl-C / service stop on Windows) stops new passes and
lets a running pass finish for up to 30 seconds, then the daemon exits 0. Past that the
pass is dropped: the engine records each completed step in the index, so a cut pass is
planned again at the next start, the same as after a crash.

**Logs.** `tracing` to stderr, which journald and launchd already collect, plus the last
1000 lines in memory for `oxidrive logs`, so a user without journald access still sees
what happened. Paths, never file contents or keys.

**Commands.**

```sh
oxidrive signup <origin> --invite <code> [--pin <hex>]   # new account from a server invite
oxidrive pair <origin> [--pin <hex>]                      # this device joins an account: prints a code
oxidrive approve <code>                                   # on a device already signed in
oxidrive folder add <path> [--name <collection>]          # new collection, or join an existing one
oxidrive folder remove <path>                             # stops syncing, files stay
oxidrive status [--json]
oxidrive sync [<folder>] [--allow-mass-delete]
oxidrive logs [-n 100]
```

**Running it.** Sample service files ship in `contrib/`: a systemd user unit
(`contrib/systemd/oxidrived.service`, `systemctl --user enable --now oxidrived`, sandboxed and
kept out of swap with `MemorySwapMax=0`) and, later, a launchd agent plist. The daemon turns
off its own core dumps at start (`crates/harden`, DR-118). On Windows the
daemon runs as a normal user process for now (a service wrapper later, if wanted).

**Tests.** Unit tests for the config file, the local protocol and the trigger and backoff
logic (paused tokio time, as in the watcher). Binary tests start the real `oxidrived`
under a kill-on-drop guard (as `server/tests/binary.rs` does) and drive it with the real
`oxidrive`; one test runs a real `oxidrive-server` and syncs a file between two daemons.

## Device keystore (DR-116)

Not built yet. It needs a new on-disk format and a passphrase KDF, which is a crypto and
storage decision: the format proposal goes to Alex first (DR-116).
