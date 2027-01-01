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
`SecretStore` trait in the daemon. The stores are described in "Device keystore" below:
the OS keyring on desktops, a sealed keystore file on headless servers, and an in-memory
store for tests.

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
oxidrive approve <code> [--name <device>]                 # on a device already signed in
oxidrive folder add <path> [--name <collection>]          # new collection, or join an existing one
oxidrive folder remove <path>                             # stops syncing, files stay
oxidrive status [--json]
oxidrive sync [<folder>] [--allow-mass-delete]
oxidrive logs [-n 100]
oxidrive ls <folder> [<path>] [--json]                   # the collection as of the last sync; * = offline
oxidrive pin <folder> <path>                              # keep an entry offline on this device (/ = all)
oxidrive unpin <folder> <path>
oxidrive get <folder> <path> <local>                      # save a file's last synced version as a new local file
oxidrive put <folder> <local> <path>                      # add a local file to the collection as a new file
oxidrive backup <folder> [--on|--off] [--json]           # this device's photo backup record for the collection
```

Account setup runs in the daemon. `signup` prints the recovery key's 24 words once. `pair`
prints the pairing code as the hex of its bytes (the same bytes a QR code carries); the
daemon then waits for the approval in the background and remembers the server once it
comes. The daemon keeps the device secrets in the sealed keystore file when
`OXIDRIVE_KEYSTORE_KEY_FILE` is set, else in the OS keyring (one entry per server origin).

`folder add` without `--name` creates a collection named after the folder; with `--name` it
joins the account's collection of that name. Names are sealed inside each collection's
config, so the daemon opens every collection to read them. A new collection is refused
when another one already has its name, so a later join by name stays unambiguous.

`status` shows the server as `connected` while at least one folder's event socket is up,
`offline` while none is (changes then arrive by the minute-by-minute polling), and
`signed in, no folders` when there is no folder to open a socket for.

**Running it.** Sample service files ship in `contrib/`: a systemd user unit
(`contrib/systemd/oxidrived.service`, `systemctl --user enable --now oxidrived`, sandboxed and
kept out of swap with `MemorySwapMax=0`) and a launchd user agent
(`contrib/launchd/io.oxisoft.oxidrived.plist`, `launchctl bootstrap gui/$(id -u) ...`,
restarted after a crash but not after a clean stop, core dumps off). The daemon turns
off its own core dumps at start (`crates/harden`, DR-118). On Windows the
daemon runs as a normal user process for now (a service wrapper later, if wanted).

A headless server, start to first sync:

```sh
oxidrive keystore init                      # 24 words once, key file next to client.toml
OXIDRIVE_KEYSTORE_KEY_FILE=~/.config/oxidrive/keystore.key oxidrived &
oxidrive signup https://drive.example.org --invite <code>   # or: oxidrive pair ... + approve
oxidrive folder add ~/Documents
oxidrive status
```

**Tests.** Unit tests for the config file, the local protocol and the trigger and backoff
logic (paused tokio time, as in the watcher). `crates/daemon/tests/binary.rs` (Linux)
starts the real `oxidrived` under a kill-on-drop guard (as `server/tests/binary.rs` does)
in a private home and drives it with the real `oxidrive`: status, folder add without an
account, logs, socket and directory modes, a second daemon refused, SIGTERM and SIGINT
stop it with exit 0 and remove the socket. In the daemon's library tests a real
`oxidrive-server` serves two daemons: a file written on one reaches the other, once by
`oxidrive sync` and once through the watcher and the event socket alone.

## Device keystore (DR-116)

A device keeps one small secret record: the account it belongs to and its device
identity (signing and KEM keys). Account and collection keys are not stored; they come
from the server as envelopes and are unwrapped on use. Losing the record means pairing
again, not losing data. Design decided by Alex on 2026-12-27 (DR-116).

**Desktops: the OS keyring** (Secret Service on Linux, Keychain on macOS, Credential
Manager on Windows), one entry per device and account. Nothing on disk.

**Headless servers: a sealed keystore file**, `<data dir>/oxidrive/keystore`, mode 0600 in
a 0700 directory, written atomically (temp file, sync, rename).

- The key is the **keystore key**: 256 bits from the OS CSPRNG, made by
  `oxidrive keystore init`, which writes it to a key file (`--key-file`, else
  `OXIDRIVE_KEYSTORE_KEY_FILE`, else `keystore.key` next to the config file; an existing
  key file is kept unless `--replace`) and shows it **once** as 24 BIP-39 English words
  for the admin's backup. The daemon reads the key file named by
  `OXIDRIVE_KEYSTORE_KEY_FILE` (a systemd credential or a docker secret fits); the file
  may hold the words, 64 hex digits or the 32 raw bytes.
- Where the key file lives decides what the sealing buys. The default `keystore.key` sits
  on the same disk as the keystore, which guards against a copied keystore file but not
  against a stolen disk. For at-rest protection keep the key on another medium (systemd
  credential, docker secret, removable media) and keep the 24 words offline.
- There is no passphrase and no password hashing (no Argon2): the key already has full
  strength, so there is nothing to stretch.
- File format v1: `"OXKS"` (4) | version 1 (1) | nonce (24) | ciphertext | tag (16). The
  5-byte header is the associated data. The payload is the account id (16 bytes) followed
  by the device identity (64 bytes).
- Errors are typed and never show key material: wrong key or a changed file
  (`WrongKey`), a key file that holds no valid key (`BadKey`, saying whether the word
  count, a word or the checksum is wrong), a file that is not a keystore (`Invalid`).

**Post-quantum note.** BIP-39 is used only as the word encoding of the 256-bit entropy;
its PBKDF2-HMAC-SHA512 seed step (the wallet seed path) is not used. The file key is
BLAKE3 `derive_key` under the frozen context `"oxidrive 2026-12-29 keystore wrap key"`
(the same construction as the recovery wrap key, with its own context so the two keys
never coincide), and the payload is sealed with XChaCha20-Poly1305. Every primitive on
this path is symmetric with a 256-bit key: Grover's algorithm halves that to about 128-bit
security, which is the post-quantum target. Nothing on this path uses RSA or elliptic
curves.
