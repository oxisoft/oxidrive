# Bridge API: `oxisoft-drive-ffi` (DR-125)

The app architecture (oxidrive-app `docs/architecture.md` §3) asks for one high-level API over
the core, used by both the mobile app (in process, `flutter_rust_bridge`) and the desktop app
(through the `oxidrived` daemon's IPC). This crate is that API. The app pins it by release tag.

## The operations

The `Drive` trait, in the architecture's words: sign in, pair, unlock, list, pin offline,
upload, download, backup status, devices, wipe.

- `status`: account state, server, online, storage use, synced folders.
- `sign_up(server, invite)` -> the recovery phrase, once.
- `pair_request(server)` -> pairing code (shown as a QR code); `pair_finish()` waits for the
  approval; `approve(code, name)` on a signed-in device.
- `unlock` / `lock`: open or drop this device's keys.
- `list(path)`, `pin_offline(path, keep)` (per device), `upload(local, remote)`,
  `download(remote, local)`.
- `backup_status`: photos waiting, items in the inbox (DR-123), last upload.
- `devices`, `revoke(device)`, `wipe(device)`: wipe always revokes too (§4). What a revoked
  device may still read of the past is the account's revoke policy (DR-143, the owner's
  decision), not part of this API.

## Secret boundary

- No value that crosses the API carries key material. Views are plain data (names, sizes,
  times, states), serialisable for the IPC.
- The single exception is the recovery phrase of a new account: `RecoveryPhrase` is wiped on
  drop, not `Clone`, not `Serialize`, redacted in `Debug`, and `reveal()` consumes it.
- `DriveError` holds no file name, path or key, because front ends log errors (§8).

## Stages

1. API surface (this crate): trait, views, errors, recovery phrase; tests for the wire form and
   the redaction.
2. Implementation next to the core: the account setup that lives in `oxidrived` today
   (`crates/daemon/src/account.rs`, the `SecretStore` trait) moves here, so mobile and daemon
   share it; the daemon implements its IPC requests through it. Mobile supplies its own
   `SecretStore` backed by the hardware-wrapped keys of the platform glue.
   Done so far: `oxisoft_drive_ffi::account` (signup, pairing, approve, folder keys) and
   `oxisoft_drive_ffi::secrets` (`SecretStore`, `DeviceSecrets`, `SecretError`, `MemoryStore`).
   The daemon re-exports both under its old paths and keeps only its own stores (keystore
   file, OS keyring). `oxisoft_drive_ffi::Device` (stage 3a) carries the account half of
   `Drive` over them: `account_state`, `sign_up`, `pair_request`, `pair_finish` (and
   `pair_finish_within` for a polling caller), `approve`, `unlock`, `lock`. It takes the store,
   the remembered server, the device name and a CSPRNG factory (a fresh generator per
   operation). Pairing codes travel as hex (`encode_pairing_code` / `decode_pairing_code`).
   Errors map to `DriveError` from fixed reasons only: collection names, store paths and
   server messages never pass. The daemon's IPC `signup`, `pair` and `approve` run through
   `Device` (one per request, over the store of that server's origin; the pairing wait
   polls `pair_finish_within` on its own task), so the daemon no longer carries its own
   pairing-code helpers and its errors are the same name-free `DriveError` texts.
3. Listing, pin offline, upload and download over the engine; backup status over the inbox.
   Done so far (`oxisoft_drive_ffi::tree`): `list` and `pin_offline` over the engine's
   replayed `RemoteState`, without a server round trip (the caller refreshes the state
   first). Account paths are `/`-separated names (`/` = the root; one leading and one
   trailing `/` optional). A listing shows live children only, folders first, then files,
   each by name; file times come from the decrypted metadata. An invalid, missing or deleted
   path, or a file, all answer `NotFound` with no path in it. Should a server ever show two
   live entries with one name in one folder, the lowest node ID wins on every device.
   Offline pins (`Pins`) are per device and by node, not by path: a pinned folder stays
   pinned when renamed or moved, everything below it is offline, unpinning a child does not
   override its folder, the root pins the whole account, and pins of deleted nodes are
   dropped. The parent walk is bounded, so a damaged state with a parent cycle cannot hang
   it. The device keeps its pins in a `PinStore` (one record per collection; the daemon
   brings a file, the mobile app its own storage; `MemoryPinStore` for tests). The record is
   `Pins::encode`: a version byte (1), `1`/`0` for the whole-account pin, then the pinned node
   IDs in ascending order; node IDs only, no names or keys. Only that canonical form is read
   back, anything else is a name-free `Local` error. `load_pins` drops pins of nodes deleted
   since; `pin_offline_stored` loads, applies, prunes and saves, and stores nothing when the
   path is not found. The daemon's store is `FilePinStore` (`oxidrived`'s `pins` module): one
   `<collection id hex>.pins` file per collection in the data directory next to the indexes,
   written atomically (temporary file, synced, renamed over) 0600 in a 0700 directory; a file
   over 16 MiB is refused as damage, and its errors name no path or collection. The daemon
   answers `list` and `pin offline` from each folder's view: after every pass (and at the
   open) the pass publishes `Engine::listing()`, a copy of the replayed collection made by
   `RemoteState::without_keys` (same tree, sizes and times, no node key, no content key, no
   chunk list), so what the IPC side holds opens no record and no chunk; an unchanged
   collection keeps the same `Arc`. The IPC requests `list {folder, path}` (answer
   `entries`) and `pin {folder, path, keep}` read that view and `FilePinStore`; a folder that
   has not finished a pass yet has no view to answer from and says so. Pin changes run one at
   a time (each rewrites the whole record), and a pin answer says whether the entry is
   offline now (an unpinned file below a pinned folder still is). Not-found answers never
   repeat the path. CLI: `oxidrive ls`, `oxidrive pin`, `oxidrive unpin` (docs/client.md).
   Download for a device without a full copy starts at `Engine::export_file(node, sink)`:
   it fetches the file's chunks of the last synced version, opens each (chunk plaintext stays
   in wiped buffers) and hands it to the sink, then checks the content hash; the synced
   folder and the index are not touched. The hash can only be checked at the end, so the
   caller writes into a temporary file and keeps it only on success. A folder, a deleted or
   an unknown node is `NotFound`; wrong chunks from the server fail the export. The engine's
   own download (the sync pass) shares the same key and chunk steps.
   The daemon's IPC `download {folder, path, local}` resolves the path in the folder's
   key-free view, then hands the node to the folder's task, which runs the export between
   two passes (never during one: the engine is not shared) and answers over a oneshot
   channel. The export writes into an owner-only `.oxidrive-get-*.part` file next to the
   target, fsyncs it and moves it into place without replacing anything (an existing target
   is refused up front and again at the move); any failure or a stop drops the part file.
   A folder, the root or an unknown path reads "not found" without repeating the path; the
   local path must be absolute (the CLI makes it so). CLI: `oxidrive get`.
   Upload for a device without a full copy starts at `Engine::import_file(parent, name,
   mtime, executable, source)`: after fetching new commits it checks that the parent is the
   root or a live folder (else `NotFound`) and that no live entry there has the name, by the
   folder's name rules (else `AlreadyExists`), reads the source block by block (a short block
   ends the file), chunks and uploads it under a fresh file key, and commits one new file
   record. A lost race fetches again and checks the place again before the next try; the
   chunks are not sent twice. The importing device's folder and index are not touched: a
   device with a full copy (the importer's own daemon included) gets the file on its next
   sync by the usual download. A source error or a refused upload commits nothing; a full
   server pauses later content uploads as in a sync. The sync pass's upload shares the same
   chunking step (`ChunkUpload`).
   The daemon's IPC `upload {folder, local, path}` resolves the parent folder of `path` in
   the folder's key-free view and hands parent + name to the folder's task, which runs the
   import between two passes like an export. The local file must be an absolute path to a
   regular file; it is read in blocks, and one that grows or shrinks while read fails the
   import (`Changed`), so nothing half-read is committed. mtime and the executable bit come
   from the local file. After the import the view's listing is refreshed (`ls` and `get` see
   the new file at once) and the folder's next pass is due at once, so the synced folder gets
   the file right away. Answers never repeat a path: "not found" for a missing parent, "already
   has an entry of that name" for a taken name, "not a valid path" for the root. CLI:
   `oxidrive put`.
   Backup status (`oxisoft_drive_ffi::backup`): a locked phone cannot list the inbox, so the
   status comes from the device's own `BackupLedger` per library collection: the backup
   switch, the last upload time (never goes back) and the uploads not seen claimed yet (item
   ID + chunk epoch from core's `Uploaded`). `status(waiting)` gives `BackupStatus`; `waiting`
   is the app's own queue of local photos, which the crate never sees. On unlock, after the
   claim pass, the app runs `Engine::check_uploads(&ledger.uploads())` and
   `apply_check`: claimed and missing items leave the list, waiting ones stay, and the missing
   ones come back to the app to upload again through the normal sync. Turning backup off
   keeps the pending items. Stored in a `BackupStore` (`MemoryBackupStore` for tests;
   `load_ledger`, `update_ledger`) as `BackupLedger::encode`: version byte (1), `1`/`0` switch,
   `1` + u64 BE milliseconds or `0` for the last upload, then per item its ID and u32 BE epoch
   by ascending ID; canonical only, anything else a name-free `Local` error. IDs, epochs and a
   time only: no photo names, no local asset IDs, no keys.
   The daemon keeps the ledger in `FileBackupStore` (`oxidrived`'s `backups` module): one
   `<collection id hex>.backup` file per collection in the data directory, written like the
   pins files (atomic, 0600 in 0700, over 16 MiB refused, name-free errors). The IPC request
   `backup {folder, enabled}` answers `backup` with the `BackupStatus` of the folder's
   collection (`waiting` is 0: the daemon has no queue of local photos); with `enabled` it
   turns backup on or off first, one change at a time. It needs no finished pass (the record
   is the device's own) and a status read stores nothing; a damaged record is refused and a
   change on top of it keeps the file as it was. CLI: `oxidrive backup [--on|--off]`.
   The mobile upload path is `backup::upload_photo(store, uploader, api, rng, photo, now)`:
   it reads the collection's ledger first (a damaged record stops the upload before anything
   is sent), runs `InboxUploader::upload` and records the `Uploaded` with the upload time.
   Whether backup is on stays the app's call (it reads the status before queueing photos).
   Failures map to name-free errors: quota or disk full = `Full`, unreachable = `Transport`,
   refused or key epoch moved = `Refused`, empty / too large / not sealable = `Local`; the
   server's own reason text is dropped. An upload that went out but could not be recorded is
   reported as such (`Local`): the item still reaches the library through the next claim
   pass, only the status misses it.
4. Devices, revoke and wipe once DR-124 (server protocol) and DR-143 (policy) are settled.
