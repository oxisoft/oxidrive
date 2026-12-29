# Remote wipe and device revoke (DR-124)

Status: design, 2026-12-28. Spec: oxidrive-app `docs/architecture.md` §4 (approved by Alex
2026-12-27). Builds on DR-120 (hybrid signatures) and DR-121 (per-folder and per-file keys,
`docs/node-keys.md`).

## Goal

The user picks a lost device on another device of the account and presses "Wipe". From that
moment:

1. the lost device can no longer talk to the server (revoke);
2. the lost device erases its keys (and, by choice, its files) the next time it reaches the
   server (wipe);
3. everything written afterwards is under keys the lost device never had (rotation).

A thief who keeps the phone offline defeats (2) but not (1) and (3). The server cannot forge,
widen or redirect any of it: it only stores and delivers signed objects.

## What exists already

- `DeviceList` (`crates/proto/src/device.rs`) has `revoked`; `check_update` refuses rollback and
  re-trusting a revoked device. It is signed by the account signing key.
- `put_devices` ends every session of a device that drops out of the trusted set, and the photo
  inbox grant and inbox sessions of that device go with it (`crates/server/src/service.rs`,
  `replace_device_list`, `untrusted`).
- `sign_in` refuses any device not trusted by the current list.
- `PUT /v1/keys` adds an account key epoch; collection keys live in envelopes per epoch, older
  epochs stay readable through the envelope chain (`crates/proto/src/envelope.rs`).

So revoke itself works. Missing: the wipe command, its delivery to a device that can no longer
sign in, and the key rotation that makes revoke mean "learns nothing new".

## 1. The wipe command

New proto type `DeviceWipe` (`crates/proto/src/wipe.rs`; CBOR map, `Signable`, new frozen
context `SignContext::DeviceWipe` = `"oxidrive 2026-12-28 sign device wipe"`; frozen vectors in
`crates/proto/tests/wipe_vectors.rs`):

- `format` (u8, 1)
- `account` (AccountId)
- `target` (DeviceId): the device to wipe
- `issuer` (DeviceId): the device that sent it
- `list_version` (u64): the version of the signed device list that revokes `target`
- `erase_files` (bool): also delete synced files (see 3)
- `issued_ms` (u64)
- `nonce` (16 random bytes)

Signed with the issuer's device key (hybrid Ed25519 + ML-DSA-65, signature suite 2), so the
log can tell which device pressed the button.

**Valid** only if all hold, checked by the server on upload and again by the target before it
acts:

1. the hybrid signature verifies under the issuer's certificate, that certificate verifies
   under the account signing key, and its hash is the one the list holds for the issuer;
2. the device list with `list_version` is signed by the account signing key, trusts `issuer`
   and lists `target` in `revoked`;
3. `account` matches the list and both certificates;
4. `issuer != target`.

`DeviceWipe::verify` takes the raw signed wipe, issuer certificate and device list plus the
account signing key and checks all of it itself, so neither the server nor a client can skip a
step by passing in an object it verified the wrong way. `DeviceWipe::new` refuses to build a
wipe that could never verify.

Consequences:

- **Forged wipe**: the server holds no device or account signing key. Rejected.
- **Wipe of a trusted device**: a wipe needs a list that revokes the target, and a revoked device
  is never trusted again (`check_update`). A server cannot wipe a device the user still uses.
- **Replay**: a wipe is bound to one account and one target. Replaying it can only wipe the same
  already-revoked device again: idempotent. Replaying it to another device or account breaks the
  signature. After a wipe the target keeps no state, so a replay at most erases an empty store
  again.
- **Wipe without revoke** does not exist (architecture: "wipe always comes with revoke").
  **Revoke without wipe** does (retiring a device the user still holds): the device stops
  syncing and keeps its files.

## 2. Delivery to a device that can no longer sign in

New routes:

- `PUT /v1/devices/{device}/wipe` (`PutWipe`, full session of a trusted device of the same
  account; `204`): stores one signed `DeviceWipe` after the checks above, run with
  `DeviceWipe::verify` against the CURRENT list. The caller must be the issuer (`403`
  otherwise, also for another account's wipe); path and body must name the same device. What
  is stored is a `WipeOrder` (the wipe, the issuer's certificate and that list), so the
  target can verify it even after newer lists (a device added later). A newer one replaces an
  older one; a wipe bound to an older list than the current one no longer verifies (`400`).
- `POST /v1/devices/{device}/wipe` with `WipeRequest {nonce, signature}`: the revoked device
  answers a normal `POST /v1/auth/challenge` nonce, signed with `SignContext::AuthChallenge`
  for this origin, exactly like `sign_in`, and the challenge is used up the same way (no
  replay; same rate-limit class as sign-in). If the signature verifies under that device's
  certificate and the current list revokes it, the answer is `WipeAnswer::Wipe(WipeOrder)`, or
  `WipeAnswer::Revoked(current signed list)` when the device is revoked without a wipe. No
  session is created. The signature is checked before the list, so only the device itself
  learns its state. (Implemented in `crates/server/src/service/wipes.rs`, tests in
  `crates/server/tests/service.rs` `remote_wipe_store_and_fetch` and `tests/api.rs`
  `remote_wipe` on SQLite and PostgreSQL.)

Why challenge-signed and not a plain GET: a GET would let anyone who learns a device ID ask
"was this device wiped?". With the challenge, only the device itself learns it, and an
unknown or trusted device gets the same `401` as a failed sign-in (no oracle).

Server-store (`crates/server-store`, migration `0005_wipes.sql`): certificates were already
kept when a device leaves the trusted set (`put_device_list` only adds), so a revoked device's
challenge answer can still be checked. One `device_wipes` row per target (account, target,
list_version, signed bytes), foreign key to the target's certificate, so a wipe can only name a
device the account once had. `put_device_wipe` replaces an older row in one statement and
refuses one bound to an older list (`Conflict`, a replay cannot undo a newer wipe); an unknown
target is `NotFound`. Conformance case `device_wipes` runs on SQLite and PostgreSQL.

Client flow: `sign_in` gets `401` -> the client asks for its wipe with the same identity. On a
valid wipe it erases (3). On `Revoked` with a verified list that revokes it, it stops syncing and
reports "this device was removed from the account". Anything else (network, invalid
signature, list not signed by the account) changes nothing: a server must not be able to make a
device erase itself, or to stop it syncing, without the account's signature.

Client side (`crates/client`): `Api::put_wipe` / `Api::fetch_wipe` are the two routes;
`Session::wipe_status` answers a fresh challenge with the device identity key (an inbox session
cannot ask) and returns the `WipeAnswer` unverified, for the caller to check against the pinned
account key. A `409 KeyEpochMoved` reaches the engine as its own `ServerError::KeyEpochMoved`,
never as a stale head or a plain refusal. Test `tests/http.rs` `a_revoked_device_fetches_its_wipe`
runs against the real server in process.

The same check runs when a trusted device sees a new device list on the event stream that
revokes itself (it may still hold a session for a moment): fetch the wipe, verify, erase.

## 3. What the target erases

- **Always**: device identity in the OS keystore, every account and collection key, the inbox
  key, the local index, the chunk cache and thumbnails. Keys first, so an interrupted wipe still
  leaves the rest unreadable.
- **Mobile**: the app sandbox holds the synced files, so the whole sandbox goes.
- **Desktop and CLI**: files in the user's sync folders are deleted only when `erase_files` is
  set. The app sets it by default for "lost or stolen", and offers "remove from account, keep
  files" for a retired computer (revoke only, no wipe).

Implemented in core as `apply_wipe` behind a `Wiper` trait (keystore, index, cache,
folders), so the daemon, the mobile bridge and the tests share one decision path
(`crates/core/src/wipe.rs`):

- `apply_wipe(answer, me, account, pinned account key, wiper)` verifies a `WipeAnswer::Wipe`
  with `DeviceWipe::verify` and checks `target == me`; a `WipeAnswer::Revoked` list must verify
  under the account key, have a known format, be for this account and revoke `me`, and returns
  `WipeOutcome::Removed` (stop syncing, nothing erased). Anything else erases nothing.
- Erase order: `Wiper::begin(scope)` records the decision durably (it needs no key), then keys,
  index, cache, files (only with `erase_files`, or always when `Wiper::files_in_sandbox`), then
  `finish` clears the record.
- After a crash or failed step the device has no identity key left to ask again, so
  `resume_wipe(wiper)` finishes the recorded wipe on the next start. Every step is idempotent.
- Tests (`crates/core/src/wipe/tests.rs`): keys-first order, desktop vs sandbox files, wipe for
  another device, forged wipes (server key, target's own key, unsigned list, wrong issuer
  certificate, wrong pinned key, wrong account), revoked-only lists (unsigned, not revoking,
  foreign account, unknown format), resume after a failure at every step. cargo-mutants on
  `wipe.rs`: 9 caught, 2 unviable, 0 missed.

## 4. Rotation: the revoked device learns nothing new

The device that sends the wipe runs, in this order:

1. **Revoke**: `PUT /v1/devices` with a list that moves the target to `revoked`. Its sessions,
   inbox grant and inbox sessions end at once. From here on the lost device cannot fetch
   anything.
2. **Wipe**: `PUT /v1/devices/{target}/wipe`.
3. **Account key epoch**: a new `AccountKey` epoch via `PUT /v1/keys`, envelopes for every
   still-trusted device and recovery, linked to the previous epoch. The revoked device gets no
   envelope.
4. **Collection key epochs**: a new `CollectionKey` epoch for every collection, wrapped under the
   new account key. New `RootKey` and `MetaKey` follow (derived).
5. **Node keys** (`docs/node-keys.md`, "Rotation"): without sharing the revoked device could
   read the whole collection, so every folder gets a new `NodeKey` and every file a new
   `FileKey`; records are rewritten under the new keys (metadata only) in normal signed commits,
   in batches. Existing chunks stay as they are (the device could have downloaded them already);
   new versions use the new file keys.

Steps 3 and 4 are `oxisoft_drive_core::rotate_keys` (`crates/core/src/rotation.rs`): it builds
the whole `PutKeys` batch in one go (account key to every device the list still trusts, recovery,
older key, the account signing and KEM keys re-wrapped, one new `CollectionKey` per collection,
all at epoch current + 1, so the server's epoch gate moves for every collection in the same
request). Nothing it uses is taken from the server on trust: the list must verify against the
pinned account key, and a device's KEM key comes only from a certificate that verifies and
whose hash the list holds for that device (a swapped KEM key gets no envelope).

Open for later sessions (found in s7): the revoked device knew the account signing key and the
account KEM key (both wrapped under the old account key), and re-wrapping does not change that.
Rotating them means a new pinned account key on every device and a new `KemKeyPublication`; the
threat model update (s10) must state this, or the rotation gains these two steps. `for_list` is
returned by `rotate_keys` but not yet signed into the batch: `PutKeys` has no signature today.

Step 5 is `oxisoft_drive_core::rotate_node_keys` (`crates/core/src/node_rotation.rs`): the next
batch of rewritten records, each with a fresh key, `key_gen` = the new epoch and the committed
version as base, walked **top-down** (breadth-first from the root). A child record is sealed
under its parent folder's key, so a node is taken only when its parent is the root, is rotated
already, or comes earlier in the same batch: a batch cut at any limit never seals a new key under
a key the revoked device holds. Tombstones and nodes under a deleted folder are left alone.
Files keep their chunks through `FileInfo.sealed` (`docs/node-keys.md`, "Rotation"). Tests
(`crates/core/src/node_rotation/tests.rs`): full rotation, every limit 1..6 resumes to completion,
already-rotated nodes skipped, chunk seal kept across two rotations, the old root and folder keys
open none of the rewritten records, random trees (proptest).

The engine runs it at the start of every sync pass, right after fetching new commits and before
scanning (`Engine::rotate_nodes`, `crates/core/src/engine.rs`): while `node_rotation_pending` holds
at the current epoch it commits batches of up to 1000 records like any upload (bounded commits,
compare-and-swap; a lost race fetches and starts the pass again). An index entry that matched the
committed record moves to the rewritten version, so reconcile sees no remote edit and nothing is
downloaded again; an entry still behind a remote edit keeps its old version, so that edit still
downloads. `key_gen` is the epoch current when a key was made and `0` is an ordinary epoch, so a
collection started at epoch 0 is fully rewritten by its first rotation. New keys come in through
`Engine::update_keys` (keys + trusted devices): the caller hands them in after it verified a
rotation, or after a commit came back with `KeyEpochMoved`, and syncs again. Tests
(`crates/testkit/tests/engine.rs`): `a_key_rotation_rewrites_every_record_and_old_chunks_stay_readable`
(every record rewritten without a local change or a retry, index in step, the next sync idle, a
second device commits nothing, a device joining afterwards downloads the old chunks through the
seal, the next edit uploads under the new epoch and drops the seal) and
`a_rotation_waits_for_a_pending_remote_edit_to_download`.

**Resumable.** Any trusted device can finish a rotation another one began (the issuer may
crash or go offline). A rotation is pending while the newest device list revoking someone has
a higher `version` than the `for_list` value of the newest account epoch (a new field in the
epoch batch, signed inside the account-key link), or while any live record of a collection has a
`key_gen` older than the collection's newest epoch. The engine checks this at every sync pass
and continues from where the records stand; every step is idempotent.

**Server gate.** Once a collection has a newer key epoch, the server refuses commits that declare
an older one (`409` with its own code `ErrorCode::KeyEpochMoved`, not `Conflict`, so a client
never mistakes it for a stale head and retries the same commit), so a trusted device that has not
heard of the rotation yet cannot add new data under keys the revoked device holds. The device
fetches the new envelopes and retries. The newest epoch is the highest `CollectionKey` envelope
the server holds for that collection; a collection created without a key has no gate. Checked
after the trust check and before the head check (`Service::append`, test
`commits_under_an_older_key_epoch_are_refused_after_rotation`).

## Tests (Done = all green)

- proto: frozen vector for `DeviceWipe` and its signature context; verify rejects a wrong
  account, a target still trusted, issuer = target, a list not signed by the account, a list of
  another version, a forged or truncated signature, an issuer not in the list.
- server (SQLite + PostgreSQL): store a wipe, replace it, refuse one for a trusted target or
  another account; revoked device's challenge answer returns the wipe; unknown, trusted or
  wrong-signature requests get the same `401`; revoked device's sign-in and old session token
  both refused; replayed challenge refused; commit under an old epoch refused after rotation.
- core: `apply_wipe` erases keys first, then index, cache, files per `erase_files`; a forged
  wipe, a wipe for another device and a list without the revocation change nothing; rotation
  run to completion leaves every live record at the new `key_gen` and no envelope for the
  revoked device; a rotation interrupted at each step and resumed by another device completes.
- sim: random seeds with a revoke + wipe in the middle of concurrent edits; invariants: the
  revoked device commits nothing after the revoke, every record written after the rotation is
  under keys it never held, trusted devices converge.
  Done (s9a): `crates/sim` rotates the collection key in about half the epochs at a random
  tick (own random stream, so older seeds keep their timelines); each device takes the new
  keys at once or lags until a record it can't open (`MissingKey`) or the epoch gate
  (`KeyEpochMoved`) makes it fetch them, or it restarts. Rotation thus runs inside ordinary,
  interleaved and faulty syncs and across crashes. New invariant at every settle: every live
  node on every device, the fresh one included, is at the current epoch's `key_gen`. Test
  `seeds_rotate_keys_under_faults` asserts the seeds really rotate, fetch and fail mid-way.
  Done (s9b-1): on the real server (SQLite, PostgreSQL) the testkit `ServiceServer` now
  creates the collection with its epoch-0 key envelope and `ServiceServer::rotate_keys`
  records each sim rotation as `PUT /v1/keys` does (account key for every listed device,
  recovery, older-key link, the collection's new key), so the epoch gate refuses a lagging
  device's commit (`KeyEpochMoved`), the device fetches the new keys and retries.
  `seeds_on_sqlite` asserts the gate really refuses at least once in its 10 seeds (a no-op
  rotation hook fails it). The in-memory and HTTP backends have no gate yet.
  Done (s9b-2): on the real server every other sim rotation first revokes a random live
  device (while two stay live): `ServiceServer::revoke` puts a new account-signed device list
  (version + 1, device unlisted and named revoked). The revoked device leaves the run (no
  edits, syncs, crashes, settling) and never gets a newer key; contents only it held that the
  server didn't are dropped from the must-survive set. About every eighth tick it edits and
  syncs anyway, half the time with its pre-revoke keys (it must stop at a record of a later
  epoch, `MissingKey`, counted as blind), half the time with the current keys as if stolen,
  so only the server's device gate (`Untrusted`) stands between it and the chain. Any commit
  it lands fails the run, any other error fails the run, and its edits are never counted as
  written, so a leak would fail "no foreign content". `seeds_on_sqlite` asserts at least one
  revoke, one refused sync and one blind sync in 10 seeds. Hand mutants: a no-op revoke hook
  fails seed 0 ("the server took 1 commits from revoked d3"); keeping the revoked device's
  unsynced contents in the must-survive set fails a seed with "lost contents" (so that drop
  is needed, not just permissive). Memory and HTTP backends keep no device list: no revokes.
- mutants on the diff, as for DR-121/DR-123.

## Build order (sessions)

1. This note. 2. proto `DeviceWipe` + context + vectors. 3. server store (revoked certificates,
`device_wipes`) + conformance. 4. service + routes (store wipe, challenge-signed fetch, epoch gate).
5. client HTTP calls. 6. core `apply_wipe` + `Wiper`. 7. core rotation (account + collection epochs).
8. core node-key rotation (8a planner + `FileInfo.sealed`, 8b engine sync pass), resumable. 9. sim. 10. threat model update, mutants, CI, merge.
