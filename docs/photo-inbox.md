# Photo inbox: write-only uploads from a locked device (DR-123)

Status: design, before code. Source: oxidrive-app `docs/architecture.md` §5 (approved by Alex
2026-12-27). Builds on per-file keys (DR-121, `docs/node-keys.md`) and hybrid signatures
(DR-120). The paranoid rule applies: when in doubt, the locked device gets less.

## Goal

Photo backup has to run while the phone is locked, but a locked phone must hold no key that
can read anything, not even its own earlier uploads. So the background job only:

1. encrypts each new photo under a fresh per-file key,
2. seals that key (and the photo's metadata) to the account's post-quantum public key,
3. uploads the sealed item and its chunks into an inbox on the server.

The next time any device of the account is unlocked, it opens the inbox items with the account
KEM key, verifies them, and turns each one into an ordinary file in the photo library folder: the
file key goes into a node record sealed under the folder's `NodeKey` (DR-121). File content is
never decrypted, re-encrypted or re-uploaded on that path.

## What the locked device holds

Kept in an OS key class that is readable after the first unlock since boot (iOS
`AfterFirstUnlockThisDeviceOnly`, Android Keystore without per-use auth); the app owns that part.

- **Inbox signing key**: a hybrid Ed25519 + ML-DSA-65 key (DR-120 `SigningKey`), generated per
  device for the inbox only. Not the device identity key.
- **Inbox grant** (below): the account's statement that this key may write to this inbox.
- **Inbox session token**, from signing in with the inbox key: valid only for inbox writes.
- **The account KEM public key publication** (`KemKeyPublication`, signed by the account signing
  key), verified when the device was last unlocked and pinned. Public data.
- **Target**: the photo library's collection ID and the collection key epoch last seen. Public to
  the server anyway.

It holds no account key, collection key, node key, file key of earlier items, device identity
key or full session token while locked. Each item's file key exists only in memory while that
item is being encrypted and is wiped afterwards.

What an attacker who takes the locked phone and extracts all of the above can do: upload junk or
forged photos into the inbox until the device is revoked (bounded by quota; forged photos are
signed by that device's inbox key, so the claiming device can attribute them). What they cannot
do: read, list or download anything, including the phone's own uploads.

## Inbox grant

```text
InboxGrant { format, account, device, inbox_key (hybrid verifying key), collection, issued_ms }
signed by the DEVICE identity key (SignContext::InboxGrant), while the device is unlocked
```

- The server accepts a grant only from a device trusted in the current signed device list, and
  only for a collection that account owns. One active grant per device; a new grant replaces the
  old one (key rotation = the app makes a new inbox key on unlock now and then).
- Revoking the device (DR-124) revokes its grant with it: the server refuses the inbox key at
  sign-in and the claiming side refuses items signed under a grant of a device that is not
  trusted in the current list.
- Why signed by the device, not the account signing key: the account signing key needs the
  account key, which a device only has while unlocked anyway; the device key is enough, because
  the device list (signed by the account) already says which devices are trusted, and it keeps
  the grant attributable to one device.

## Sign-in and the inbox scope

- `POST /v1/auth/challenge` + `POST /v1/auth/session` gain a `scope`: `full` (today) or `inbox`.
  An inbox session is proven with the inbox key over the same challenge (new sign context
  `InboxAuth`, origin-bound like today) and checked against the device's active grant.
- Session rows get a `scope` column. Every existing route requires `full`. An inbox session may
  only call: `GET /v1/info`, `POST /v1/inbox/items`, `PUT /v1/inbox/chunks/{chunk}` for an open
  item, and `GET /v1/inbox/quota` (bytes left, nothing else). It cannot list, read or delete
  items, not even its own, and gets no events.
- Inbox sessions are short (same lifetime setting as full sessions, capped at 24 h) and the token
  is stored hashed, like today.

## Inbox item format

```text
InboxItem (signed by the inbox key, SignContext::InboxItem)
  format = 1, account, collection, device, item (random 16-byte InboxItemId),
  kem_epoch (epoch of the account KEM key sealed to), chunk_epoch (collection key epoch the
  chunks were sealed under), chunks [ChunkId], sealed (bytes), created_ms

sealed = HPKE/X-Wing seal to the account KEM key, SealContext::InboxItem (kem::seal_to),
         aad = "oxidrive inbox item v1" ‖ account ‖ collection ‖ device ‖ item ‖ kem_epoch ‖ chunk_epoch
plaintext = padded CBOR InboxPayload { file_key (32), name, size, mtime_ms, content_hash,
            kind (photo | video | live photo part), taken_ms?, thumb chunk IDs, extra metadata }
```

- Chunks use chunk format 2 unchanged: keys from the item's `FileKey`, AAD with collection ID and
  `chunk_epoch`. That is what makes claiming a metadata-only step.
- The `content_hash` uses the collection `IdKey` (node-keys.md, "Whole-file content hashes"),
  which the locked phone does not have. Instead the payload carries a hash under the file's own
  `IdKey`; the claiming device computes the collection hash from that only when it downloads the
  file, or the reconciler treats the claimed node as new content (it is new: a fresh photo).
  Decision for the code session: drop `content_hash` from the payload and let the claimer fill
  the record's hash after its first download. Recorded here so the vectors match.
- Thumbnails: made on the phone, padded to the fixed sizes of architecture.md §5, sealed under the
  file's `ThumbKey`, uploaded as chunks of the same item.
- Sizes: the signed header is visible to the server; everything about the photo is inside
  `sealed`, padded with Padmé.

## Server side

New tables (SQLite + PostgreSQL, conformance tests in `server-store`):

- `inbox_grants (account, device, inbox_key, collection, signed, created_ms, revoked_ms)`
- `inbox_items (account, collection, item, device, signed, size, created_ms, open)`: an item is
  `open` from `POST /v1/inbox/items` until all its chunks are uploaded, then sealed.
- `inbox_chunks (account, collection, item, chunk)`: references that keep inbox chunks alive.

Rules:

- Append only for the inbox session: create an item (its chunk list declared up front), upload
  exactly the declared chunks, nothing else. No overwrite: a chunk ID already present is
  answered "have it" without storing (same as today's dedup within the collection).
- Quota: chunks count against the account's quota at upload, like normal uploads; an item whose
  chunks are not all uploaded within the lease time is dropped with its chunks (same lease logic
  as commits).
- Full sessions of the same account: `GET /v1/collections/{c}/inbox` (complete items, oldest
  first, paged), `GET` chunks as today, `DELETE /v1/collections/{c}/inbox/{item}` after a claim.
  Deleting drops the inbox references; the chunks stay alive if the claim commit references them.
- A claim commit may reference chunks that are held by inbox references of the same collection;
  the server treats them like chunks already present.
- Events: a full session gets an `inbox` event when an item completes, so an unlocked device
  claims promptly.

## Claiming (core, any unlocked device)

For each complete item, oldest first:

1. Verify the signature with the grant's inbox key; the grant must be signed by a device trusted
   in the current device list, and name this account and collection. Otherwise: skip, keep the
   item, report it (the app shows "photos from an untrusted device") and never import it silently.
2. Open `sealed` with the account KEM key of `kem_epoch` (older epochs through the envelope chain).
3. Node ID = keyed hash of the collection `IdKey` over `"oxidrive inbox node v1" ‖ item`. A node
   with that ID already in the collection history (live or deleted) = the item was claimed before
   (a server replay, or a crash after the commit): delete the inbox item, do nothing else. A
   replay therefore cannot resurrect a photo the user deleted.
4. If `chunk_epoch` is the collection's current epoch: write one node record in the library folder
   (name made unique in that folder), payload carrying the item's `FileKey`, sealed under the
   folder's `NodeKey`, chunks = the item's chunks. One commit can claim many items.
   If the epoch moved (a rotation on revoke happened in between): download, decrypt, re-chunk
   under a new `FileKey` and the current epoch, then commit. Rare by design.
5. After the commit is accepted: `DELETE` the inbox item.

Two unlocked devices claiming at once: both compute the same node ID; the second commit
conflicts on the node and its claimer sees the node exists (step 3) and just deletes the item.

## What the server learns, and what it can do

Learns: that a device uploads photos to the inbox, when, how many, and their padded sizes; when an
item is claimed. The same as a normal upload, plus "this was a background upload". It never sees
names, dates, locations or images.

Can do: drop or delay items (denial; the uploading device notices on its next unlock, because it
keeps a local list of item IDs it uploaded and checks that their nodes appear), replay old items
(stopped by step 3), refuse uploads. It cannot inject a photo (no trusted inbox key), move an item
to another account or collection (signature + AAD), or read an item (X-Wing, both halves must
break).

## Format and tests

- New sign contexts `InboxGrant`, `InboxAuth`, `InboxItem`; new `kem::SealContext::InboxItem`
  (a message context, kept apart from the key `WrapContext`s; done in session 2);
  `INBOX_FORMAT = 1`; frozen vectors: grant, item with two chunks and a thumbnail, sealed payload,
  derived node ID.
- Negative tests: item from another account/collection/device, grant of an untrusted or revoked
  device, payload sealed under another epoch, inbox session on a full route (every route), an
  inbox chunk not declared by the item, replay after claim and after delete.
- Sim: devices that lock and unlock, background uploads while locked, two devices claiming, a
  server that replays, drops and delays items; invariants: every photo uploaded by a trusted
  device ends up exactly once in the library unless deleted by the user, no locked device ever
  holds a readable key.
- Mutants on the new crypto, proto and server inbox code, 0 missed.

## Build order (sessions)

1. This note.
2. crypto + proto: contexts, `InboxGrant`, `InboxItem`, `InboxPayload`, seal/open, vectors.
   Done in sessions 2 (crypto) and 3 (proto, `crates/proto/src/inbox.rs`, frozen vectors in
   `crates/proto/tests/inbox_vectors.rs`). As built: the payload carries the file key, name, kind,
   size, mtime, optional taken time, content chunks and thumbnail chunks (header `chunks` =
   content then thumbnails, checked on open); no content hash; `InboxGrant::verify` takes the
   device's certificate and the current device list, so a revoked device's grant fails there.
3. server-store: tables, traits, SQLite + PostgreSQL, conformance. Done in session 4 (migration
   `0004_inbox.sql` in both backends, 5 new conformance cases). As built: `sessions.scope`
   (`full` | `inbox`), and `Service::authenticate` refuses inbox sessions on every route today;
   grants get a server `serial` and an `active` flag instead of `revoked_ms` (a new grant of the
   device or revoking the device clears it; old grants stay so their items still verify); items
   name their grant, are open while `expires_ms` is set and complete once every declared chunk
   is stored; inbox chunk references count as live for garbage marking, listing and forgetting;
   purging a collection drops its grants and items.
4. server: scoped sessions, inbox routes, quota, lease, events. Service part done in session 5
   (`crates/server/src/service/inbox.rs`): `put_inbox_grant` (full session of the granting
   device, verified against its certificate and the current list), `inbox_sign_in` (InboxAuth over
   the challenge with the active grant's key, session capped at 24 h), `authenticate_inbox` (looks
   the active grant up on every call, so a replaced grant or a revoked device ends the session at
   once), `create_inbox_item` (verified against the active grant, lease = upload lease),
   `put_inbox_chunk` (declared chunks of an open item of this device only; returns completion for
   the event), `inbox_quota`, `inbox_items` + `delete_inbox_item` for full sessions; garbage
   collection drops expired open items. Routes take the item in the path:
   `PUT /v1/inbox/items/{item}/chunks/{chunk}` (session 6, with `GET/DELETE
   /v1/collections/{c}/inbox[/{item}]` and the `inbox` event).
   HTTP part done in session 6 (`crates/server/src/api/handlers.rs`, wire types in
   `oxisoft_drive_proto::api`). As built, the inbox sign-in is its own route instead of a
   `scope` field, so the full sign-in path stays untouched:
   - `PUT /v1/inbox/grant` (full session, body `Signed<InboxGrant>`, 204);
   - `POST /v1/inbox/session` (open, `SessionRequest` signed with the inbox key under
     `InboxAuth` over a `POST /v1/auth/challenge` nonce; returns an inbox `Session`);
   - inbox session only: `POST /v1/inbox/items` (body `Signed<InboxItem>`, 201, 409 for an ID in
     use), `PUT /v1/inbox/items/{item}/chunks/{chunk}` (raw chunk object; 400 for a chunk the
     item doesn't declare, 404 once the item is complete or expired; returns
     `InboxChunkStored { complete }`), `GET /v1/inbox/quota` (`InboxQuota { bytes_left }`);
   - full session only: `GET /v1/collections/{c}/inbox?after_ms=&after_item=&limit=`
     (`InboxItems`, each `InboxListing { created_ms, item, grant }`, oldest first) and
     `DELETE /v1/collections/{c}/inbox/{item}` (204, 404 if gone);
   - `Event::Inbox { collection }` (CBOR tag 5) to the account's WebSockets when an item
     completes.
   An inbox token gets 401 on every full route and a full token 401 on every inbox write route
   (`InboxAuthed` vs `Authed` extractors); API test `photo_inbox` covers it on SQLite and
   PostgreSQL.
5. client + core: uploader (locked side) and claimer, deterministic node IDs.
   Client HTTP part done in session 6: `Api::{put_inbox_grant, inbox_session,
   create_inbox_item, put_inbox_chunk, inbox_quota, inbox_items, delete_inbox_item}` and
   `Session::inbox(api, device, inbox_key)` (`Scope::Inbox`: signs `InboxAuth` and uses
   `/v1/inbox/session`; renewal as for full sessions); test `inbox_calls_reach_the_server`.
   Core claim decision done in session 7 (`crates/core/src/inbox.rs`): `check_item` (grant
   against the certificate and current device list, then the item against the grant),
   `item_node` (node ID from the IdKey of the item's chunk epoch, so it survives a later
   rotation), `claim_item` -> `Claim::{AlreadyClaimed, EpochMoved, Import}`. As built, the
   content hash question is settled differently from above: the claimer downloads and opens
   every content chunk during the claim (epoch, declared lengths and size checked), so the
   record gets its collection content hash at once and content that doesn't open under the
   item's file key is never imported; nothing is uploaded again. The replay check runs before
   the payload is opened. Names taken in the library folder get a `(photo n)` suffix.
   Thumbnail chunks are not referenced by the record yet (no thumbnail field in `NodePayload`).
   Session 8: the claim calls are their own core trait `InboxClaimApi: ServerApi`
   (`inbox_items`, `delete_inbox_item`; full sessions only), so the uploader and the plain
   sync path never see them. Implemented for `Arc<T>`, the client's `HttpServer` and the
   testkit's `ServiceServer` (test `crates/testkit/tests/inbox_claim_api.rs`).
   Session 9: `MemServer` keeps an inbox (`put_inbox_item` stores what a locked device would
   leave, unchecked) and `Flaky` fails `inbox_items` / `delete_inbox_item` on demand (a lost
   delete answer still deletes); test `crates/testkit/tests/mem_inbox.rs`. Engine pass
   `Engine::claim_inbox(&InboxAuthority) -> ClaimReport` (`crates/core/src/engine/claim.rs`):
   list every complete item (paged), verify each against its device's certificate and the
   current device list, claim, commit all imports through the normal bounded commit path (a
   lost race refreshes and claims again, so items of a commit that landed become
   `already_claimed`), and only then DELETE (`NotFound` = done). An item that doesn't open or
   whose chunks disagree is refused and kept, never blocking the rest. Epoch-moved items are
   reported and kept (re-chunking still open). Tests `crates/testkit/tests/engine_inbox.rs`:
   photos reach every device, replay of a claimed or deleted photo imports nothing, an
   untrusted phone's item stays, a failed delete is finished by the next pass.
   Still open: re-chunking of epoch-moved items, the uploader side, sim backend coverage.
   Session 10: end-to-end test on `ServiceServer` (SQLite),
   `crates/testkit/tests/engine_inbox_service.rs`: the phone (a trusted device) hands in its
   grant, signs in with the inbox key and uploads two sealed photos through the inbox calls
   only; the claimer's `InboxAuthority` is built from the server's `devices` answer; one claim
   pass imports both with a real append that references the inbox-held chunks, deletes them, and another device downloads them. As found: a re-created item
   whose chunks the collection already holds completes on its first chunk put (later puts get
   404); a replay of a claimed and deleted item is recognised by its node (`already_claimed`,
   no commit) and deleted again.
   Session 11: the uploader in core, `crates/core/src/inbox/upload.rs`. New trait
   `InboxUploadApi` (`create_inbox_item`, `put_inbox_chunk`, `inbox_quota`: the inbox
   session's calls only, no `ServerApi`) and `InboxUploader::new(target, account KEM public
   key, inbox key, chunk params)`. `upload(api, rng, Photo, now_ms) -> Uploaded { item,
   chunks_sent }`: fresh `FileKey` per photo (wiped on return), content-defined chunks at the
   target's chunk epoch, chunk IDs declared in the signed header first, then each distinct
   chunk sealed just before it is sent (one sealed chunk in memory at a time). Never resumed:
   resuming would need the file key kept on the device; the open item expires and the next
   attempt makes a new one. Empty content is refused before the server is asked
   (`EngineError::EmptyPhoto`); an item the server doesn't call complete after its last chunk
   is an error. Thumbnails are not uploaded yet (no thumbnail chunk sealing under `ThumbKey`
   exists, and the claim doesn't reference them). Tests: payload opens only with the account
   key and the chunks reassemble the content, a repeated chunk is sent once, two uploads of
   the same photo share no chunk ID, a refused create sends nothing.
   Session 12: the adapters. Client `InboxHttp` (`crates/client/src/http/server.rs`):
   `InboxUploadApi` over an inbox `Session`; `InboxHttp::new` returns `None` for a full
   session, so the locked side can't be wired to the identity key by mistake. Testkit
   `ServiceServer::inbox_session(device, inbox key) -> ServiceInbox` signs in with the inbox
   scope on the real service. The end-to-end test (`engine_inbox_service.rs`) now uploads
   through `InboxUploader` (multi-chunk photo, recorded for the replay step); client test
   `the_uploader_sends_a_photo_over_an_inbox_session` runs the uploader over HTTPS and fetches
   every declared chunk with the full session.
   Session 13: large videos. An item declares at most the server's `max_batch` chunks (10 000
   by default, about 10 GB at the 1 MiB average chunk). `InboxUploader::with_limits(limits from
   GET /v1/info)` refuses a longer video locally after the ID pass and before any call
   (`EngineError::PhotoTooLarge { chunks, max }`): it costs no quota and waits for the normal
   sync on unlock; no splitting into several items (the claim would have to join them, and the
   server would learn which items belong together). `POST /v1/inbox/items` gets its own body
   limit sized from `max_batch` (128 bytes per declared chunk + 64 KiB), so an item at the batch
   limit is never cut off by the 1 MiB small-body limit (at 14 000 chunks it was over 1 MiB);
   unit test `an_item_at_the_batch_limit_fits_the_body_limit` encodes real sealed items of 1 to
   40 000 chunks. Core test: one chunk over the limit is refused with nothing sent, exactly at
   the limit uploads.
   Session 14: re-chunking of epoch-moved items (`crates/core/src/engine/claim.rs`). An item
   whose `chunk_epoch` is not the current collection epoch is downloaded and opened under its
   own file key and epoch with the same checks as a current claim (object epoch, declared
   lengths, size), cut again with the content-defined chunker under a fresh `FileKey` and the
   current epoch, and the chunks the server lacks are uploaded (batched like a normal upload);
   the record references only the new chunks, the inbox-held ones are left for the server's
   collection. The node ID still comes from the item's own epoch, so a replay after the
   rotation is recognised. Re-chunked content is kept across lost commit races of the same pass
   as long as the epoch stayed. Content that doesn't match is refused and kept like any other
   bad item. `ClaimReport::epoch_moved` became `rechunked` (imported items that needed it).
   The library folder check now runs before the epoch decision. Testkit `World::with_epochs(n)`
   (devices hold epochs `0..n`); test `an_item_of_an_older_epoch_is_rechunked_under_the_current_one`.
   Session 15: negative test for epoch-moved items (a payload whose size or declared chunk
   lengths disagree with its chunks is refused and kept, the good item beside it is still
   re-chunked and imported; the next pass refuses them again). The unlock check:
   `Uploaded` carries the item's `chunk_epoch`, the app keeps those records, and on unlock
   (after its own claim pass) `Engine::check_uploads(&[Uploaded]) -> UploadCheck { claimed,
   waiting, missing }`: claimed = the item's node is in the collection (live or deleted by the
   user), waiting = still listed complete in the inbox, missing = neither (dropped by the
   server, or an open item that expired). A server can keep listing an item forever; that
   shows as waiting, never as claimed. Test
   `the_unlock_check_tells_claimed_waiting_and_dropped_uploads_apart`.
6. sim, threat-model update, mutants, PR green on 3 OSes, merge.
   Session 16: the inbox simulator, `oxisoft_drive_sim::run_inbox(seed, config)` (crates/sim/src/inbox.rs,
   in-memory server). A locked phone uploads through core's `InboxUploader` over testkit's new
   `MemInbox` (an `InboxUploadApi` on `MemServer`: only declared chunks, complete after the last
   one); two devices claim at random (some passes with an injected `inbox_items`,
   `delete_inbox_item` or `append` failure, lost answers included), sync and delete photos; the
   server replays once-completed items and drops listed ones. At each settle: inbox drained,
   devices agree, no foreign content, and per upload the unlock check says claimed (held exactly
   once, or deleted and never back) or missing (only if the server dropped it, held nowhere),
   never waiting; no item is reported imported twice, no trusted item refused. 40 seeds x 3
   epochs x 60 ticks green in the unit test, which also asserts the runs reach lost items and
   recognised replays. The first run caught a wrong expectation in the sim itself: a dropped item
   the server later replays is legitimately imported, and a pass can commit and still fail before
   its report, so the collection (via the unlock check), not the reports, says what was claimed.
   Session 17: interrupted uploads in the sim (testkit `MemInbox::interrupt_after(n)` breaks the
   connection after n chunk puts, `expire_open()` is the server's lease running out): the item
   stays open and unlisted, the phone keeps nothing to resume with, at each settle the open items
   expire and none may be left; invariant 3 makes sure an interrupted photo never shows up. The
   unit test also asserts the runs reach interrupted uploads. `oxidrive-sim --scenario inbox`
   (and `cargo xtask sim --scenario inbox ...`) replays or searches inbox seeds, memory server
   only. Searches green: 300 seeds x 4 epochs x 60 ticks, 100 seeds x 6 epochs x 150 ticks.
   docs/threat-model.md updated (A1 can / cannot, A3 locked phone with the inbox on, the inbox
   tables in "What the server stores").
