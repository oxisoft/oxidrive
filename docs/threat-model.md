# Threat model

oxidrive is built for extreme cases, not average ones: a seized or malicious server, a stolen
device, an attacker on the network, a future quantum computer and a compromised dependency or
CI. This document names what we protect, who we protect it from, what each adversary can and
cannot do, and where the code stands against that. Every claim about the code carries a
`file:line` reference; every gap links to its own ticket.

Status: full review as of DR-117 (cryptography, formats, sync protocol, server
authentication, server-side metadata, client data on disk, error messages, supply chain).
Re-review on every format, protocol or crypto change.

## Assets

1. **File contents** (chunks) and **thumbnails**.
2. **Names and structure**: file and folder names, the tree, sizes, timestamps (node records).
3. **Keys**: recovery key, account key (all epochs), collection keys and the keys derived
   from them, device identities (signing + KEM), account signing and KEM keys, pairing secret.
4. **Integrity of the tree**: no one but a trusted device can add, change, remove, reorder or
   replay changes, and no one can hide changes from a device without it noticing.
5. **The device set**: who is trusted, who was revoked.
6. **Metadata the server must see to work**: account, devices, collection count, stored bytes,
   object count and sizes, commit count, timing and IP addresses of requests.

Asset 6 is the honest limit of the design: the server needs it to store and serve data. The
goal there is to minimise and blur it, not to hide it.

## Adversaries

### A1. Malicious or seized server (including its operator and its backups)

Can: read everything stored and every request; drop, delay, reorder or replay responses; serve
old state; serve different state to different devices (fork); refuse service; delete data.

Cannot (by design):

- read contents, names or structure: chunks and records are XChaCha20-Poly1305 under
  collection-derived keys (`crates/crypto/src/aead.rs:56`, `crates/proto/src/node.rs:136`);
- forge, alter or splice a commit: headers carry a hybrid Ed25519 + ML-DSA-65 signature of a
  trusted device
  (`crates/proto/src/commit.rs:175`) and records are bound by AAD to collection, node, sequence
  number and epoch (`crates/proto/src/node.rs:195`), so a record can't be moved to another node
  or commit;
- move a wrapped key to another account, epoch, device or collection: envelope AAD binds all
  four (`crates/proto/src/envelope.rs:77`), and the plaintext carries the key's type tag
  (`crates/crypto/src/keys.rs:455`);
- add a device of its own: device certificates and lists are signed with the account signing
  key (`crates/proto/src/device.rs:102`), and pairing is authenticated by an out-of-band
  secret the server never sees (`crates/crypto/src/pairing.rs:1`);
- un-revoke a device in a list update it accepts (`crates/proto/src/device.rs:175`);
- roll a device back below the head it already verified: the client replays only commits after
  its stored head and checks the hash link (`crates/core/src/remote.rs:152`);
- inject, alter or redirect a photo inbox item (DR-123, `docs/photo-inbox.md`): an item header
  is signed by an inbox key that a trusted device granted with its own identity signature, and
  claimers check grant and item against the device certificate and the current device list
  (`crates/core/src/inbox.rs:72`); the payload is sealed to the account's X-Wing key with AAD
  binding account, collection, device, item and epochs (`crates/proto/src/inbox.rs:247`);
- **freeze** a device ("no new commits" forever) or **fork** devices (different chains after a
  common prefix) unnoticed once another device attests past the split: every device publishes a
  signed head attestation after a refresh or commit, and after each refresh checks the
  attestations of trusted devices against its own hash chain (`crates/core/src/attest.rs:158`).
  A different hash at a seq it knows is a fork, a seq above what the server serves (after a
  second refresh) is withholding; either halts that collection, stored in the index, with no
  commit, apply or delete, across restarts (`crates/core/src/engine.rs:255`; resuming is a
  user decision, no command for it yet). A halted
  device still publishes its last verified head once, so the other side of a fork learns too.
  Tested by `crates/testkit/tests/malicious_server.rs` and `oxidrive-sim --scenario malicious`
  (DR-136);
- roll back the device list: the client verifies the account-signed list itself
  (`crates/core/src/devices.rs:80`, account key, format, certificates of every trusted and
  revoked device), remembers the last list it accepted in the index, and refuses a lower or
  equal version with other contents or a revoked device trusted again. The engine's device
  pass (`crates/core/src/engine/devices.rs:64`) rebuilds the trusted map only from a verified
  list; a refused list stops syncing (`EngineError::DeviceList`) until a pass accepts a list
  again, across restarts. Revoked devices' keys are kept for verifying their earlier commits
  only, never for attestations or the inbox. Tested by `crates/testkit/tests/engine_devices.rs`,
  `crates/testkit/tests/malicious_devices.rs` and `oxidrive-sim --scenario devices` (DR-137,
  `docs/device-list.md`);
- make a claimed or user-deleted photo come back by replaying its inbox item: the node ID is
  derived from the item ID under the collection's ID key (`crates/proto/src/inbox.rs:362`), so
  the claimer finds the node (live or tombstone) and only deletes the item
  (`crates/core/src/inbox.rs:115`).

Can today (gaps):

- **freeze** a device unnoticed only if it also keeps every other device's head attestations
  from it (and its own from them): then no alarm is possible, only the freshness age grows
  ("confirmed current by another device <age> ago" in `oxidrive status`, warned after 24 h). A
  freeze or fork the other devices do attest is caught, see below (DR-136,
  `docs/head-attestations.md` §5). One device alone has nothing to compare with.
- serve a device that never saw a revoke the genuine older device list (withholding the
  revoke). The list is account-signed, so this is only a delay: the device follows the revoke
  as soon as any newer list reaches it, and the freshness checks above bound how long the
  server can keep it behind (DR-136).
- see sizes (padded with Padmé, so to about 12% at most:
  `crates/chunking/src/object.rs:109`, records `crates/proto/src/node.rs:145`), object and
  commit counts, timing and access patterns. Accepted: inherent to a sync server. The section
  "What the server stores" lists each field.
- drop, withhold or delay photo inbox items, or let an interrupted upload expire. Not hidden:
  the phone keeps the IDs it uploaded and on unlock `Engine::check_uploads` reports each as
  claimed, waiting or missing (`crates/core/src/engine/claim.rs`); the app must show waiting
  and missing ones. A server can list an item forever, which shows as waiting, never claimed.

### A2. Network attacker (MITM, passive or active)

TLS protects transport. Even with TLS broken (a mis-issued certificate, a trusted
self-signed setup gone wrong), the attacker is at most an A1: everything above holds because
nothing secret or unsigned crosses the wire. Sign-in is a signed challenge bound to the
origin (`crates/server/src/service/accounts.rs:241`), challenges are single use (line 249).
Session tokens are stored only as hashes (`crates/server/src/service/accounts.rs:287`, 307), so a
leaked database does not yield usable sessions.

### A3. Stolen device

- **Locked, disk encrypted by the OS**: protected by the OS. On desktops the device record
  (account id + device identity) lives in the OS keyring (`crates/daemon/src/secrets.rs`,
  `KeyringStore`), which the OS locks with the user session (DR-116).
- **Locked, with the photo inbox on** (DR-123): the phone keeps only the inbox signing key, the
  account's X-Wing public key and the IDs it uploaded. An attacker who extracts them can upload
  junk into the inbox (quota; the user revokes the device, which ends the grant and every inbox
  session at once, `crates/server/src/service/inbox.rs:190`) but reads nothing: an inbox session
  has no list, read or delete route, and the inbox key opens nothing. A photo whose upload was
  under way is lost with the phone; its file key is wiped after each upload.
- **Unlocked or with the disk readable**: the attacker holds the device's keys and the synced
  files. Nothing can protect data already on the device. What we must guarantee: once the user
  revokes the device from another one, it learns nothing **new**. That needs a key rotation on
  revocation (new account key epoch, new collection key epochs) so future data is under keys the
  revoked device never had. Done in DR-124 (`docs/device-revoke.md`): the revoking device puts
  a new account-signed device list, then rotates the account and collection keys
  (`crates/core/src/rotation.rs:99`, envelopes for every trusted device and the recovery key,
  none for the revoked one; old epochs stay readable through the chain of envelopes,
  `crates/proto/src/envelope.rs:23`) and the node keys of every folder and file it could read
  (`crates/core/src/node_rotation.rs:94`, resumable, finished by whichever device syncs next,
  `crates/core/src/engine.rs:309`). The server ends the revoked device's sessions, refuses its
  sign-in and its commits (`Untrusted`, `crates/server/src/service.rs:534`) and refuses commits
  under an old epoch (`KeyEpochMoved`). A signed `DeviceWipe` makes the lost device erase its
  keys, index, cache and optionally its files on next contact (`crates/core/src/wipe.rs:88`).
  The sim revokes devices mid-run and keeps the revoked one syncing with old and stolen keys.
  Clients verify the device list themselves since DR-137 (A1 above), so a malicious server can
  no longer present a revoked device as trusted again.
  **Gap left (DR-143):** `DeviceList.revoked` carries no cut-off, and clients must keep a revoked
  device's verifying key so a fresh device can still verify its old commits. A malicious server
  holding a stolen device key could therefore append commits that device signs after its
  revoke; today only the server's `Untrusted` gate stops that. Binding each revoke to a chain
  position (options in `docs/device-list.md`, "Part 2") waits on the decision in DR-143.
- **Memory**: secret types wipe on drop and never print (`crates/crypto/src/secret.rs:1`,
  `crates/crypto/src/keys.rs:55`). `oxidrived` and `oxidrive-server` harden themselves first
  thing in `main` (`crates/harden`, DR-118): `RLIMIT_CORE` 0 on Unix, `PR_SET_DUMPABLE` 0 on
  Linux (no core dump, and no same-user debugger or `/proc/<pid>/mem` read), and `mlockall` of
  current and future pages on Linux/BSD when the memory-lock limit is unlimited. The sample
  units in `contrib/systemd/` add `MemorySwapMax=0` and a sandbox (`systemd-analyze security`:
  server 1.2, daemon 1.9). Left open: macOS has no `mlockall` and Windows no core-dump or
  page-lock control without `unsafe` code, so there a secret can still reach swap (or a
  hibernation file); full-disk encryption covers that case.

### A4. Coerced user

A user forced to unlock a device or hand over the recovery phrase loses that data: no design
change protects against that, and oxidrive does not claim deniability. What we do: the recovery
key has full 256-bit strength (`crates/crypto/src/recovery.rs:1`), so the server can't brute
force it offline; it is never derived from a password.

### A5. Quantum attacker, harvest now, decrypt later

Everything stored is safe against a future quantum computer as long as one of its classical or
post-quantum parts holds:

- symmetric encryption is 256-bit XChaCha20-Poly1305 (Grover leaves ~128-bit security);
- keys wrapped to a public key use HPKE with the X-Wing hybrid KEM, X25519 + ML-KEM-768
  (`crates/crypto/src/kem.rs:1`), so recorded envelopes stay closed unless both break.

Authenticity is hybrid too (DR-120, signature suite 2). Every signature is an Ed25519 signature
AND an ML-DSA-65 (FIPS 204) signature over the same bytes, and verification needs both
(`crates/crypto/src/sign.rs:223`): no path accepts one half alone, and suite 1 (Ed25519 only)
is refused. A forger of device certificates, device lists or commits must break Ed25519 (a
quantum computer) and ML-DSA-65 (a classical or quantum break of the lattice scheme) at once.

- **Framing**: both halves sign `HYBRID ‖ 0x00 ‖ context ‖ 0x00 ‖ message`
  (`crates/crypto/src/sign.rs:80`), so a half can't be lifted out and replayed as a plain
  Ed25519 or plain ML-DSA signature of the same context.
- **One secret**: a device or account keeps one 32-byte seed; BLAKE3 `derive_key` with two frozen
  contexts expands it into the Ed25519 seed and the ML-DSA-65 seed (`crates/crypto/src/sign.rs:107`).
  Keystore and envelope material stays 32 bytes; the two halves are independent keys.
- **Sizes**: public key 1984 bytes (32 + 1952), signature 3373 bytes (64 + 3309). A device
  certificate is about 6.6 KB and a commit header grows by 3.3 KB, far under the 1 MiB request
  cap (`crates/server/src/api.rs:28`) and the commit budget (`crates/core/src/engine.rs:40`).
  Server columns are unbounded BLOB/BYTEA.
- **Hedged signing**: ML-DSA-65 signs in the FIPS 204 hedged mode (fresh randomness mixed with the
  key), which resists fault and side-channel attacks better than the deterministic mode. As a
  consequence the same message signed twice gives two different signatures, so a commit's hash is
  fixed when it is signed, not by its contents. The engine signs a commit once and stores it, so
  this creates no forks; format vectors pin a stored, signed commit byte for byte instead.
- **Implementation choice: aws-lc-rs**, not RustCrypto `ml-dsa`. aws-lc-rs was already in the tree
  for TLS (X25519MLKEM768, `docs/tls-provider.md`), so it adds no new dependency. Its ML-DSA comes
  from mldsa-native (PQ Code Package), whose C code carries CBMC proofs of memory safety and whose
  assembly is proved in HOL Light and written to be constant time; AWS-LC is maintained by a team
  with a security response process. We build the regular `aws-lc-sys`, not the FIPS module, so we
  claim the code quality, not a FIPS certificate. RustCrypto `ml-dsa` is pre-1.0 and unaudited and
  has already had a published vulnerability (CISA bulletin SB26-033, January 2026); it would also be
  one more crypto crate to trust. Known-answer check: the IETF LAMPS ML-DSA-65 example key (seed 00..1f)
  matches byte for byte (`crates/crypto/src/sign.rs:335`); RFC 8032 vectors cover the Ed25519 half.

### A6. Malicious dependency, CI or build

`cargo deny` checks advisories, licences and sources in CI; versions are locked; CI tool pins
are exact (DR-110). Cryptographic primitives come only from RustCrypto, dalek, the hpke crate and
aws-lc-rs (ML-DSA-65 and TLS),
and only `oxisoft-drive-crypto` touches them (`crates/crypto/src/lib.rs:4`). The section
"Supply chain" below covers the rest of the exposure.

## Why there is no web app

oxidrive has native, signed apps only. A browser client is ruled out by design, not left for
later:

- **The server delivers the code on every visit.** A web app's JavaScript comes from the server
  each time it loads. A malicious or seized server (A1) can serve one chosen user a modified
  build, once, that sends keys or plaintext away before anything is encrypted. Nobody else sees
  that build and nothing on the user's side can verify it. End-to-end encryption whose code
  comes from the party it protects against is not end-to-end. A native app is installed once,
  signed by us, updated through stores or package managers that pin our signing key, and the
  same binary goes to everyone.
- **No hardware key storage in browsers.** Native apps keep the device identity in the OS
  keystore (Secure Enclave, Android Keystore/StrongBox, TPM, Keychain; DR-116). A browser offers
  extractable keys in IndexedDB or non-extractable WebCrypto keys whose algorithms don't include
  ours (XChaCha20, X-Wing, Ed25519 domain framing), so the device key would sit in storage any
  script on the origin can reach.
- **The browser is a larger, shared attack surface**: extensions with page access, XSS on the
  origin, and caching layers between user and server all see what the page sees.

Possible later, only as an option: a view and download only web client, off by default per
account, that can never sign a device in, never see the recovery phrase and never approve a
pairing. Anyone who turns it on accepts the first point above for the files they open there.

## What the server stores

Every table in `crates/server-sqlite/migrations/` (PostgreSQL has the same columns) and what it
tells a server operator:

- **accounts** (`0001_schema.sql:4`, `0002_api.sql:4`, `0003_admin.sql:4`): account ID, public
  signing and KEM keys, status, quota and used bytes, creation time, an admin label, deletion time.
  The label is free text the admin types (an e-mail address, for instance): the only place a
  real-world identity can enter, and only if the operator puts it there.
- **device_lists, device_certificates** (`0001_schema.sql:13`, `:19`): the signed device set
  with its version, and one certificate per device. These tell the server how many devices an
  account has, when one was added or revoked, and each device's public keys and creation time. The device name is
  encrypted inside the certificate (`sealed_name`, `crates/proto/src/device.rs:44`).
- **collections** (`0001_schema.sql:26`, `0002_api.sql:5`): ID, owner, encrypted config (opaque),
  retention days, creation and deletion times.
- **commits** (`0001_schema.sql:34`): sequence number, hash, signed header, author device and
  receive time. The header (`crates/proto/src/commit.rs:25`) is signed, not encrypted: it shows
  which device committed when (`time_ms`), the key epoch and how many records the commit holds.
- **records** (`0001_schema.sql:44`): per changed node the node ID, record hash, encrypted body and
  when it was superseded. The node ID and the chunk list are visible on purpose so the server can
  count references (`crates/proto/src/node.rs:28`, `:32`). Consequences: the server knows how many
  nodes exist, which node changed in which commit (an edit history per node, without names), how
  many chunks a node has and so its padded size, and when two versions of ONE file share chunks
  (an edit that kept most of the content). Since chunk format 2 (DR-121) chunk IDs are per file,
  so two different nodes with the same content no longer share chunks. It can't tell a file from a folder or a deleted
  node by name, and the tree structure (`parent`) is inside the encrypted payload
  (`crates/proto/src/node.rs:58`). Folders and deleted nodes both have an empty chunk list
  (`crates/proto/src/node.rs:125`), so they look alike.
- **record_chunks, chunks** (`0001_schema.sql:61`, `:72`): chunk IDs per record and each chunk's
  padded size and storage time. Chunk IDs are keyed BLAKE3 hashes under the FILE's own ID key
  and chunk boundaries come from a gear table keyed by the file's chunking key
  (`crates/chunking/src/object.rs`, `ChunkKeys::new`; DR-121), so the server can't test whether a user holds a known file
  (no confirmation-of-file attack) and can't match chunks across collections or accounts.
- **leases, lease_chunks** (`0001_schema.sql:80`, `:86`): short-lived upload reservations.
- **invites** (`0002_api.sql:10`): hashes of invite codes only, expiry, use time, admin label.
- **challenges, sessions** (`0002_api.sql:16`, `:22`): sign-in nonces (public, single use) and
  session token hashes only (`crates/server/src/service/accounts.rs:287`).
- **envelopes** (`0002_api.sql:32`): wrapped keys, sealed with HPKE/X-Wing or the account key; the
  server sees kind, epoch, recipient device and collection, so it knows when keys were rotated.
- **pairings** (`0002_api.sql:42`): the pairing request and approval in transit, authenticated by
  the out-of-band secret the server never sees; deleted on expiry
  (`crates/server-sqlite/src/lib.rs:1616`).
- **attestations** (`0002_api.sql:49`): signed head attestations per device and collection, which
  show how far each device has synced.
- **heartbeats** (`0003_admin.sql:13`): server process liveness only.
- **sessions.scope, inbox_grants, inbox_items, inbox_chunks** (`0004_inbox.sql:5`, `:10`, `:25`,
  `:41`; DR-123): whether a session is a full or a write-only inbox one; per device its signed
  inbox grant (public inbox key, collection, issue time); per uploaded photo the signed item
  header (item ID, device, epochs, the declared chunk IDs and so the padded size, creation time),
  the sealed payload and whether it is complete. The server learns that a device uploads in the
  background, when, how much, and when an item is claimed (deleted); names, dates, places and
  images are inside the sealed payload and the chunks.
- **device_wipes** (`0005_wipes.sql:7`; DR-124): per wiped device the signed wipe command
  (account, target and issuing device, the revoking list version, whether files are erased too,
  issue time). The server learns which device the user reported lost, from which device and
  when; it can deliver or withhold the command but not forge, widen or redirect it.

The server keeps no request log: the only per-request use of the client address is rate
limiting (`crates/server/src/api/wire.rs:196`), and the server writes no access log lines
(`tracing` calls in `crates/server/src` are about startup, TLS reloads and maintenance). A
reverse proxy in front of it (nginx) logs whatever it is configured to log; operators should
turn access logs off or shorten them. Superseded records stay on the server, encrypted, until
the collection's retention period prunes them (`0001_schema.sql:50`): a seized server holds
history for that long, as ciphertext.

Accepted: everything above is either needed to sync, encrypted, or a public key. The visible
node IDs and chunk lists are the biggest leak beyond sizes and timing; hiding them would mean
the server can't garbage collect, which needs a different storage design. Revisit if a
private-information-retrieval or client-driven garbage collection design becomes worth it.

## Client data on disk

- **Synced files** are plaintext in the user's folder, as the user expects. Temporary files of
  downloads sit inside the folder's engine directory (`crates/client/src/fs.rs:20`) and are
  removed at the next start (`crates/client/src/fs.rs:160`).
- **The index** (`crates/client/src/index.rs:1`) is a SQLite file holding the decrypted metadata
  of the folder (names, sizes, chunk lists) and no keys. Since DR-138 it is created 0600 on
  Unix and an older, wider file (and its `-wal`/`-shm`) is narrowed at open
  (`create_private`/`restrict` in `crates/client/src/index.rs`); on Windows it relies on the
  user profile's ACL. Deleted rows are zeroed (`PRAGMA secure_delete = ON`), and a transaction
  that removes entries ends with `wal_checkpoint(TRUNCATE)`, so the names of files the user
  deleted survive in neither the database nor the WAL (tests
  `a_removed_name_leaves_no_trace_on_disk`, `the_index_files_are_private`). Left: renames
  overwrite a row in place, so an old name can sit in the WAL until the next delete or
  automatic checkpoint.
- **Headless device keystore** (DR-116, reviewed against this document): the device record is
  sealed in `<data dir>/oxidrive/keystore` (0600 in a 0700 directory) with a 256-bit key from
  the OS CSPRNG (`crates/crypto/src/keystore.rs`, XChaCha20-Poly1305 under a BLAKE3-derived
  key, header as associated data). A disk image with the keystore file alone reveals nothing
  and any change to the file fails to open (`WrongKey`, fuzzed: `fuzz/fuzz_targets/keystore_open.rs`).
  The protection is only as good as the key file's placement: the default `keystore.key` next
  to the config sits on the same disk, so a thief with the whole disk opens both. Admins who
  need at-rest protection keep the key on another medium (systemd credential, docker secret,
  removable media) and point `OXIDRIVE_KEYSTORE_KEY_FILE` at it; docs/client.md says so. An
  attacker with root on a running device reads the key file and the process memory anyway;
  out of scope like A3's unlocked case. Losing the key means pairing the device again, not
  losing data (account and collection keys come from the server as envelopes).

## Error messages

- The sign-in challenge answers unknown devices too, so it does not reveal which devices exist
  (`crates/server/src/service/accounts.rs:215`). A timing difference remains (a known device's
  challenge is written to the database, line 228): it can confirm a device ID the attacker
  already knows, which is a public key. Accepted.
- Everything wrong with a sign-in answer is the same `Unauthorized`
  (`crates/server/src/service/accounts.rs:252`, `:266`); a disabled account is reported only
  after a valid signature.
- Store and blob failures reach the client as a bare "internal error"; only client errors carry
  their message (`crates/server/src/api/wire.rs:80`, test `only_internal_errors_hide_their_message`).
- Client-error messages ("KEM key of another account", "envelopes of another epoch") describe the
  caller's own request and are returned only to a signed-in device of that account.

## Supply chain

- `cargo deny` refuses unknown registries and git sources and yanked crates (`deny.toml:22`,
  `:81`); `Cargo.lock` pins 411 packages.
- Our crates have no build scripts, but dependencies bring 59 build scripts and 22 proc macros,
  each running with the build user's rights on developer machines and CI. A malicious release of
  any of them could steal CI secrets or alter the binary. Mitigations: the lockfile, `cargo deny`
  advisories, CI jobs with `permissions: {}` by default and `contents: read` where needed
  (`.github/workflows/ci.yml:8`), third-party actions pinned by commit hash
  (`.github/workflows/ci.yml:43`), and cargo-vet (`cargo xtask vet`, part of `cargo xtask ci`):
  every dependency version needs an audit for `safe-to-deploy` (`safe-to-run` if dev-only),
  ours in `supply-chain/audits.toml` or one imported from Mozilla, Google, Bytecode Alliance,
  ISRG, Zcash or Embark (pinned in `supply-chain/imports.lock`). The versions locked when
  cargo-vet was adopted are exempted in `supply-chain/config.toml`; a new crate or a bumped
  version fails CI until it is reviewed. The exemptions are the remaining debt: shrink them,
  never grow them without a review. DR-116 (OS keyring) added 20: the keyring-core stores
  (open-source-cooperative, the keyring-rs maintainers), the zbus D-Bus stack (z-galaxy),
  RustCrypto aes/cbc/block-padding/cpubits (the Secret Service transport encryption) and
  memoffset/uds_windows; reviewed for provenance only (publisher, repository, maintainers),
  not line by line. Crates by David Tolnay, Josh Stone, Andrew Gallant and Ashley Mannix are
  covered by `trusted` entries, as Mozilla, ISRG and Bytecode Alliance trust them. DR-146 added,
  on the same rule, Alice Ryhl for tokio and Sean McArthur for reqwest and hyper-util (trusted by
  Mozilla and Bytecode Alliance), and our own delta audit of data-encoding 2.11.1 to 2.12.0.
  DR-158 trusted David Tolnay for ryu and serde_json too and added our own delta audits of the
  wasm-bindgen family, cc, find-msvc-tools, inotify-sys, smallvec and
  zbus-secret-service-keyring-store.
- Releases (`.github/workflows/release.yml`) build on GitHub-hosted runners from the tag alone,
  with no build cache (a pull request cannot poison what a release compiles) and a lockfile
  check (`--locked`). Every archive, its CycloneDX SBOM and `SHA256SUMS` get a Sigstore-signed
  GitHub build provenance attestation; every archive also an SBOM attestation. Users verify with
  `gh attestation verify --signer-workflow ...` (README, "Verifying a release"), which ties a
  file to this repository, this workflow and the tag. A stolen maintainer laptop alone cannot
  produce a valid attestation. The Linux `oxidrive-server` build is reproducible: the release
  workflow's dry run (every pull request touching it) builds it a second time from another
  directory with a fresh target dir and fails unless the bytes match, so anyone can rebuild the
  tag and compare instead of trusting the attestation blindly. Remaining: the check runs on
  pull requests, not on the tag build itself, and only on Linux.

## Cryptography review

Checked and fine:

- **Nonces**: 192-bit random XChaCha20 nonces from the caller's CSPRNG for every seal
  (`crates/crypto/src/aead.rs:64`); no counters, no reuse risk across devices. HPKE nonces are
  derived per encapsulation.
- **Key separation**: one Rust type per key, so a meta key can't encrypt a chunk
  (`crates/crypto/src/keys.rs:13`); sub-keys come from BLAKE3 `derive_key` with frozen, distinct
  contexts (`crates/crypto/src/context.rs:1`).
- **Signature domain separation**: `HYBRID ‖ 0x00 ‖ context ‖ 0x00 ‖ message`, contexts contain
  no NUL (`crates/crypto/src/sign.rs:80`, test in `context.rs`). The Ed25519 half verifies with
  `verify_strict` (`crates/crypto/src/sign.rs:232`): no malleable signatures, no weak keys; the
  ML-DSA-65 half must verify as well.
- **Signed bytes, not re-encoded values**: verification runs over the kept bytes and decodes only
  afterwards (`crates/proto/src/signed.rs:1`).
- **Constant time**: `Digest` equality is constant time (`crates/crypto/src/hash.rs:16`), which
  covers the pairing MAC check (`crates/crypto/src/pairing.rs:51`). The sign-in nonce comparison
  (`crates/server/src/service/accounts.rs:251`) is not constant time, which is fine: the nonce is
  public and single use.
- **Recovery**: 256 random bits as 24 BIP-39 words, no password KDF needed.

Accepted risks:

- **Compression before encryption** (`crates/chunking/src/object.rs:102`): the padded size can show
  how well a chunk compresses. Padmé limits this to a few bits per chunk, and compression is used
  only when it makes the padded object smaller. An attacker who can also inject content into the
  same file could learn more (CRIME-style); this matters only for files that mix secret and
  attacker-chosen content. Revisit if a real case shows up.
- **Stack copies of key bytes**: a few conversions copy 32-byte arrays through the stack
  (`crates/crypto/src/keys.rs:123`), which `zeroize` can't reach. Low value to an attacker who
  can read process memory anyway.

## Gaps (tickets)

New from this review:

- DR-136: client freshness and fork detection with head attestations. Done (`docs/head-attestations.md`).
- DR-137: client verifies the signed device list and refuses version rollback. Done
  (`docs/device-list.md`). Binding each revoke to a chain position, so commits a revoked device
  signs later are refused by clients too, is split out: decision DR-143.
- DR-138: index file private (0600) and deleted names wiped from disk (`secure_delete`).

Already filed, confirmed by this review:

- DR-118: keep secrets out of swap and core dumps. Done (crates/harden, contrib/systemd); macOS and Windows remain best effort.
- DR-119: supply chain (cargo-vet, pinned actions, signed releases, SBOM).
- DR-120: hybrid post-quantum signatures, Ed25519 + ML-DSA-65 (done, signature suite 2).
- DR-121: per-folder and per-file keys (so revocation can rotate only what a device could read);
  design in `docs/node-keys.md`.
- DR-124: remote wipe + revoke protocol, including key rotation on revoke (done; the client-side
  revoke cut-off is DR-143).
