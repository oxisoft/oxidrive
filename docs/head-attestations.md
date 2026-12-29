# Freshness and fork detection with head attestations (DR-136)

Status: design, 2026-12-29. Source: DR-117 threat model review (`docs/threat-model.md`, "Can
today (gaps)": freeze and fork). No format change: `HeadAttestation`
(`crates/proto/src/device.rs`), its signature context and the server routes exist already.

## Goal

A malicious server can today

1. **freeze** a device: answer "no new commits" for ever, so the device never sees what the
   others wrote and the user can't tell "nothing changed" from "the server hides changes";
2. **fork** devices: serve device A one chain and device B another after a common prefix.
   Each chain verifies on its own (`verify_chain` checks links and signatures, not that every
   device sees the same chain).

After this ticket a client with at least one other trusted device of the account

- raises an alarm and stops syncing the collection when another trusted device signs a head the
  server does not serve to it (withholding) or a different hash at a sequence number it knows
  (fork);
- shows how long ago another device last confirmed its view is current, so a frozen view (the
  server also hides the other devices' attestations) is visible as a growing age.

Out of scope: a single-device account has no second witness (stated in the threat model); the
signed device list on the client (rollback of the trusted set) is DR-137, this ticket takes the
trusted map the engine already has.

## What exists already

- `HeadAttestation { format, collection, seq, hash, device, time_ms }`, signed by the device
  (`SignContext::HeadAttestation`).
- `POST /v1/collections/{id}/heads`: the server checks the signature against the caller's
  certificate and that device and collection match the caller
  (`crates/server/src/service/collections.rs`), keeps the latest one per device and
  collection, and publishes `Event::Attestation { collection }`.
- `GET /v1/collections/{id}/heads`: every device's latest attestation. Client calls
  `Api::attest` / `Api::attestations` (`crates/client/src/http/mod.rs`).
- Nobody calls them: the engine never publishes and `RemoteState::refresh`
  (`crates/core/src/remote.rs`) only replays commits after its own head.

The server's checks protect honest devices from each other, not from the server: it can drop,
withhold, or serve an older attestation of a device. Everything below therefore treats the
server's answer as untrusted and only signed content as evidence.

## 1. Publishing

A device signs and posts `HeadAttestation { seq, hash }` of its verified head:

- after a refresh that moved the head, and after each successful append (the new head);
- as a heartbeat when it is online and its last post for that collection is older than
  15 minutes (`ATTEST_EVERY`), even if the head did not move. Without heartbeats an idle
  account would show a growing age although nothing is wrong.

`time_ms` comes from the engine's `Clock`. A failed post is logged and retried at the next
pass; it never fails a sync. A collection without a head yet (no commits) attests nothing.

## 2. What the client remembers

Two additions to the per-collection index (`IndexState` / `IndexTxn`, SQLite in
`crates/client/src/index.rs`, memory in `crates/testkit/src/index.rs`):

- **chain hashes**: `seq -> hash` of every commit this device verified. 40 bytes per commit
  (about 4 MB for 100 000 commits), written in the same transaction as the head. Needed to
  compare an attestation of an older head with the chain this device saw. An index created
  before this change has no history below its first recorded seq; for such a seq the client
  fetches `commits_after(seq - 1)` up to its first recorded commit once, checks the links
  (`verify_chain` from the attested seq to the recorded hash) and stores the hashes (backfill).
- **attestation memory**: per trusted device the newest verified attestation
  (`seq`, `hash`, `time_ms`). The server may serve an older attestation of a device (rollback)
  or none: the remembered one stays the evidence, the older one is ignored. Each device's
  attestation is checked once per new `seq`/`time_ms`, so the cost stays per new attestation,
  not per refresh.

## 3. The check (after every refresh)

`check_attestations(own head, chain hashes, memory, fetched attestations, trusted)` is a pure
function in core (`crates/core/src/attest.rs`), so every case is a unit test:

1. Drop what isn't evidence: an attestation that doesn't decode or verify against the trusted
   key of its `device`, a device not in the trusted map (unknown or revoked), another
   collection, a `format` it doesn't know, its own device's (the server can't forge it, and it
   proves nothing about the others). Dropped items are counted for the log, never an alarm: the
   server could otherwise trigger one with garbage.
2. Keep per device the newest of (fetched, remembered) by `(seq, time_ms)`.
3. For each device with `seq <= own head`: the hash must equal this device's chain hash at
   `seq`. Different = **fork** (`Alarm::Fork { device, seq, attested, ours }`). Two signed,
   different hashes at one seq cannot come from an honest server.
4. For each device with `seq > own head`: the server owes this device those commits. The
   engine refreshes once more (an honest race: the other device committed and attested between
   this device's commit fetch and its attestation fetch). Still above after that refresh =
   **withholding** (`Alarm::Withheld { device, seq, ours }`).
5. Freshness: `confirmed_ms` = the newest `time_ms` among other devices' attestations whose
   `(seq, hash)` equals the own head. If another device attests a higher seq that the client
   then fetched, the next pass confirms the new head. `time_ms` in the future (clock skew, or a
   lying device) counts as now for the age.

## 4. What an alarm does

- The engine stores the alarm in the index (`halted` for that collection, with the evidence:
  device, seq, both hashes) and returns `EngineError::ServerFork` / `ServerWithheld`. A halted
  collection makes no commits, applies no remote changes and deletes nothing locally; the files
  on disk stay as they are. It survives restarts (stored, not in memory).
- A halted device still publishes its last verified head once (no heartbeat). The statement
  stays true, and it is the only way the other side of a fork learns about it when this
  device caught the fork first (the victim attested its branch early, the honest devices halt
  on it, and without their heads the victim would never see a different hash at a seq it knows).
- `oxidrive status` shows the halted collection with the evidence and the device names;
  `Event`/notifier raises it like a full disk (DR-134). The daemon keeps polling attestations
  so the status stays current.
- Resuming is a user decision (`oxidrive collection resume <name>` after the user checked the
  server, e.g. after a restore from backup). Out of scope here; until then the halt stays.
  A server restored from an old backup also looks like withholding to every device that saw
  newer commits: that is correct, the newer commits are missing from the server.
- Freshness: `oxidrive status` prints "confirmed current by <device> <age> ago" per collection
  and a warning when the age passes 24 hours while the daemon was online the whole time.

## 5. What it does not catch

- A server that hides every other device's attestation from A and A's from them: no alarm,
  only the freshness age grows (shown, warned at 24 h). That is the best a client can do
  without another channel between devices.
- A fork the other devices never attest (offline devices): detected when they come back online
  and attest.
- One device only: nothing to compare with.

## Tests (Done = all green)

- core unit (`attest.rs`): honest equal heads confirm; lagging device with the same hash at its
  seq confirms nothing and raises nothing; different hash at a known seq = fork; seq above own
  head after the second refresh = withheld; the race (attestation ahead, commits arrive on the
  second refresh) raises nothing; forged signature, untrusted or revoked device, wrong
  collection, own device, unknown format are dropped without alarm; server rollback to an older
  attestation keeps the remembered one; future `time_ms` clamps the age.
- index: chain hashes and attestation memory round trip (SQLite + memory), backfill of an old
  index verifies links and refuses a broken one.
- engine: publishes after refresh and append and on the heartbeat, not on every pass; a halted
  collection commits nothing, survives a restart; post failures don't fail a sync.
- testkit: `MaliciousServer` (one shared in-memory server; `freeze` stops serving one device
  commits after its current head, `fork` gives it its own copy, `hide_attestations` keeps the
  signed heads apart); `tests/malicious_server.rs` covers freeze, hidden freeze, a fork caught
  by the victim and a fork caught by the others first (and passed on to the victim by their
  halted heads).
- sim: `--scenario malicious` (3 devices, random victim and episode: honest, freeze, hidden
  freeze, fork, under injected failures, crashes and clock steps); invariants: the victim
  raises the alarm within one pass after an honest device (halted or not) publishes past the
  split, never writes a commit after it, and nobody raises a false alarm. The sync scenario's
  invariant 6 checks that an honest server raises no alarm (200 random seeds).
  Seed counts: every push runs seeds 0..40 (`every_episode_passes_on_some_seeds`, all four
  episodes drawn); the daily stress job (`cargo xtask stress`) runs seeds 1000..1300
  (`many_seeds`, `#[ignore]`, about 40 s in debug) and requires at least 100 of them to catch
  an episode. A failure prints its seed and trace; replay with
  `cargo xtask sim --scenario malicious --seed N`, search more with
  `cargo xtask sim --scenario malicious --runs K --from S` (memory server only).
- client HTTP: attest + fetch against the real server (SQLite).
- mutants on the diff, as for DR-121/DR-123/DR-124.

## Build order (sessions)

1. This note. 2. index: chain hashes + attestation memory + backfill (core types, SQLite,
testkit). 3. core `attest.rs` check + unit tests. 4. `HeadAttestApi` trait (attest, attestations)
+ client/testkit adapters. 5. engine: publish, heartbeat, check after refresh, halt state.
6. daemon status, notifier, freshness line. 7. testkit malicious servers + sim scenarios.
8. threat model update, mutants, CI, merge.
