# The signed device list on the client (DR-137)

Status: design, 2026-12-29. Source: DR-117 threat model review (`docs/threat-model.md`, "Can
today (gaps)": roll back the device list) and the DR-124 gap (revoke without a cut-off).

## Goal

Today the engine takes a static trusted-device map (`EngineConfig::trusted`,
`crates/core/src/engine.rs`). Nothing on the client verifies the account-signed `DeviceList`
or remembers which version it saw last. The server checks list updates
(`crates/server/src/service.rs`, `replace_device_list`), which does not help against a
malicious server: it can serve an old list in which a revoked device is still trusted, or a
list it made up, and the client would trust whatever map it was built from.

After this ticket a client

1. trusts only devices of a device list that verifies with the account signing key, whose
   listed certificates verify too;
2. remembers the newest list it accepted (in the index, so it survives a restart) and refuses
   any served list that does not pass `DeviceList::check_update` against it: a lower version,
   the same version with other contents, another account, or a revoked device trusted again
   is a hard error that stops the sync pass (`EngineError::DeviceList`), never a silent
   fallback to the remembered list;
3. refuses commits a revoked device signs after its revoke (part 2, needs Alex's choice
   between the options below).

Part 1 needs no format change: `DeviceList`, `Devices` (`GET /v1/devices`),
`DeviceCertificate::verify` and `DeviceList::check_update` exist already.

## Part 1: verify, remember, build the trusted map from it

**Core, pure (`crates/core/src/devices.rs`):**

```text
verify_devices(input) -> Result<VerifiedDevices, DeviceListError>
  input: account, account verifying key, fetched Devices, remembered Option<Signed<DeviceList>>
  1. list = fetched.list.verify(account key); format + account checked
  2. remembered: same bytes as fetched -> unchanged (no write); else list.check_update(previous)
  3. every listed device (trusted AND revoked) needs a certificate in fetched.certificates whose
     hash is the entry's hash (trusted) / whose device is the id (revoked); verified with
     DeviceCertificate::verify; device id must match
  4. VerifiedDevices { list, signed, trusted: id -> key (listed, not revoked),
     revoked: id -> key, changed: bool }
```

Revoked devices keep their verifying key: a fresh device must still verify the commits a
revoked device signed before its revoke. Whether `GET /v1/devices` returns revoked
devices' certificates today is checked in session 2; if not, the client keeps the keys it
had (remembered certificates) and the server change is a route detail, not a format change.

**Index:** `IndexState.devices: Option<RememberedDevices>` (signed list bytes + the
certificates), `IndexTxn.devices`, SQLite migration `0004_device_list.sql` (client-local
storage only, one row). The memory index in testkit does the same.

**Engine:** a new `DevicesApi: ServerApi` trait (`devices() -> Devices`), adapters for the
HTTP client, the testkit memory/flaky/service servers. At the start of every sync pass (before
`refresh`) the engine fetches the list, runs `verify_devices` against the remembered one,
persists a changed list in the same transaction style as the head, and rebuilds
`config.trusted` from it. A refused list halts the pass with `EngineError::DeviceList` (shown
in `oxidrive status`, retried next pass, never auto-accepted). `EngineConfig` gains
`account_key: VerifyingKey`; the static `trusted` map stays only as the starting value for
the very first pass of a device that has no remembered list (its own enrolment list).

The daemon (DR-113) then builds no trusted map itself: it hands the account verifying key to
the engine. Until DR-113 lands, this works through the engine API and the tests.

**As built (session 5):** the pass is its own method, `Engine::devices_pass` (like
`attest_pass`), so `sync_once` keeps its plain `ServerApi` bound; the daemon runs it before
each sync. `EngineConfig.account: Option<AccountTrust>` (account id + verifying key; `None` =
static map only, `devices_pass` then fails with `EngineError::NoAccountKey`). A refused list is
kept in memory and `sync_once` returns `EngineError::DeviceList` until a pass accepts a list;
on open the engine rebuilds its maps from the remembered list (a remembered list that no longer
verifies refuses syncing the same way). Revoked devices' keys live in the engine (`revoked()`)
and verify only chain commits (sync, claims, backfill), never attestations or inbox items.
The index keeps the certificates in list order, not in the order the server sent them.
Tests: `crates/testkit/tests/engine_devices.rs`.

**Tests:** unit tests for every refusal (bad signature, other account, rollback, same version
other contents, unrevoke, missing/forged/mismatched certificate) and for unchanged/changed;
engine tests with a testkit `MaliciousServer` that serves an older list (pass halts, the
remembered list stays); sim: the real-server backends already revoke devices mid-run
(DR-124 s9b-2); `--scenario devices` (`crates/sim/src/devices.rs`) revokes one of three devices
mid-run and serves another the list from before the revoke for a while: a victim that followed
the revoke refuses it on every fault-free pass and syncs nothing until the real list is back,
across crashes and injected failures (replay `cargo xtask sim --scenario devices --seed N`).
Mutants on the diff.

## Part 2: a revoke cut-off (decision needed)

`DeviceList.revoked` lists ids only. A malicious server holding a revoked device's stolen
keys can append commits that device signs after its revoke; only the server's `Untrusted`
gate refuses them today. A revoke happens with a key rotation (DR-124): the revoked device
never gets the new epoch, so with its own keys it can only write records of the epoch that
was current at the revoke, or older.

**Option A: the list records where each revoke cuts.** `DeviceList` gets a field
`revoked_at: [(device, collection, seq)]`: the revoking device writes the head it knows of
each collection. Clients refuse a revoked device's commits above that seq. Format change
(new optional field, list format version stays readable). Catch: an honest commit by the
device can land between the revoker reading the head and the server taking the new list;
the server must then refuse the list (compare the heads) or every client halts on that
commit. Touches proto, server checks, every collection at revoke time.

**Option B: every commit names the device-list version it was made under.** Clients refuse a
commit by a device that the named version (or any older one the chain already passed)
revokes, and a version that goes backwards along the chain. Commit format change, all test
vectors change; strongest binding.

**Option C (recommended): no format change, bind the revoke to the key epoch.** Two client
rules: (1) along a chain, record epochs never go down (the server's epoch gate already makes
every honest chain look like that: a lagging device gets `KeyEpochMoved` and re-keys);
(2) right after the rotation the revoking device appends a commit at the new epoch (the
node-key rotation pass does that already). A revoked device's forged commits can then only
sit between its revoke and that first new-epoch commit; to keep them coming the server has
to refuse the revoker's appends, which the revoker sees, and hide the new-epoch commit from
the others, which is withholding that DR-136 head attestations report as an alarm.
Remaining window: commits a server slips in before the revoker's first new-epoch commit,
the same window as an honest race. No proto, server or vector change.

Recommendation: C now (fits "no format change", closes the open-ended attack, the rest is
covered by DR-136), A or B only if a later review wants a hard per-commit binding.

## Build order (sessions)

1. This note + decision ticket for part 2. 2. core `verify_devices` + tests; check revoked
certificates in `GET /v1/devices`. 3. index field + SQLite migration 0004 + memory index.
4. `DevicesApi` + adapters. 5. engine pass: fetch, verify, persist, rebuild trusted, halt.
6. part 2 as decided. 7. testkit malicious list server + engine tests. 8. sim fault.
9. threat model + docs, mutants, CI, merge. Part 2 split out to DR-143 (decision with Alex).
