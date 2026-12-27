# Threat model

oxidrive is built for extreme cases, not average ones: a seized or malicious server, a stolen
device, an attacker on the network, a future quantum computer and a compromised dependency or
CI. This document names what we protect, who we protect it from, what each adversary can and
cannot do, and where the code stands against that. Every claim about the code carries a
`file:line` reference; every gap links to its own ticket.

Status: review part 1 of 2 (cryptography, formats, sync protocol, server authentication).
Part 2 (server-side metadata in detail, client keystore and index on disk, error messages,
supply chain) follows on the same ticket.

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
- forge, alter or splice a commit: headers are Ed25519-signed by a trusted device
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
  its stored head and checks the hash link (`crates/core/src/remote.rs:152`).

Can today (gaps):

- **freeze** a device: answer "no new commits" forever. The client does not compare its head
  with other devices' signed head attestations (`crates/core/src/remote.rs:160`), so it can't
  tell "nothing changed" from "the server hides changes". Ticket DR-136.
- **fork** devices: show device A one chain and device B another after a common prefix. Head
  attestations exist in the format (`crates/proto/src/device.rs:226`) and the server stores
  them, but no client checks them yet. Ticket DR-136.
- **roll back the device list** on the client: the engine takes a static trusted-device map
  (`crates/core/src/engine.rs:59`); nothing on the client verifies the signed device list or
  remembers the highest version seen, so a revoked device could be presented as trusted again.
  The server-side check (`crates/server/src/service.rs:331`) does not help against a malicious
  server. Ticket DR-137.
- see sizes (padded with Padmé, so to about 12% at most:
  `crates/chunking/src/object.rs:109`, records `crates/proto/src/node.rs:145`), object and
  commit counts, timing and access patterns. Accepted: inherent to a sync server. Part 2 lists
  each field the server keeps.

### A2. Network attacker (MITM, passive or active)

TLS protects transport. Even with TLS broken (a mis-issued certificate, a trusted
self-signed setup gone wrong), the attacker is at most an A1: everything above holds because
nothing secret or unsigned crosses the wire. Sign-in is a signed challenge bound to the
origin (`crates/server/src/service/accounts.rs:241`), challenges are single use (line 249).
Session tokens are stored only as hashes (`crates/server/src/service/accounts.rs:287`, 307), so a
leaked database does not yield usable sessions.

### A3. Stolen device

- **Locked, disk encrypted by the OS**: protected by the OS. The device identity is meant for the
  OS keystore (`crates/crypto/src/keys.rs:425`); keystore design is DR-116.
- **Unlocked or with the disk readable**: the attacker holds the device's keys and the synced
  files. Nothing can protect data already on the device. What we must guarantee: once the user
  revokes the device from another one, it learns nothing **new**. That needs a key rotation on
  revocation (new account key epoch, new collection key epochs) so future data is under keys the
  revoked device never had. The protocol has the operation (`PUT /v1/keys`,
  `crates/proto/src/api.rs:173`) and old epochs stay readable through the chain of envelopes
  (`crates/proto/src/envelope.rs:23`), but no client performs the rotation on revoke yet.
  Ticket DR-124 (revoke protocol; per-folder keys DR-121).
- **Memory**: secret types wipe on drop and never print (`crates/crypto/src/secret.rs:1`,
  `crates/crypto/src/keys.rs:55`). Nothing yet keeps secrets out of swap or core dumps (no
  `mlock`, no `PR_SET_DUMPABLE`, no `RLIMIT_CORE`; a search of the workspace finds none). Ticket
  DR-118.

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

**Gap: authenticity is classical.** Every signature is Ed25519 (`crates/crypto/src/sign.rs:62`).
A quantum attacker can't read old data with that, but once one exists it could forge device
certificates, device lists and commits, and so make clients accept data or devices of its
choice. A hybrid Ed25519 + ML-DSA-65 signature is a format change. Ticket DR-120 (proposal for
Alex).

### A6. Malicious dependency, CI or build

`cargo deny` checks advisories, licences and sources in CI; versions are locked; CI tool pins
are exact (DR-110). Cryptographic primitives come only from RustCrypto, dalek and the hpke crate,
and only `oxisoft-drive-crypto` touches them (`crates/crypto/src/lib.rs:4`). Part 2 reviews the
remaining exposure (build scripts, proc macros, release signing).

## Cryptography review (part 1)

Checked and fine:

- **Nonces**: 192-bit random XChaCha20 nonces from the caller's CSPRNG for every seal
  (`crates/crypto/src/aead.rs:64`); no counters, no reuse risk across devices. HPKE nonces are
  derived per encapsulation.
- **Key separation**: one Rust type per key, so a meta key can't encrypt a chunk
  (`crates/crypto/src/keys.rs:13`); sub-keys come from BLAKE3 `derive_key` with frozen, distinct
  contexts (`crates/crypto/src/context.rs:1`).
- **Signature domain separation**: `context ‖ 0x00 ‖ message`, contexts contain no NUL
  (`crates/crypto/src/sign.rs:51`, test in `context.rs`). Verification is `verify_strict`
  (`crates/crypto/src/sign.rs:131`): no malleable signatures, no weak keys.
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

- DR-136: client freshness and fork detection with head attestations.
- DR-137: client verifies the signed device list and refuses version rollback.

Already filed, confirmed by this review:

- DR-118: keep secrets out of swap and core dumps.
- DR-119: supply chain (cargo-vet, pinned actions, signed releases, SBOM).
- DR-120: hybrid post-quantum signatures, Ed25519 + ML-DSA-65 (format change, proposal).
- DR-121: per-folder and per-file keys (so revocation can rotate only what a device could read).
- DR-124: remote wipe + revoke protocol, including key rotation on revoke.
