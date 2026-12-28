# Node keys: per-folder and per-file keys (DR-121)

Status: design, format v2 of node records and chunk objects. Sharing itself is NOT in v1; this
note fixes the storage format now, while no user data exists, so that any folder or file can be
shared later at any depth without re-encrypting or re-uploading file content.

## Why

Today one `CollectionKey` derives `MetaKey`, `DataKey`, `IdKey`, `ChunkingKey` and `ThumbKey` for
the whole collection (`crates/crypto/src/keys.rs`). Whoever holds it reads the whole collection,
so only whole collections could ever be shared, and revoking a reader means rotating everything.

## The key tree

```text
CollectionKey ──derives──▶ RootKey (the NodeKey of the collection root)
                            MetaKey (locators only, see below)

NodeKey(folder F) ──seals──▶ records of F's children (name, kind, version, the child's key)
                  ──derives─▶ HintKey (reserved for share streams)

FileKey(file N)   ──derives─▶ DataKey, IdKey, ChunkingKey, ThumbKey of that one file
```

- **Folder**: a random 256-bit `NodeKey`, generated when the folder is created.
- **File**: a random 256-bit `FileKey`, generated when the file is created and kept for every
  later version of that file, so version-to-version delta sync and dedup keep working.
- **Root**: `RootKey = derive_key(CollectionKey, "oxidrive root node key v1")`. Deriving instead of
  wrapping a random key costs nothing (sharing the root is sharing the collection, which the
  collection key already allows) and needs no extra stored envelope.
- **Where a child's key lives**: inside the child's own node record, whose payload is sealed under
  the parent folder's key. That IS the wrap: one AEAD, no separate envelope table. A reader who
  holds a folder's key reads its children's names and kinds and obtains their keys, and so on
  downwards. Nothing above that folder becomes readable.

Distinct Rust types (`NodeKey`, `FileKey`, per-file `DataKey`/`IdKey`/`ChunkingKey`/`ThumbKey`)
keep the compiler rejecting key mix-ups, as today. Sub-keys come from BLAKE3 `derive_key` with new
frozen contexts.

## Node record v2

```text
NodeRecord { node, chunks, locator, sealed }
  locator = AEAD(MetaKey,   aad(collection, node, seq, epoch), parent NodeId | root)
  sealed  = AEAD(ParentKey, aad(collection, node, seq, epoch), padded CBOR NodePayload v2)
NodePayload v2 adds: key (the node's NodeKey or FileKey, 32 bytes), key_gen (u32)
```

The reader has to know which key opens `sealed` without the server learning the parent (the tree
shape stays hidden, as today). The `locator` solves this for collection-key holders: a fixed-size
sealed parent ID, so every record looks alike to the server and a full reader opens it with the
collection `MetaKey`, then the body with the parent's key. Cost: 4 + 16 + 24 + 16 bytes per
record (Padmé-free, fixed).

When sharing ships, the sharer's client publishes the branch's records into a share stream for the
recipient with locators keyed per share (the reserved `HintKey` of the shared folder). The record
bodies are re-sealed for that stream's AAD (metadata only, the sharer's client does it); node
keys, file keys, chunk IDs and chunk objects are reused unchanged. That is the "no re-encryption,
no re-upload" promise: content is never touched, keys never regenerated.

## Moves, renames, copies

- **Folder move or rename**: one new record for the folder, sealed under the new parent's key,
  carrying the same `NodeKey`. Its subtree is untouched: children's records stay sealed under the
  folder's own key.
- **File move or rename**: one new record under the new parent's key, same `FileKey`. No chunk is
  re-encrypted or re-uploaded.
- **Copy**: a new node gets a fresh `FileKey`; the client re-chunks and re-encrypts locally (copies
  are rare; sharing one copy must not expose the other's later edits).

## Chunks: IDs, chunking and dedup scope

- Chunk object: `AEAD(file DataKey, aad("oxidrive chunk v2", chunk id, ...))`.
- Chunk ID: `BLAKE3-keyed(file IdKey, plaintext)`; boundaries from the file's `ChunkingKey`.
- Consequence for sharing: a recipient of a branch learns only the ID spaces of files in that
  branch. It cannot read, and cannot confirm, any chunk outside it, because every other file has
  its own ID key.
- Consequence for dedup: dedup stays within one file's version history. Two identical files in
  one collection produce different chunks. Accepted under the paranoid rule, and it removes a
  leak the threat model lists today: the server no longer sees when two nodes share chunks.
- Server reference counting is unchanged: the visible `chunks` list per record still lets the
  server count references and collect garbage.

## Whole-file content hashes (implemented 2026-12-27, s6)

The record's `content_hash` (keyed BLAKE3 over the whole file) stays under the COLLECTION's
`IdKey`, not the file's. Why: the reconciler compares a local file with remote ones before it
knows which node (and so which `FileKey`) it belongs to: a new local file matching a remote file
at the same path is bound without a transfer, and scan hashes every changed file once. A per-file
hash key would need one hash per candidate node.

Why this does not widen a share: the hash only exists inside sealed record payloads and the local
index, never on the server in the clear. A recipient sees hashes only in records it can open, so
holding the collection `IdKey` (needed later only for WRITE shares) lets it compare files it
already reads, nothing outside its branch. Read-only shares never get it. The collection-wide
`DataKey`, `ChunkingKey` and `ThumbKey` are gone from the code; chunks use the file keys only.

## Thumbnails

Per file: `ThumbKey = derive(FileKey, "oxidrive thumb key v1")`. A shared photo's thumbnail is
readable by the recipient; no other thumbnail is.

## Rotation (future unshare, device revoke)

Each record carries `key_gen`. Unsharing a branch, or revoking a device that could read it, makes
the next writer:

1. generate new `NodeKey`s for every folder in the branch and new `FileKey`s for every file in it;
2. write new records for the branch root (under its parent) and every node inside (under the new
   keys): metadata only;
3. new file versions use the new `FileKey`; existing chunks stay as they are by default (the
   revoked reader could have downloaded them already). A "full rotate" option re-encrypts content
   for users who want old chunks re-keyed too.

A rewritten file record therefore names how its chunks are sealed: `FileInfo.sealed` (CBOR map
key 5, optional, DR-124) = `ContentSeal { epoch, key }`, the collection epoch of the chunks (their
keyed IDs and content hash) and the file key they were sealed under. Absent = the record's own key
and epoch, so records written before this field decode unchanged. The next upload of the file
uses the node's new key and the current epoch and drops the seal; a second rotation before that
keeps the original seal. The seal travels inside the AEAD payload like `key`, under the parent's
new key, so the server cannot swap it. `key_gen` is the collection epoch current when the node's key
was made (a collection may start at epoch 0, so `0` is an ordinary epoch); a node needs a new key
while its `key_gen` is older than the newest epoch.

The collection-level epoch rotation of DR-124 composes with this: a new `CollectionKey` epoch
gives a new `RootKey` and `MetaKey`; folder and file keys below the root are rotated only where a
revoked device could read them, which, without sharing, is the whole collection.

## What the server sees

Unchanged from `docs/threat-model.md` ("What the server stores") except:

- records get a fixed-size `locator` (no new information: same size for every record);
- chunk IDs are per-file ID spaces, so the server can no longer tell when two nodes share content.

Tree shape, names, kinds and keys stay inside AEAD payloads.

## Signatures

Wrapped keys are inside the record body; every record's BLAKE3 hash is in the commit header,
which carries the hybrid Ed25519 + ML-DSA-65 signature of a trusted device (DR-120,
`crates/proto/src/commit.rs`). A server cannot swap, drop or replay a wrapped key without breaking
the signature or the record AAD (collection, node, sequence number, epoch).

## Format and tests

- `NODE_FORMAT = 2`, chunk AAD label `oxidrive chunk v2`; format 1 is dropped (no data exists).
- New format vectors: a three-level tree (root, folder, file) with fixed seeds, the locator, the
  record bodies, a chunk under a file key; a move vector (same key, new parent).
- Sim/model: the model tracks the key of every node; invariants: every record opens with its
  parent's key, a move never changes a node's key, chunks of one file never verify under another
  file's ID key.
- Negative tests: a record sealed under a sibling's key fails, a locator from another node or
  commit fails, a child key cannot be unwrapped as another key type.
