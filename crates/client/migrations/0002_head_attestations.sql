-- Freshness and fork detection (DR-136, docs/head-attestations.md): the hash of every
-- commit this device verified, and per trusted device its newest verified head attestation.

CREATE TABLE chain (
    seq INTEGER PRIMARY KEY NOT NULL,
    hash BLOB NOT NULL
) STRICT;

CREATE TABLE attested (
    device BLOB PRIMARY KEY NOT NULL,
    seq INTEGER NOT NULL,
    hash BLOB NOT NULL,
    time_ms INTEGER NOT NULL
) STRICT;
