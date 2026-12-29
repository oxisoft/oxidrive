-- The alarm that stopped a collection (DR-136, docs/head-attestations.md §4): a fork or
-- withholding seen in another device's head attestation. At most one row, with the
-- evidence; while it exists the collection is halted. Only the user lifts it.

CREATE TABLE alarm (
    one INTEGER PRIMARY KEY NOT NULL CHECK (one = 1),
    kind TEXT NOT NULL CHECK (kind IN ('fork', 'withheld')),
    device BLOB NOT NULL,
    seq INTEGER NOT NULL,
    -- fork: the hash the other device signed and the one this device verified at seq
    attested BLOB,
    ours_hash BLOB,
    -- withheld: this device's head seq (NULL = no commits yet)
    ours_seq INTEGER
) STRICT;
