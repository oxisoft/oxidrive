-- oxidrive server metadata for the photo inbox (docs/photo-inbox.md), SQLite. Keep in step
-- with the PostgreSQL migration of the same number.

-- 'full' for every session made before; 'inbox' sessions may only write to the inbox.
ALTER TABLE sessions ADD COLUMN scope TEXT NOT NULL DEFAULT 'full'
    CHECK (scope IN ('full', 'inbox'));

-- A device's statements that its inbox key may write to a collection's inbox. Only the
-- newest grant of a device is active; older ones stay so items made under them verify.
CREATE TABLE inbox_grants (
    serial INTEGER PRIMARY KEY AUTOINCREMENT,
    account BLOB NOT NULL REFERENCES accounts (id),
    device BLOB NOT NULL,
    collection BLOB NOT NULL REFERENCES collections (id),
    inbox_key BLOB NOT NULL,
    signed BLOB NOT NULL,
    created_ms INTEGER NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0, 1))
) STRICT;

CREATE INDEX inbox_grants_by_device ON inbox_grants (account, device, active);
CREATE INDEX inbox_grants_by_collection ON inbox_grants (collection);

-- expires_ms is set while the item is open and NULL once it is complete.
CREATE TABLE inbox_items (
    collection BLOB NOT NULL REFERENCES collections (id),
    item BLOB NOT NULL,
    grant_serial INTEGER NOT NULL REFERENCES inbox_grants (serial),
    device BLOB NOT NULL,
    signed BLOB NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER,
    PRIMARY KEY (collection, item)
) STRICT;

CREATE INDEX inbox_items_complete ON inbox_items (collection, created_ms, item)
    WHERE expires_ms IS NULL;
CREATE INDEX inbox_items_open ON inbox_items (expires_ms) WHERE expires_ms IS NOT NULL;

-- References that keep an inbox item's chunks alive.
CREATE TABLE inbox_chunks (
    collection BLOB NOT NULL,
    item BLOB NOT NULL,
    chunk BLOB NOT NULL,
    PRIMARY KEY (collection, item, chunk),
    FOREIGN KEY (collection, item) REFERENCES inbox_items (collection, item) ON DELETE CASCADE
) STRICT;

CREATE INDEX inbox_chunks_by_chunk ON inbox_chunks (collection, chunk);
