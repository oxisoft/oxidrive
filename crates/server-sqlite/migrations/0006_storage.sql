-- oxidrive server metadata for storage usage (docs/storage-usage.md, DR-134), SQLite. Keep in
-- step with the PostgreSQL migration of the same number.

-- Set with `oxidrive-server user admin`: the account's devices see the server's storage in
-- bytes. Grants nothing else.
ALTER TABLE accounts ADD COLUMN admin INTEGER NOT NULL DEFAULT 0 CHECK (admin IN (0, 1));
