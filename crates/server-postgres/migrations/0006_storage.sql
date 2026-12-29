-- oxidrive server metadata for storage usage (docs/storage-usage.md, DR-134), PostgreSQL.
-- Keep in step with the SQLite migration of the same number.

-- Set with `oxidrive-server user admin`: the account's devices see the server's storage in
-- bytes. Grants nothing else.
ALTER TABLE accounts ADD COLUMN admin BOOLEAN NOT NULL DEFAULT FALSE;
