-- oxidrive server metadata for remote wipe (docs/device-revoke.md, DR-124), SQLite. Keep in
-- step with the PostgreSQL migration of the same number.

-- One signed wipe command per revoked device; a newer one (higher list_version) replaces it.
-- The device's certificate stays in device_certificates after the revoke, so the wiped device
-- can still prove who it is when it asks for its wipe.
CREATE TABLE device_wipes (
    account BLOB NOT NULL,
    target BLOB NOT NULL,
    list_version INTEGER NOT NULL,
    signed BLOB NOT NULL,
    PRIMARY KEY (account, target),
    FOREIGN KEY (account, target) REFERENCES device_certificates (account, device)
) STRICT;
