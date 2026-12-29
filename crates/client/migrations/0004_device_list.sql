-- The newest account-signed device list this device accepted (DR-137, docs/device-list.md):
-- the CBOR of api::Devices (the signed list plus the certificate of every device it names).
-- At most one row. A served list may only replace it after verification, so a server can't
-- roll the client back to an older list, not even across restarts.

CREATE TABLE device_list (
    one INTEGER PRIMARY KEY NOT NULL CHECK (one = 1),
    devices BLOB NOT NULL
) STRICT;
