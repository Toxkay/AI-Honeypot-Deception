-- Vessara Operations Portal — base schema
-- Phase 0 sketch. Portable DDL: no engine-specific types, options or extensions.
--
-- Conventions, and why:
--   * Primary keys are INTEGER and assigned explicitly by build_seed.py. No
--     autoincrement: identifiers must be identical across rebuilds and engines.
--   * Timestamps are ISO-8601 UTC text, 'YYYY-MM-DDTHH:MM:SSZ'. Sortable as text,
--     portable, and unambiguous to an attacker reading raw rows.
--   * Money is integer minor units plus a currency code. Never float.
--   * Booleans are INTEGER 0/1 with a CHECK.
--   * Enum values (statuses, tiers, currencies) are deliberately NOT constrained
--     here. The vocabulary lives in company.json and grows additively; a CHECK
--     would force a schema migration to add one status. The seeder asserts
--     membership at build time and the validator enforces it at run time.
--   * Length and format rules live in the validator, not in column widths.
--   * No column may reveal that this world is generated. There is no source,
--     is_anchor, generated_by, token_id or registry reference anywhere. That
--     bookkeeping lives in manifest.json and World State, outside the cage.
--
-- The portal is a read-only reporting mirror of the ERP on alex-db01. It renders
-- synced data. Nothing in the application writes to this database, which is why
-- audit_log is seeded content rather than a live log, and why sessions are signed
-- cookies rather than a server-side table.

CREATE TABLE users (
    id              INTEGER PRIMARY KEY,
    username        TEXT    NOT NULL UNIQUE,
    email           TEXT    NOT NULL UNIQUE,
    full_name       TEXT    NOT NULL,
    job_title       TEXT    NOT NULL,
    department      TEXT    NOT NULL,
    site_code       TEXT    NOT NULL,
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    is_admin        INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
    password_hash   TEXT    NOT NULL,
    created_at      TEXT    NOT NULL,
    last_login_at   TEXT
);

-- Seeded from staff (12) plus the shared 'admin' portal account. 'deploy' is a
-- shell account and deliberately has no portal row. Only 'admin' has a known
-- password; staff hashes are of unknown random values, so the web door is narrow.

CREATE TABLE customers (
    id              INTEGER PRIMARY KEY,
    code            TEXT    NOT NULL UNIQUE,
    name            TEXT    NOT NULL,
    domain          TEXT    NOT NULL,
    city            TEXT    NOT NULL,
    country         TEXT    NOT NULL,
    contact_name    TEXT    NOT NULL,
    contact_email   TEXT    NOT NULL,
    contact_phone   TEXT    NOT NULL,
    tier            TEXT    NOT NULL,
    created_at      TEXT    NOT NULL
);


-- The twelve anchors from company.json occupy ids 1..12. The seeder extends
-- deterministically to the target count using the customer-name grammar.

CREATE TABLE orders (
    id                  INTEGER PRIMARY KEY,
    ref                 TEXT    NOT NULL UNIQUE,
    customer_id         INTEGER NOT NULL REFERENCES customers (id),
    created_by          INTEGER NOT NULL REFERENCES users (id),
    origin_port         TEXT    NOT NULL,
    destination_port    TEXT    NOT NULL,
    container_type      TEXT    NOT NULL,
    container_count     INTEGER NOT NULL CHECK (container_count > 0),
    cargo_description   TEXT    NOT NULL,
    status              TEXT    NOT NULL,
    booked_at           TEXT    NOT NULL,
    eta_at              TEXT    NOT NULL,
    delivered_at        TEXT
);


-- An order is a freight booking. delivered_at is non-null only for status
-- 'delivered'; the seeder asserts this, not a CHECK, so the rule stays with the
-- vocabulary rather than the schema.

CREATE TABLE invoices (
    id              INTEGER PRIMARY KEY,
    invoice_no      TEXT    NOT NULL UNIQUE,
    order_id        INTEGER NOT NULL REFERENCES orders (id),
    amount_minor    INTEGER NOT NULL CHECK (amount_minor >= 0),
    currency        TEXT    NOT NULL,
    status          TEXT    NOT NULL,
    issued_at       TEXT    NOT NULL,
    due_at          TEXT    NOT NULL,
    paid_at         TEXT
);

CREATE INDEX idx_invoices_order     ON invoices (order_id);
CREATE INDEX idx_invoices_status    ON invoices (status);
CREATE INDEX idx_invoices_issued_at ON invoices (issued_at);

-- Deliberately no customer_id here. It is derivable through order_id, and a
-- denormalised copy would create a contradiction an attacker could find with one
-- JOIN. Fewer stored invariants means fewer ways to look fake.

CREATE TABLE api_keys (
    id              INTEGER PRIMARY KEY,
    label           TEXT    NOT NULL UNIQUE,
    service         TEXT    NOT NULL,
    key_value       TEXT    NOT NULL,
    owner_user_id   INTEGER NOT NULL REFERENCES users (id),
    scope           TEXT    NOT NULL,
    created_at      TEXT    NOT NULL,
    last_used_at    TEXT,
    is_revoked      INTEGER NOT NULL DEFAULT 0 CHECK (is_revoked IN (0, 1))
);


-- These are OUTBOUND integration credentials: keys the portal replays to call
-- partner APIs (carrier tracking, customs gateway, S3, SMS, its own admin API).
-- Recoverable storage is therefore correct, not a fourth flaw — you hash keys you
-- issue, not keys you must replay.
-- key_value is the honeytoken. There is no token_id column: the mapping from value
-- to registry entry lives outside the cage.

CREATE TABLE audit_log (
    id              INTEGER PRIMARY KEY,
    ts              TEXT    NOT NULL,
    user_id         INTEGER REFERENCES users (id),
    username        TEXT    NOT NULL,
    action          TEXT    NOT NULL,
    target_type     TEXT,
    target_ref      TEXT,
    source_ip       TEXT    NOT NULL,
    detail          TEXT
);


-- Seeded, synced-from-ERP content, frozen at the last sync timestamp. The
-- application never inserts here. source_ip values are fictional internal
-- addresses; the visitor's own address must never appear, and his own login must
-- never appear, because the portal does not write audit records locally.
