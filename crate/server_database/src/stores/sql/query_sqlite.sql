-- SQLite-specific SQL queries.
--
-- These queries override entries from query.sql when SQLite JSON syntax diverges
-- from the PostgreSQL / shared syntax.  The `sqlite_query` function checks this
-- file first and falls back to `pgsql_queries()` (query.sql) for any name not found here.

-- ── Optimistic locking: per-object `version` counter, bumped by every write ──

-- name: create-table-objects
CREATE TABLE IF NOT EXISTS objects (
        id VARCHAR(128) PRIMARY KEY,
        object VARCHAR NOT NULL,
        attributes jsonb NOT NULL,
        state VARCHAR(32),
        owner VARCHAR(255),
        wrapping_key_id VARCHAR(128),
        domain VARCHAR(255) NOT NULL DEFAULT '',
        version INTEGER NOT NULL DEFAULT 0
);

-- name: select-object
SELECT objects.id, objects.object, objects.attributes, objects.owner, objects.state, objects.domain, objects.version
        FROM objects
        WHERE objects.id=$1;

-- name: add-column-domain
ALTER TABLE objects ADD COLUMN domain VARCHAR(255) NOT NULL DEFAULT '';

-- name: update-object-with-object
UPDATE objects SET object=$1, attributes=$2, wrapping_key_id=$3, version=version+1 WHERE id=$4;

-- name: update-object-with-object-if-version
UPDATE objects SET object=$1, attributes=$2, wrapping_key_id=$3, version=version+1 WHERE id=$4 AND version=$5;

-- name: update-object-with-state
UPDATE objects SET state=$1, version=version+1 WHERE id=$2;

-- `domain` ($7) is set only on insert: an upsert of an existing object keeps its stored domain.
-- name: upsert-object
INSERT INTO objects (id, object, attributes, state, owner, wrapping_key_id, domain) VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT(id)
        DO UPDATE SET object=$2, attributes=$3, state=$4, owner=$5, wrapping_key_id=$6, version=objects.version+1
        WHERE objects.owner=$5;

-- name: count-non-destroyed-keys
SELECT COUNT(*) FROM objects
WHERE state NOT IN ('Destroyed', 'Destroyed_Compromised')
AND json_extract(attributes, '$.ObjectType') IN ('SymmetricKey', 'PrivateKey', 'PublicKey', 'SplitKey');

-- name: key-inventory
SELECT json_extract(attributes, '$.ObjectType'), json_extract(attributes, '$.CryptographicAlgorithm'),
CAST(json_extract(attributes, '$.CryptographicLength') AS INTEGER), state, COUNT(*) FROM objects
WHERE state NOT IN ('Destroyed', 'Destroyed_Compromised')
AND json_extract(attributes, '$.ObjectType') IN ('SymmetricKey', 'PrivateKey', 'PublicKey', 'SplitKey')
GROUP BY 1, 2, 3, 4;

-- name: key-deactivation-dates
SELECT attributes -> '$.DeactivationDate' FROM objects
WHERE state IN ('PreActive', 'Active')
AND json_extract(attributes, '$.ObjectType') IN ('SymmetricKey', 'PrivateKey', 'PublicKey', 'SplitKey')
AND json_extract(attributes, '$.DeactivationDate') IS NOT NULL;

-- name: create-index-objects-rotate-lookup
CREATE INDEX IF NOT EXISTS idx_objects_rotate_name ON objects (json_extract(attributes, '$.RotateName'), owner) WHERE json_extract(attributes, '$.RotateName') IS NOT NULL;

-- name: create-index-objects-rotate-auto
CREATE INDEX IF NOT EXISTS idx_objects_rotate_auto ON objects (state) WHERE json_extract(attributes, '$.RotateAutomatic') = 1;

-- name: create-index-objects-type-state
CREATE INDEX IF NOT EXISTS idx_objects_type_state ON objects (json_extract(attributes, '$.ObjectType'), state);

-- ── CRL persistence (SQLite-specific override) ────────────────────────────────
-- SQLite uses BLOB instead of PostgreSQL's BYTEA.

-- name: create-table-crls
CREATE TABLE IF NOT EXISTS crls (
    issuer_id    TEXT    NOT NULL PRIMARY KEY,
    crl_der      BLOB    NOT NULL,
    crl_number   INTEGER NOT NULL,
    generated_at TEXT    NOT NULL,
    next_update  TEXT    NOT NULL
);

-- ── Schema migration helpers (SQLite has no `ADD COLUMN IF NOT EXISTS`: callers check
-- `PRAGMA table_info` first) ──

-- name: table-info-objects
PRAGMA table_info(objects);

-- name: table-info-crypto-officer-activations
PRAGMA table_info(crypto_officer_activations);

-- name: add-column-wrapping-key-id
ALTER TABLE objects ADD COLUMN wrapping_key_id VARCHAR(128);

-- name: add-column-version
ALTER TABLE objects ADD COLUMN version INTEGER NOT NULL DEFAULT 0;

-- name: add-column-co-activated-by
ALTER TABLE crypto_officer_activations ADD COLUMN activated_by VARCHAR(255);

-- SQLite has no `id` column on this table (the PostgreSQL query sets a random one).
-- name: insert-crypto-officer-activation
INSERT INTO crypto_officer_activations (sealed_record, activated_by)
        VALUES ($1, $2);

-- name: exists-object
SELECT 1 FROM objects WHERE id=$1 LIMIT 1;

-- name: has-table-parameters
SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'parameters');

-- name: has-table-objects
SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'objects');

-- name: has-objects
SELECT 1 FROM objects LIMIT 1;

-- ── Per-connection tuning ──
-- WAL mode: readers and the single writer never block each other.
-- cache_size=-65536 -> 64 MiB page cache per connection (negative means KiB).
-- mmap_size=268435456 -> 256 MiB memory-mapped I/O window; avoids pread() syscalls.
-- temp_store=MEMORY -> sort/index temp tables stay in RAM.

-- Note: the loader ends a query at the first line ending in `;`, so each multi-statement
-- query below is kept on a single line.
-- name: connection-pragmas
PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA cache_size=-65536; PRAGMA mmap_size=268435456; PRAGMA temp_store=MEMORY;

-- name: enable-wal
PRAGMA journal_mode=WAL;

-- Read transaction the background checkpointer runs first, so that its connection opens the WAL.
-- name: read-schema-page
SELECT count(*) FROM sqlite_schema;

-- Refresh planner statistics; analysis_limit bounds ANALYZE to a sample.
-- name: optimize-planner
PRAGMA analysis_limit=1000; PRAGMA optimize=0x10002;

-- name: create-table-cluster-nodes
CREATE TABLE IF NOT EXISTS cluster_nodes (
    node_id         TEXT    NOT NULL PRIMARY KEY,
    version         TEXT    NOT NULL,
    last_heartbeat  INTEGER NOT NULL,
    is_leader       INTEGER NOT NULL DEFAULT 0
);

-- `version` is the row's content marker, compared by the object cache on revalidation (SQLite has
-- no `written_at`).
-- name: select-object-state
SELECT objects.state, objects.attributes, objects.version FROM objects WHERE objects.id=$1;

-- name: select-object-version-for-update
SELECT version FROM objects WHERE id = $1;

-- ── Attribute index: insertion-ordered keys ──
-- `seq` (rowid alias, assigned in insertion order) is the third key of both indexes, so a new
-- object appends to the last leaf of each (name, value) instead of a random leaf keyed by its
-- UUID; `id` stays in the indexes so Locate remains index-only (#1777).
-- name: create-table-object_attributes
CREATE TABLE IF NOT EXISTS object_attributes (
        seq INTEGER PRIMARY KEY,
        id VARCHAR(128) NOT NULL,
        name VARCHAR(255) NOT NULL,
        inst INTEGER NOT NULL,
        value VARCHAR(191) NOT NULL,
        num BIGINT,
        CONSTRAINT object_attributes_pkey UNIQUE (id, name, inst, value)
);

-- name: create-index-object_attributes-lookup
CREATE INDEX IF NOT EXISTS idx_object_attributes_name_value ON object_attributes (name, value, seq, id);

-- name: create-index-object_attributes-range
CREATE INDEX IF NOT EXISTS idx_object_attributes_name_num ON object_attributes (name, num, seq, id) WHERE num IS NOT NULL;

-- name: table-info-object_attributes
PRAGMA table_info(object_attributes);

-- A table without `seq` was created by a development build before the insertion-ordered keys.
-- name: drop-table-object_attributes
DROP TABLE object_attributes;
