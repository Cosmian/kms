
-- name: create-table-parameters
CREATE TABLE IF NOT EXISTS parameters (
  name VARCHAR(128) PRIMARY KEY,
  value VARCHAR(256)
);

-- name: upsert-parameter
INSERT INTO parameters (name,value) VALUES ($1, $2)
        ON CONFLICT(name)
        DO UPDATE SET value=$2
        WHERE parameters.name=$1;

-- name: select-parameter
SELECT value FROM parameters WHERE name=$1;

-- name: insert-parameter-if-absent
INSERT INTO parameters (name,value) VALUES ($1, $2) ON CONFLICT(name) DO NOTHING;

-- name: delete-parameter
DELETE FROM parameters WHERE name=$1;

-- name: has-table-parameters
SELECT to_regclass('parameters') IS NOT NULL;

-- 1263358785 is ASCII "KMSA" (audit schema bootstrap uses slot 1); slot 2 serializes startup migrations.
-- name: select-migration-advisory-lock
SELECT pg_try_advisory_lock(1263358785, 2);


-- name: create-table-objects
CREATE TABLE IF NOT EXISTS objects (
        id VARCHAR(128) PRIMARY KEY,
        object VARCHAR NOT NULL,
        attributes jsonb NOT NULL,
        state VARCHAR(32),
        owner VARCHAR(255),
        wrapping_key_id VARCHAR(128),
        domain VARCHAR(255) NOT NULL DEFAULT ''
);
-- name: add-column-attributes
ALTER TABLE objects ADD COLUMN attributes json;
-- name: has-column-attributes
SELECT attributes from objects;

-- name: add-column-wrapping-key-id
ALTER TABLE objects ADD COLUMN IF NOT EXISTS wrapping_key_id VARCHAR(128);

-- A constant default is added without rewriting the table on PostgreSQL 11+.
-- name: add-column-domain
ALTER TABLE objects ADD COLUMN IF NOT EXISTS domain VARCHAR(255) NOT NULL DEFAULT '';

-- name: add-column-version
ALTER TABLE objects ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 0;

-- name: add-column-written-at
ALTER TABLE objects ADD COLUMN IF NOT EXISTS written_at TIMESTAMPTZ;

-- Identity of the creation that wrote the row, set by the derive trigger on a local insert and
-- kept by every update: two rows of one UID with different values were created independently
-- (#1906). NULL on rows written before it existed.
-- name: add-column-creation-id
ALTER TABLE objects ADD COLUMN IF NOT EXISTS creation_id VARCHAR(36);

-- name: add-column-object_state_events-attributes
ALTER TABLE object_state_events ADD COLUMN IF NOT EXISTS attributes jsonb;

-- `objects.creation_id` of the row when the event was written: only the events of the row's
-- creation are derived onto it (#1956). NULL on events written before it existed.
-- name: add-column-object_state_events-creation-id
ALTER TABLE object_state_events ADD COLUMN IF NOT EXISTS creation_id VARCHAR(36);

-- name: has-table-objects
SELECT to_regclass('objects') IS NOT NULL;

-- name: has-objects
SELECT 1 FROM objects LIMIT 1;

-- name: is-attributes-jsonb
SELECT atttypid = 'jsonb'::regtype FROM pg_attribute WHERE attrelid = 'objects'::regclass AND attname = 'attributes';

-- name: alter-attributes-jsonb
ALTER TABLE objects ALTER COLUMN attributes TYPE jsonb USING attributes::jsonb;

-- name: create-table-read_access
CREATE TABLE IF NOT EXISTS read_access (
        id VARCHAR(128),
        userid VARCHAR(255),
        permissions json NOT NULL,
        UNIQUE (id, userid)
);

-- name: create-table-tags
CREATE TABLE IF NOT EXISTS tags (
        id VARCHAR(128),
        tag VARCHAR(255),
        UNIQUE (id, tag)
);

-- Generic attribute index: one row per leaf of an object's attributes (see
-- stores/attribute_index.rs). `inst` correlates the leaves of one multi-instance attribute;
-- the `_version` row records the `objects.version` the rows were derived from.
-- name: create-table-object_attributes
CREATE TABLE IF NOT EXISTS object_attributes (
        id VARCHAR(128) NOT NULL,
        name VARCHAR(255) NOT NULL,
        inst INTEGER NOT NULL,
        value VARCHAR(191) NOT NULL,
        num BIGINT,
        CONSTRAINT object_attributes_pkey PRIMARY KEY (id, name, inst, value)
);

-- name: clean-table-object_attributes
DELETE FROM object_attributes;

-- name: clean-table-objects
DELETE FROM objects;

-- name: clean-table-read_access
DELETE FROM read_access;

-- name: clean-table-tags
DELETE FROM tags;

-- name: clean-table-crls
DELETE FROM crls;

-- name: insert-objects
INSERT INTO objects (id, object, attributes, state, owner, wrapping_key_id, domain) VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: select-object
SELECT objects.id, objects.object, objects.attributes, objects.owner, objects.state, objects.domain, objects.version
        FROM objects
        WHERE objects.id=$1;

-- name: select-object-state
SELECT objects.state, objects.attributes FROM objects WHERE objects.id=$1;

-- name: update-object-with-object
UPDATE objects SET object=$1, attributes=$2, wrapping_key_id=$3, version=version+1 WHERE id=$4;

-- name: update-object-with-object-if-version
UPDATE objects SET object=$1, attributes=$2, wrapping_key_id=$3, version=version+1 WHERE id=$4 AND version=$5;

-- name: update-object-if-owned-version
UPDATE objects SET object=$1, attributes=$2, wrapping_key_id=$3, version=version+1
WHERE id=$4 AND owner=$5 AND version=$6 AND state<>$7 AND state<>$8;

-- name: update-object-with-state
UPDATE objects SET state=$1, version=version+1 WHERE id=$2;

-- name: delete-object
DELETE FROM objects WHERE id=$1;

-- `domain` ($7) is set only on insert: an upsert of an existing object keeps its stored domain.
-- name: upsert-object
INSERT INTO objects (id, object, attributes, state, owner, wrapping_key_id, domain) VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT(id)
        DO UPDATE SET object=$2, attributes=$3, state=$4, owner=$5, wrapping_key_id=$6, version=objects.version+1
        WHERE objects.owner=$5;

-- name: select-user-accesses-for-object
SELECT permissions
        FROM read_access
        WHERE id=$1 AND userid=$2;

-- name: upsert-row-read_access
INSERT INTO read_access (id, userid, permissions) VALUES ($1, $2, $3)
        ON CONFLICT(id, userid)
        DO UPDATE SET permissions=$3
        WHERE read_access.id=$1 AND read_access.userid=$2;

-- name: delete-rows-read_access
DELETE FROM read_access WHERE id=$1 AND userid=$2;

-- name: delete-read-access-for-object
DELETE FROM read_access WHERE id=$1;

-- name: has-row-objects
SELECT 1 FROM objects WHERE id=$1 AND owner=$2;

-- name: update-rows-read_access-with-permission
UPDATE read_access SET permissions=$3
        WHERE id=$1 AND userid=$2;

-- name: select-rows-read_access-with-object-id
SELECT userid, permissions
        FROM read_access
        WHERE id=$1;

-- name: select-objects-access-obtained
SELECT read_access.id, COALESCE(objects.owner, ''), COALESCE(objects.state, 'Active'), read_access.permissions
        FROM read_access
        LEFT JOIN objects
        ON objects.id = read_access.id
        WHERE read_access.userid=$1 OR read_access.userid='*';

-- name: insert-tags
INSERT INTO tags (id, tag) VALUES ($1, $2);

-- name: insert-tags-if-absent
INSERT INTO tags (id, tag) VALUES ($1, $2) ON CONFLICT DO NOTHING;

-- name: select-tags
SELECT tag FROM tags WHERE id=$1;

-- name: delete-tags
DELETE FROM tags WHERE id=$1;


-- name: select-from-tags
SELECT objects.id, objects.object, objects.attributes, objects.owner, objects.state
FROM objects
INNER JOIN (
    SELECT id
    FROM tags
    WHERE tag IN (@TAGS)
    GROUP BY id
    HAVING COUNT(DISTINCT tag) = @LEN
) AS matched_tags
ON objects.id = matched_tags.id;

-- name: select-uids-from-tags
SELECT id FROM tags WHERE tag IN (@TAGS) GROUP BY id HAVING COUNT(DISTINCT tag) = @LEN;

-- name: create-index-objects-owner
CREATE INDEX IF NOT EXISTS idx_objects_owner ON objects (owner);

-- name: create-index-objects-state
CREATE INDEX IF NOT EXISTS idx_objects_state ON objects (state);

-- name: create-index-read_access-userid
CREATE INDEX IF NOT EXISTS idx_read_access_userid ON read_access (userid);

-- name: create-index-objects-wrapping-key-id
CREATE INDEX IF NOT EXISTS idx_objects_wrapping_key_id ON objects (wrapping_key_id);

-- name: create-index-tags-tag-id
CREATE INDEX IF NOT EXISTS idx_tags_tag_id ON tags (tag, id);

-- PostgreSQL (>= 12) orders B-tree entries with equal keys by heap TID, so a new object appends to
-- the last leaf of each (name, value) instead of landing at its random UUID; `INCLUDE (id)` keeps
-- Locate index-only (#1777). SQLite and MySQL override both queries.
-- name: create-index-object_attributes-lookup
CREATE INDEX IF NOT EXISTS idx_object_attributes_name_value ON object_attributes (name, value) INCLUDE (id);

-- name: create-index-object_attributes-range
CREATE INDEX IF NOT EXISTS idx_object_attributes_name_num ON object_attributes (name, num) INCLUDE (id) WHERE num IS NOT NULL;

-- Attribute indexes created by a development build before they used INCLUDE (id).
-- name: select-object-attributes-indexes-without-include
SELECT indexname FROM pg_indexes
WHERE schemaname = current_schema() AND tablename = 'object_attributes'
  AND indexname IN ('idx_object_attributes_name_value', 'idx_object_attributes_name_num')
  AND indexdef NOT LIKE '%INCLUDE%';

-- name: drop-index-object_attributes-lookup
DROP INDEX IF EXISTS idx_object_attributes_name_value;

-- name: drop-index-object_attributes-range
DROP INDEX IF EXISTS idx_object_attributes_name_num;

-- name: insert-object-attribute
INSERT INTO object_attributes (id, name, inst, value, num) VALUES ($1, $2, $3, $4, $5);

-- name: insert-object-attributes-unnest
INSERT INTO object_attributes (id, name, inst, value, num)
SELECT $1::text, n, i, v, x FROM UNNEST($2::text[], $3::int[], $4::text[], $5::bigint[]) AS t(n, i, v, x)
UNION ALL SELECT id, '_version', 0, '', version FROM objects WHERE id = $1;

-- name: insert-object-attributes-version-marker
INSERT INTO object_attributes (id, name, inst, value, num)
SELECT id, '_version', 0, '', version FROM objects WHERE id = $1;

-- name: delete-object-attributes
DELETE FROM object_attributes WHERE id = $1;

-- NOT EXISTS, not NOT IN: PostgreSQL stops hashing the NOT IN subquery beyond work_mem, which
-- makes the purge quadratic on large databases.
-- name: purge-orphan-object-attributes
DELETE FROM object_attributes WHERE NOT EXISTS (SELECT 1 FROM objects o WHERE o.id = object_attributes.id);

-- name: select-objects-attribute-index-stale
SELECT o.id, o.attributes, o.version
FROM objects o
LEFT JOIN object_attributes m ON m.id = o.id AND m.name = '_version'
WHERE (m.id IS NULL OR m.num <> o.version) AND o.id > $1
ORDER BY o.id
LIMIT $2;

-- name: select-object-version-for-update
SELECT version FROM objects WHERE id = $1 FOR UPDATE;

-- name: create-index-objects-rotate-lookup
CREATE INDEX IF NOT EXISTS idx_objects_rotate_name ON objects ((attributes ->> 'RotateName'), owner) WHERE (attributes ->> 'RotateName') IS NOT NULL;

-- name: create-index-objects-rotate-auto
CREATE INDEX IF NOT EXISTS idx_objects_rotate_auto ON objects (state) WHERE (attributes ->> 'RotateAutomatic') = 'true';

-- name: create-index-objects-type-state
CREATE INDEX IF NOT EXISTS idx_objects_type_state ON objects ((attributes ->> 'ObjectType'), state);

-- name: list-uids-for-tags
SELECT id FROM tags WHERE tag = ANY($1::text[]) GROUP BY id HAVING COUNT(DISTINCT tag) = $2::int;

-- name: find-wrapped-by
SELECT DISTINCT objects.id, objects.state, objects.attributes
FROM objects
LEFT JOIN read_access ON objects.id = read_access.id AND read_access.userid = $2
WHERE (objects.owner = $2 OR read_access.userid = $2)
  AND objects.wrapping_key_id = $1;

-- name: select-ids-wrapped-by
SELECT id FROM objects WHERE wrapping_key_id = $1;

-- name: select-objects-null-wrapping-key
SELECT id, object FROM objects WHERE wrapping_key_id IS NULL;

-- name: update-wrapping-key-id
UPDATE objects SET wrapping_key_id = $1 WHERE id = $2;

-- name: select-certificates-missing-serial-tag
SELECT objects.id, objects.object FROM objects
INNER JOIN tags c ON c.id = objects.id AND c.tag = '_cert'
WHERE NOT EXISTS (SELECT 1 FROM tags s WHERE s.id = objects.id AND SUBSTR(s.tag, 1, 8) = '_serial=');

-- name: select-objects-state-sync
SELECT id, object, attributes, state FROM objects WHERE state IS NOT NULL AND attributes IS NOT NULL AND id > $1 ORDER BY id LIMIT $2;

-- name: update-object-state-json
UPDATE objects SET object=$1, attributes=$2 WHERE id=$3 AND object=$4 AND attributes=$5 AND state=$6;

-- name: create-table-crypto_officer_activations
CREATE TABLE IF NOT EXISTS crypto_officer_activations (
        activated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        activated_by VARCHAR(255),
        sealed_record TEXT NOT NULL,
        revoked_at TIMESTAMP,
        revoked_by VARCHAR(255)
);

-- Random id: every node has its own identity sequence and Spock does not replicate sequences (#1762).
-- name: insert-crypto-officer-activation
INSERT INTO crypto_officer_activations (id, sealed_record, activated_by)
        VALUES (('x' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 16))::bit(64)::bigint, $1, $2);

-- name: select-active-crypto-officer-activation-by
SELECT sealed_record FROM crypto_officer_activations
        WHERE activated_by = $1 AND revoked_at IS NULL
        ORDER BY activated_at DESC LIMIT 1;

-- name: select-active-crypto-officer-activation
SELECT sealed_record FROM crypto_officer_activations
        WHERE revoked_at IS NULL
        ORDER BY activated_at DESC LIMIT 1;

-- name: select-any-active-crypto-officer-activation
SELECT COUNT(*) FROM crypto_officer_activations WHERE revoked_at IS NULL;

-- name: revoke-crypto-officer-activation
UPDATE crypto_officer_activations SET revoked_at = CURRENT_TIMESTAMP, revoked_by = $1, sealed_record = ''
        WHERE activated_by = $2 AND revoked_at IS NULL;

-- name: tombstone-revoked-crypto-officer-activations
UPDATE crypto_officer_activations SET sealed_record = ''
        WHERE revoked_at IS NOT NULL AND sealed_record <> '';

-- name: count-all-non-destroyed
SELECT COUNT(*) FROM objects WHERE state != 'Destroyed';

-- name: count-non-destroyed-keys
SELECT COUNT(*) FROM objects
WHERE state NOT IN ('Destroyed', 'Destroyed_Compromised')
AND (attributes ->> 'ObjectType') IN ('SymmetricKey', 'PrivateKey', 'PublicKey', 'SplitKey');

-- name: key-inventory
SELECT attributes ->> 'ObjectType', attributes ->> 'CryptographicAlgorithm',
(attributes ->> 'CryptographicLength')::BIGINT, state, COUNT(*) FROM objects
WHERE state NOT IN ('Destroyed', 'Destroyed_Compromised')
AND (attributes ->> 'ObjectType') IN ('SymmetricKey', 'PrivateKey', 'PublicKey', 'SplitKey')
GROUP BY 1, 2, 3, 4;

-- name: key-deactivation-dates
SELECT (attributes -> 'DeactivationDate')::TEXT FROM objects
WHERE state IN ('PreActive', 'Active')
AND (attributes ->> 'ObjectType') IN ('SymmetricKey', 'PrivateKey', 'PublicKey', 'SplitKey')
AND attributes -> 'DeactivationDate' IS NOT NULL;

-- ── CRL persistence (RFC 5280 §5) ─────────────────────────────────────────────
-- One row per CA issuer, so that the public CDP endpoint can resume serving the
-- last signed CRL after restart. The row is replaced only by a CRL with a higher
-- CRL Number (RFC 5280 §5.2.3), even when several nodes generate at once.

-- name: create-table-crls
CREATE TABLE IF NOT EXISTS crls (
    issuer_id    VARCHAR(128) NOT NULL PRIMARY KEY,
    crl_der      BYTEA        NOT NULL,
    crl_number   BIGINT       NOT NULL,
    generated_at VARCHAR(32)  NOT NULL,
    next_update  VARCHAR(32)  NOT NULL
);

-- name: upsert-crl
INSERT INTO crls (issuer_id, crl_der, crl_number, generated_at, next_update)
    VALUES ($1, $2, $3, $4, $5)
    ON CONFLICT (issuer_id)
    DO UPDATE SET
        crl_der      = EXCLUDED.crl_der,
        crl_number   = EXCLUDED.crl_number,
        generated_at = EXCLUDED.generated_at,
        next_update  = EXCLUDED.next_update
    WHERE crls.crl_number < EXCLUDED.crl_number;

-- name: select-crl
SELECT crl_der, generated_at FROM crls WHERE issuer_id = $1;

-- name: list-crl-issuers
SELECT issuer_id, next_update FROM crls ORDER BY issuer_id;

-- name: health-check
SELECT 1;

-- name: select-max-crl-number
SELECT MAX(crl_number) FROM crls;

-- Web UI sessions revoked by logout, shared by every KMS instance on this database.
-- A row is useful until the session's absolute expiry; revoking purges the expired rows.

-- name: create-table-ui_session_revocations
CREATE TABLE IF NOT EXISTS ui_session_revocations (
    sid        VARCHAR(64) NOT NULL PRIMARY KEY,
    expires_at BIGINT      NOT NULL
);

-- name: purge-ui-session-revocations
DELETE FROM ui_session_revocations WHERE expires_at <= $1;

-- name: insert-ui-session-revocation
INSERT INTO ui_session_revocations (sid, expires_at) VALUES ($1, $2)
    ON CONFLICT (sid) DO NOTHING;

-- name: select-ui-session-revocation
SELECT 1 FROM ui_session_revocations WHERE sid = $1;

-- name: clean-table-ui_session_revocations
DELETE FROM ui_session_revocations;

-- ── Event notifications ───────────────────────────────────────────────────────
-- Webhook subscriptions and the events whose delivery failed. Both are never updated (insert and
-- delete only), keyed by a random UUID, so concurrent writes in two regions never
-- conflict; the webhook signing secret is derived, never stored.

-- name: create-table-event_subscriptions
CREATE TABLE IF NOT EXISTS event_subscriptions (
    id         VARCHAR(64)  NOT NULL PRIMARY KEY,
    owner      VARCHAR(255) NOT NULL,
    definition TEXT         NOT NULL,
    created_at BIGINT       NOT NULL
);

-- name: create-table-event_dead_letters
CREATE TABLE IF NOT EXISTS event_dead_letters (
    id              VARCHAR(64) NOT NULL PRIMARY KEY,
    subscription_id VARCHAR(64) NOT NULL,
    payload         TEXT        NOT NULL,
    attempts        BIGINT      NOT NULL,
    last_error      TEXT        NOT NULL,
    failed_at       BIGINT      NOT NULL
);

-- name: insert-event-subscription
INSERT INTO event_subscriptions (id, owner, definition, created_at) VALUES ($1, $2, $3, $4);

-- name: list-event-subscriptions
SELECT id, owner, definition, created_at FROM event_subscriptions ORDER BY created_at, id;

-- name: delete-event-subscription
DELETE FROM event_subscriptions WHERE id = $1;

-- name: delete-event-dead-letters-of-subscription
DELETE FROM event_dead_letters WHERE subscription_id = $1;

-- name: insert-event-dead-letter
INSERT INTO event_dead_letters (id, subscription_id, payload, attempts, last_error, failed_at)
    VALUES ($1, $2, $3, $4, $5, $6);

-- name: purge-event-dead-letters
DELETE FROM event_dead_letters WHERE failed_at < $1;

-- name: list-event-dead-letters
SELECT id, subscription_id, payload, attempts, last_error, failed_at
    FROM event_dead_letters ORDER BY failed_at DESC, id LIMIT $1;

-- name: delete-event-dead-letter
DELETE FROM event_dead_letters WHERE id = $1;

-- name: clean-table-event_subscriptions
DELETE FROM event_subscriptions;

-- name: clean-table-event_dead_letters
DELETE FROM event_dead_letters;

-- Rotation warnings already sent: one row per object, the last threshold (in days) warned.
-- The upsert changes a row only when the threshold differs, so the affected-row count tells
-- whether this instance claimed the warning.

-- name: create-table-event_expiry_warnings
CREATE TABLE IF NOT EXISTS event_expiry_warnings (
    uid            VARCHAR(128) NOT NULL PRIMARY KEY,
    threshold_days BIGINT       NOT NULL,
    warned_at      BIGINT       NOT NULL
);

-- name: purge-event-expiry-warnings
DELETE FROM event_expiry_warnings WHERE warned_at < $1;

-- name: claim-event-expiry-warning
INSERT INTO event_expiry_warnings (uid, threshold_days, warned_at) VALUES ($1, $2, $3)
    ON CONFLICT (uid) DO UPDATE
    SET threshold_days = excluded.threshold_days, warned_at = excluded.warned_at
    WHERE event_expiry_warnings.threshold_days <> excluded.threshold_days;

-- name: clean-table-event_expiry_warnings
DELETE FROM event_expiry_warnings;

-- name: alter-column-attributes-jsonb
ALTER TABLE objects ALTER COLUMN attributes TYPE jsonb USING attributes::jsonb;

-- name: add-column-co-activated-by
ALTER TABLE crypto_officer_activations ADD COLUMN IF NOT EXISTS activated_by VARCHAR(255);

-- name: create-unique-index-co-activations-active
CREATE UNIQUE INDEX IF NOT EXISTS idx_co_activations_active
        ON crypto_officer_activations (activated_by)
        WHERE revoked_at IS NULL;

-- name: select-pg-backend-ssl
SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid();

-- ── AES-GCM invocation counter (NIST SP 800-38D §8.3) ──────────────────────────
-- One row per key, apart from the objects table so that counting never changes an object's
-- version. `reserve-gcm-invocations` adds $2 to the count and returns the new count, or no row
-- when the new count would exceed $3.

-- name: create-table-gcm_invocations
CREATE TABLE IF NOT EXISTS gcm_invocations (
    object_id VARCHAR(128) NOT NULL PRIMARY KEY,
    count     BIGINT       NOT NULL
);

-- name: clean-table-gcm_invocations
DELETE FROM gcm_invocations;

-- HSM keys (uid hsm::...) have no row in objects: their counters stay.
-- NOT EXISTS, not NOT IN: PostgreSQL stops hashing the NOT IN subquery beyond work_mem, which
-- makes the purge quadratic on large databases.
-- name: purge-orphan-gcm-invocations
DELETE FROM gcm_invocations
WHERE object_id NOT LIKE 'hsm::%'
  AND NOT EXISTS (SELECT 1 FROM objects o WHERE o.id = gcm_invocations.object_id);

-- name: reserve-gcm-invocations
INSERT INTO gcm_invocations (object_id, count) VALUES ($1, $2)
ON CONFLICT (object_id) DO UPDATE SET count = gcm_invocations.count + $2
WHERE gcm_invocations.count + $2 <= $3
RETURNING count;

-- name: delete-gcm-invocations
DELETE FROM gcm_invocations WHERE object_id = $1;

-- ── NIST800-108-C derivation reservations (issue #1715) ──────────────────────────
-- The HSM derives the same key from the same (master key generation, label, length, counter):
-- one row per tuple ever derived, so that a tuple is derived at most once. Rows are never deleted,
-- not by Destroy and not by a purge. Insert-only: a concurrent cross-region insert of the same row
-- is a duplicate of an identical reservation, harmless.

-- name: create-table-derivation_reservations
CREATE TABLE IF NOT EXISTS derivation_reservations (
    master_uid   VARCHAR(255) NOT NULL,
    label_digest CHAR(64)     NOT NULL,
    length_bits  INTEGER      NOT NULL,
    counter      BIGINT       NOT NULL,
    keyset_base  VARCHAR(255) NOT NULL,
    PRIMARY KEY (master_uid, label_digest, length_bits, counter)
);

-- name: create-index-derivation_reservations-keyset
CREATE INDEX IF NOT EXISTS idx_derivation_reservations_keyset
    ON derivation_reservations (keyset_base, label_digest, length_bits);

-- name: clean-table-derivation_reservations
DELETE FROM derivation_reservations;

-- name: reserve-derivation
INSERT INTO derivation_reservations (master_uid, label_digest, length_bits, counter, keyset_base)
VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING;

-- name: max-derivation-counter
SELECT MAX(counter) FROM derivation_reservations
WHERE keyset_base = $1 AND label_digest = $2 AND length_bits = $3;

-- name: create-table-cluster-nodes
CREATE TABLE IF NOT EXISTS cluster_nodes (
    node_id         VARCHAR(64)  NOT NULL PRIMARY KEY,
    version         VARCHAR(64)  NOT NULL,
    last_heartbeat  BIGINT       NOT NULL,
    is_leader       BOOLEAN      NOT NULL DEFAULT FALSE
);

-- name: clear-cluster-leader
UPDATE cluster_nodes SET is_leader = FALSE;

-- name: upsert-cluster-node
INSERT INTO cluster_nodes (node_id, version, last_heartbeat, is_leader)
VALUES ($1, $2, $3, $4)
ON CONFLICT (node_id) DO UPDATE SET
    version = EXCLUDED.version,
    last_heartbeat = EXCLUDED.last_heartbeat,
    is_leader = EXCLUDED.is_leader;

-- name: delete-stale-cluster-nodes
DELETE FROM cluster_nodes WHERE last_heartbeat < $1;

-- name: select-live-cluster-nodes
SELECT node_id, version, last_heartbeat, is_leader
FROM cluster_nodes WHERE last_heartbeat >= $1 ORDER BY node_id;

-- Session-level advisory lock, scoped to the current database. Returns true when acquired.
-- name: try-cron-lock
SELECT pg_try_advisory_lock(hashtextextended(current_database() || ':' || $1, 0));

-- name: release-cron-lock
SELECT pg_advisory_unlock(hashtextextended(current_database() || ':' || $1, 0));

-- name: create-table-object_state_events
CREATE TABLE IF NOT EXISTS object_state_events (
        event_id UUID PRIMARY KEY,
        object_id VARCHAR(128) NOT NULL,
        state VARCHAR(32) NOT NULL,
        object VARCHAR,
        wrapping_key_id VARCHAR(128),
        recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- name: create-table-object_state_event_tombstones
CREATE TABLE IF NOT EXISTS object_state_event_tombstones (
        event_id UUID PRIMARY KEY
);

-- A creation that the same-UID convergence of a replication apply session discarded (#1906),
-- staged by the derive trigger until the server publishes it under `copy_uid`. Node-local: it
-- must stay out of the Spock replication set, like `cluster_nodes`. The publication deletes the
-- row in the transaction that writes the copy, so that the key material then lives in the copy
-- only (Destroy of the copy erases it) and a copy removed later is never published again.
-- name: create-table-object_creation_conflicts
CREATE TABLE IF NOT EXISTS object_creation_conflicts (
        copy_uid VARCHAR(128) PRIMARY KEY,
        object_id VARCHAR(128) NOT NULL,
        creation_id VARCHAR(36) NOT NULL,
        object VARCHAR NOT NULL,
        attributes jsonb NOT NULL,
        state VARCHAR(32),
        owner VARCHAR(255),
        wrapping_key_id VARCHAR(128),
        domain VARCHAR(255) NOT NULL DEFAULT '',
        detected_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Staged creations not published yet (publication deletes them), oldest first.
-- name: select-unpublished-object-creation-conflicts
SELECT c.copy_uid, c.object_id, c.creation_id, c.object, c.attributes, c.state, c.owner, c.domain
FROM object_creation_conflicts c
ORDER BY c.detected_at, c.copy_uid
LIMIT $1;

-- The copy carries the discarded creation_id ($8): copies written by two regions at once then
-- share it, so their replication conflict is not taken for a new creation conflict.
-- name: insert-object-creation-conflict-copy
INSERT INTO objects (id, object, attributes, state, owner, wrapping_key_id, domain, creation_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (id) DO NOTHING
RETURNING id;

-- First statement of the transaction that publishes the copy: the copy is written only when it
-- deleted a row, so a node that listed the row before another node published it writes nothing.
-- name: delete-object-creation-conflict
DELETE FROM object_creation_conflicts WHERE copy_uid = $1;

-- name: clean-table-object_creation_conflicts
DELETE FROM object_creation_conflicts;

-- name: create-index-object_state_events-object_id
CREATE INDEX IF NOT EXISTS idx_object_state_events_object_id ON object_state_events (object_id);

-- `attributes` keeps the end-of-life attributes the merge trigger rebuilds a conflicting row from.
-- `creation_id` ties the event to the creation that holds the row now (#1956).
-- name: insert-object-state-event
INSERT INTO object_state_events
    (event_id, object_id, state, object, wrapping_key_id, attributes, creation_id)
SELECT gen_random_uuid(), id, $2::varchar,
       CASE WHEN $2::varchar IN ('Destroyed', 'Destroyed_Compromised') THEN object END,
       CASE WHEN $2::varchar IN ('Destroyed', 'Destroyed_Compromised') THEN wrapping_key_id END,
       CASE WHEN $2::varchar IN ('Deactivated', 'Compromised', 'Destroyed', 'Destroyed_Compromised')
            THEN attributes END,
       creation_id
FROM objects WHERE id = $1;

-- name: tombstone-object-state-events
INSERT INTO object_state_event_tombstones (event_id)
SELECT e.event_id FROM object_state_events e
WHERE e.object_id = $1
  AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id);

-- Reconcile state information written by an older KMS without the derive trigger: append missing
-- phases or compromise status, including a baseline when no live event remains.
-- Set-based form of `kms_state_join(kms_effective_state(id, creation_id), state) IS DISTINCT FROM
-- kms_effective_state(id, creation_id)`: the join keeps the highest phase and ORs the compromise
-- status. Only the events of the row's creation count (#1956).
-- name: backfill-object-state-events
WITH live AS (
    SELECT o.id,
           max(kms_state_phase(e.state)) AS phase,
           bool_or(e.state IN ('Compromised', 'Destroyed_Compromised')) AS compromised
    FROM object_state_events e
    JOIN objects o ON o.id = e.object_id
    WHERE kms_event_of_creation(e.creation_id, o.creation_id)
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
    GROUP BY o.id
)
INSERT INTO object_state_events (event_id, object_id, state, object, wrapping_key_id, creation_id)
SELECT gen_random_uuid(), o.id, o.state,
       CASE WHEN o.state IN ('Destroyed', 'Destroyed_Compromised') THEN o.object END,
       CASE WHEN o.state IN ('Destroyed', 'Destroyed_Compromised') THEN o.wrapping_key_id END,
       o.creation_id
FROM objects o
LEFT JOIN live l ON l.id = o.id
WHERE o.state IS NOT NULL
  AND (l.id IS NULL
       OR kms_state_phase(o.state) > l.phase
       OR (o.state IN ('Compromised', 'Destroyed_Compromised') AND NOT l.compromised));

-- True when this node already runs the lifecycle triggers and functions installed from the
-- batch whose text is $1: all three triggers ENABLE ALWAYS, the join functions present, the
-- legacy guard gone, and the batch fingerprint on `trg_objects_state_derive`. Every release
-- re-creates that trigger, which erases the comment, so another release's batch never matches.
-- name: select-object-state-event-log-current
SELECT coalesce(
    (SELECT count(*) FROM pg_trigger t
     WHERE t.tgenabled = 'A'
       AND ((t.tgrelid = to_regclass('objects') AND t.tgname = 'trg_objects_state_derive')
         OR (t.tgrelid = to_regclass('object_state_events')
             AND t.tgname = 'trg_object_state_events_apply')
         OR (t.tgrelid = to_regclass('object_state_event_tombstones')
             AND t.tgname = 'trg_object_state_event_tombstones_apply')
         OR (t.tgrelid = to_regclass('objects') AND t.tgname = 'trg_objects_attributes_remerge'))) = 4
    AND to_regprocedure('kms_state_phase(text)') IS NOT NULL
    AND to_regprocedure('kms_state_join(text,text)') IS NOT NULL
    AND to_regprocedure('kms_effective_state(varchar,varchar)') IS NOT NULL
    AND to_regprocedure('kms_event_of_creation(varchar,varchar)') IS NOT NULL
    AND to_regprocedure('objects_state_monotonic_guard()') IS NULL
    AND (SELECT obj_description(t.oid, 'pg_trigger') FROM pg_trigger t
         WHERE t.tgrelid = to_regclass('objects') AND t.tgname = 'trg_objects_state_derive')
        = encode(sha256(convert_to($1::text, 'UTF8')), 'hex'),
    false);

-- name: mark-object-state-event-log
SELECT kms_object_state_log_mark(encode(sha256(convert_to($1::text, 'UTF8')), 'hex'));

-- Events and tombstones of objects deleted by an older KMS (downgrade or rolling restart).
-- name: purge-orphan-object-state-event-tombstones
DELETE FROM object_state_event_tombstones
WHERE event_id IN (SELECT e.event_id FROM object_state_events e
                   WHERE NOT EXISTS (SELECT 1 FROM objects o WHERE o.id = e.object_id));

-- name: purge-orphan-object-state-events
DELETE FROM object_state_events e
WHERE NOT EXISTS (SELECT 1 FROM objects o WHERE o.id = e.object_id);

-- name: delete-object-state-event-tombstones
DELETE FROM object_state_event_tombstones
WHERE event_id IN (SELECT event_id FROM object_state_events WHERE object_id = $1);

-- name: delete-object-state-events
DELETE FROM object_state_events WHERE object_id = $1;

-- name: clean-table-object_state_event_tombstones
DELETE FROM object_state_event_tombstones;

-- name: clean-table-object_state_events
DELETE FROM object_state_events;

-- name: select-constraint-exists
SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = $1);

-- name: phase1-tags-id-not-null
ALTER TABLE tags ALTER COLUMN id SET NOT NULL;

-- name: phase1-tags-tag-not-null
ALTER TABLE tags ALTER COLUMN tag SET NOT NULL;

-- An interrupted CONCURRENTLY build leaves an INVALID index that IF NOT EXISTS would skip and
-- ADD CONSTRAINT ... USING INDEX would reject. No constraint uses it while the key is absent.
-- name: phase1-tags-pkey-index-reset
DROP INDEX IF EXISTS idx_tags_pkey;

-- name: phase1-tags-pkey-index
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_tags_pkey ON tags (id, tag);

-- name: phase1-tags-pkey
ALTER TABLE tags ADD CONSTRAINT tags_pkey PRIMARY KEY USING INDEX idx_tags_pkey;

-- name: phase1-tags-drop-unique
ALTER TABLE tags DROP CONSTRAINT IF EXISTS tags_id_tag_key;

-- name: phase1-read-access-id-not-null
ALTER TABLE read_access ALTER COLUMN id SET NOT NULL;

-- name: phase1-read-access-userid-not-null
ALTER TABLE read_access ALTER COLUMN userid SET NOT NULL;

-- name: phase1-read-access-pkey-index-reset
DROP INDEX IF EXISTS idx_read_access_pkey;

-- name: phase1-read-access-pkey-index
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_read_access_pkey ON read_access (id, userid);

-- name: phase1-read-access-pkey
ALTER TABLE read_access ADD CONSTRAINT read_access_pkey PRIMARY KEY USING INDEX idx_read_access_pkey;

-- name: phase1-read-access-drop-unique
ALTER TABLE read_access DROP CONSTRAINT IF EXISTS read_access_id_userid_key;

-- name: phase1-co-activations-id
ALTER TABLE crypto_officer_activations ADD COLUMN IF NOT EXISTS id BIGINT GENERATED BY DEFAULT AS IDENTITY;

-- An interrupted CONCURRENTLY build leaves an INVALID index that IF NOT EXISTS would skip and
-- ADD CONSTRAINT ... USING INDEX would reject. No constraint uses it while the key is absent.
-- name: phase1-co-activations-pkey-index-reset
DROP INDEX IF EXISTS idx_co_activations_pkey;

-- name: phase1-co-activations-pkey-index
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_co_activations_pkey ON crypto_officer_activations (id);

-- name: phase1-co-activations-pkey
ALTER TABLE crypto_officer_activations ADD CONSTRAINT crypto_officer_activations_pkey PRIMARY KEY USING INDEX idx_co_activations_pkey;
