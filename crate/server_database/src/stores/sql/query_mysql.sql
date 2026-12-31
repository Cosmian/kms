-- name: create-table-parameters
CREATE TABLE IF NOT EXISTS parameters
(
    name  VARCHAR(128) PRIMARY KEY,
    value VARCHAR(256)
);

-- name: upsert-parameter
INSERT INTO parameters (name, value)
VALUES (?, ?)
ON DUPLICATE KEY UPDATE value=VALUES(value);

-- name: insert-parameter-if-absent
INSERT INTO parameters (name, value)
VALUES (?, ?)
ON DUPLICATE KEY UPDATE name = name;

-- name: select-parameter
SELECT value
FROM parameters
WHERE name = ?;

-- name: delete-parameter
DELETE
FROM parameters
WHERE name = ?;

-- name: has-table-parameters
SELECT 1
FROM information_schema.tables
WHERE table_schema = DATABASE()
  AND table_name = 'parameters';

-- Startup migrations hold row 1 FOR UPDATE NOWAIT in a transaction on a dedicated connection.
-- name: create-table-migration-lock
CREATE TABLE IF NOT EXISTS kms_migration_lock
(
    id TINYINT NOT NULL PRIMARY KEY
);

-- name: has-migration-lock-row
SELECT id
FROM kms_migration_lock
WHERE id = 1;

-- name: insert-migration-lock-row
INSERT IGNORE INTO kms_migration_lock (id)
VALUES (1);

-- name: select-migration-lock
SELECT id
FROM kms_migration_lock
WHERE id = 1 FOR UPDATE NOWAIT;


-- name: create-table-objects
CREATE TABLE IF NOT EXISTS objects
(
    id              VARCHAR(128) PRIMARY KEY,
    object          LONGTEXT NOT NULL,
    attributes      json NOT NULL,
    state           VARCHAR(32),
    owner           VARCHAR(255),
    wrapping_key_id VARCHAR(128),
    domain          VARCHAR(255) NOT NULL DEFAULT '',
    version         BIGINT NOT NULL DEFAULT 0
);

-- name: add-column-attributes
ALTER TABLE objects
    ADD COLUMN attributes json;

-- name: has-column-attributes
SHOW COLUMNS FROM objects LIKE 'attributes';

-- name: has-column-wrapping-key-id
SHOW COLUMNS FROM objects LIKE 'wrapping_key_id';

-- name: add-column-wrapping-key-id
ALTER TABLE objects ADD COLUMN wrapping_key_id VARCHAR(128);

-- name: has-column-version
SHOW COLUMNS FROM objects LIKE 'version';

-- name: add-column-version
ALTER TABLE objects ADD COLUMN version BIGINT NOT NULL DEFAULT 0;

-- name: has-column-co-activated-by
SHOW COLUMNS FROM crypto_officer_activations LIKE 'activated_by';

-- name: add-column-co-activated-by
ALTER TABLE crypto_officer_activations ADD COLUMN activated_by VARCHAR(255);

-- name: add-column-domain
ALTER TABLE objects
    ADD COLUMN domain VARCHAR(255) NOT NULL DEFAULT '';

-- name: has-column-domain
SHOW COLUMNS FROM objects LIKE 'domain';

-- name: create-table-read_access
CREATE TABLE IF NOT EXISTS read_access
(
    id          VARCHAR(128) NOT NULL,
    userid      VARCHAR(255) NOT NULL,
    permissions json NOT NULL,
    PRIMARY KEY (id, userid)
);

-- name: create-table-tags
CREATE TABLE IF NOT EXISTS tags
(
    id  VARCHAR(128) NOT NULL,
    tag VARCHAR(255) NOT NULL,
    PRIMARY KEY (id, tag)
);

-- Generic attribute index (see stores/attribute_index.rs). `name` and `value` are binary
-- collated: Locate matches are case sensitive, like the JSON comparisons they replace. `id` is
-- binary collated too: it is compared with `objects.id`, whose collation may differ from the
-- database default (ERROR 1267), and MySQL then coerces to the binary side.
-- `seq` orders the index entries of a new object after the existing ones (#1777).
-- name: create-table-object_attributes
CREATE TABLE IF NOT EXISTS object_attributes
(
    id    VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    name  VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    inst  INT NOT NULL,
    value VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    num   BIGINT,
    seq   BIGINT NOT NULL AUTO_INCREMENT,
    PRIMARY KEY (id, name, inst, value),
    KEY idx_object_attributes_seq (seq)
);

-- Columns of object_attributes: a table without `seq` was created by a development build before #1777.
-- name: object-attributes-layout
SELECT COUNT(*) AS total, COUNT(CASE WHEN column_name = 'seq' THEN 1 END) AS with_seq
FROM information_schema.columns
WHERE table_schema = DATABASE() AND table_name = 'object_attributes';

-- name: drop-table-object_attributes
DROP TABLE IF EXISTS object_attributes;

-- name: clean-table-object_attributes
DELETE
FROM object_attributes;

-- name: clean-table-objects
DELETE
FROM objects;

-- name: clean-table-read_access
DELETE
FROM read_access;

-- name: clean-table-tags
DELETE
FROM tags;

-- name: clean-table-crls
DELETE
FROM crls;


-- name: insert-objects
INSERT INTO objects (id, object, attributes, state, owner, wrapping_key_id, domain)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: select-object
SELECT objects.id, objects.object, objects.attributes, objects.owner, objects.state, objects.domain, objects.version
FROM objects
WHERE objects.id = ?;

-- `version` is the row's content marker, compared by the object cache on revalidation (MySQL has
-- no `written_at`).
-- name: select-object-state
SELECT objects.state, objects.attributes, objects.version FROM objects WHERE objects.id = ?;

-- name: select-object-for-update
SELECT objects.id, objects.object, objects.attributes, objects.owner, objects.state, objects.version
FROM objects
WHERE objects.id = ?
FOR UPDATE;

-- A Destroyed row keeps its zeroized payload (PostgreSQL: objects_state_derive).
-- name: update-object-with-object
UPDATE objects
SET object=IF(state IN ('Destroyed', 'Destroyed_Compromised'), object, ?),
    attributes=?,
    wrapping_key_id=IF(state IN ('Destroyed', 'Destroyed_Compromised'), wrapping_key_id, ?),
    version=version + 1
WHERE id = ?;

-- name: update-object-with-object-if-version
UPDATE objects
SET object=IF(state IN ('Destroyed', 'Destroyed_Compromised'), object, ?),
    attributes=?,
    wrapping_key_id=IF(state IN ('Destroyed', 'Destroyed_Compromised'), wrapping_key_id, ?),
    version=version + 1
WHERE id = ?
  AND version = ?;

-- Import replace may overwrite a Destroyed row (PostgreSQL: Upsert tombstones first).
-- name: replace-object-with-object
UPDATE objects
SET object=?,
    attributes=?,
    wrapping_key_id=?,
    version=version + 1
WHERE id = ?;

-- name: select-object-state-for-update
SELECT state FROM objects WHERE id = ? FOR UPDATE;

-- name: update-object-with-state
UPDATE objects
SET state=?,
    version=version + 1
WHERE id = ?;

-- name: delete-object
DELETE
FROM objects
WHERE id = ?;

-- name: select-user-accesses-for-object
SELECT permissions
FROM read_access
WHERE id = ?
  AND userid = ?;

-- name: upsert-row-read_access
INSERT INTO read_access (id, userid, permissions)
VALUES (?, ?, ?)
ON DUPLICATE KEY
    UPDATE permissions = IF((id = VALUES(id)) AND (userid = VALUES(userid)), VALUES(permissions), permissions);

-- name: delete-rows-read_access
DELETE
FROM read_access
WHERE id = ?
  AND userid = ?;

-- name: delete-read-access-for-object
DELETE
FROM read_access
WHERE id = ?;

-- name: has-row-objects
SELECT 1
FROM objects
WHERE id = ?
  AND owner = ?;

-- name: update-rows-read_access-with-permission
UPDATE read_access
SET permissions=?
WHERE id = ?
  AND userid = ?;

-- name: select-rows-read_access-with-object-id
SELECT userid, permissions
FROM read_access
WHERE id = ?;

-- name: select-objects-access-obtained
SELECT read_access.id, COALESCE(objects.owner, ''), COALESCE(objects.state, 'Active'), read_access.permissions
FROM read_access
         LEFT JOIN objects
                    ON objects.id = read_access.id
WHERE read_access.userid = ? OR read_access.userid = '*';

-- name: insert-tags
INSERT INTO tags (id, tag)
VALUES (?, ?);

-- name: insert-tags-if-absent
INSERT IGNORE INTO tags (id, tag)
VALUES (?, ?);

-- name: select-tags
SELECT tag
FROM tags
WHERE id = ?;

-- name: delete-tags
DELETE
FROM tags
WHERE id = ?;


-- name: select-from-tags
SELECT objects.id, objects.object, objects.attributes, objects.owner, objects.state, read_access.permissions
FROM objects
         INNER JOIN (SELECT id
                     FROM tags
                     WHERE tag IN (@TAGS)
                     GROUP BY id
                     HAVING COUNT(DISTINCT tag) = ?) AS matched_tags
                    ON objects.id = matched_tags.id
         LEFT JOIN read_access
                   ON objects.id = read_access.id AND (read_access.userid = ? OR read_access.userid = '*');

-- name: select-uids-from-tags
SELECT id
FROM tags
WHERE tag IN (@TAGS)
GROUP BY id
HAVING COUNT(DISTINCT tag) = ?;

-- name: find-wrapped-by
SELECT DISTINCT objects.id, objects.state, objects.attributes
FROM objects
LEFT JOIN read_access ON objects.id = read_access.id AND read_access.userid = ?
WHERE (objects.owner = ? OR read_access.userid = ?)
  AND objects.wrapping_key_id = ?;

-- name: select-ids-wrapped-by
SELECT id FROM objects WHERE wrapping_key_id = ?;

-- name: has-table-objects
SELECT 1
FROM information_schema.tables
WHERE table_schema = DATABASE()
  AND table_name = 'objects';

-- name: has-objects
SELECT 1 FROM objects LIMIT 1;

-- name: select-objects-null-wrapping-key
SELECT id, object FROM objects WHERE wrapping_key_id IS NULL;

-- name: update-wrapping-key-id
UPDATE objects SET wrapping_key_id = ? WHERE id = ?;

-- name: select-certificates-missing-serial-tag
SELECT objects.id, objects.object FROM objects
INNER JOIN tags c ON c.id = objects.id AND c.tag = '_cert'
WHERE NOT EXISTS (SELECT 1 FROM tags s WHERE s.id = objects.id AND SUBSTR(s.tag, 1, 8) = '_serial=');

-- name: select-objects-state-sync
SELECT id, object, attributes, state, CAST(attributes AS CHAR) FROM objects WHERE state IS NOT NULL AND attributes IS NOT NULL AND id > ? ORDER BY id LIMIT ?;

-- name: update-object-state-json
UPDATE objects SET object=?, attributes=? WHERE id=? AND object=? AND CAST(attributes AS CHAR)=? AND state=?;

-- name: has-index
SELECT 1
FROM information_schema.statistics
WHERE table_schema = DATABASE()
  AND table_name = ?
  AND index_name = ?
LIMIT 1;

-- name: create-index-objects-owner
CREATE INDEX idx_objects_owner ON objects (owner);

-- name: create-index-objects-state
CREATE INDEX idx_objects_state ON objects (state);

-- name: create-index-read_access-userid
CREATE INDEX idx_read_access_userid ON read_access (userid);

-- name: create-index-objects-wrapping-key-id
CREATE INDEX idx_objects_wrapping_key_id ON objects (wrapping_key_id);

-- name: create-index-tags-tag-id
CREATE INDEX idx_tags_tag_id ON tags (tag, id);

-- name: create-index-object_attributes-lookup
CREATE INDEX idx_object_attributes_name_value ON object_attributes (name, value, seq, id);

-- name: create-index-object_attributes-range
CREATE INDEX idx_object_attributes_name_num ON object_attributes (name, num, seq, id);

-- Rows of one object (a JSON array) and its version marker in one statement.
-- name: insert-object-attributes-json
INSERT INTO object_attributes (id, name, inst, value, num)
SELECT ?, jt.n, jt.i, jt.v, jt.x
FROM JSON_TABLE(?, '$[*]' COLUMNS (
    n VARCHAR(255) PATH '$.n',
    i INT PATH '$.i',
    v VARCHAR(191) PATH '$.v',
    x BIGINT PATH '$.x'
)) AS jt
UNION ALL
SELECT id, '_version', 0, '', version
FROM objects
WHERE id = ?;

-- name: delete-object-attributes
DELETE
FROM object_attributes
WHERE id = ?;

-- object_attributes.id is utf8mb4_bin, objects.id has the database collation: as for
-- purge-orphan-gcm-invocations, a NOT IN would rescan objects for every index row on MariaDB.
-- name: purge-orphan-object-attributes
DELETE FROM object_attributes
WHERE NOT EXISTS (SELECT 1
                  FROM (SELECT DISTINCT CONVERT(id USING utf8mb4) COLLATE utf8mb4_bin AS id
                        FROM objects) o
                  WHERE o.id = object_attributes.id);

-- name: select-objects-attribute-index-stale
SELECT o.id, o.attributes, o.version
FROM objects o
         LEFT JOIN object_attributes m ON m.id = o.id AND m.name = '_version'
WHERE (m.id IS NULL OR m.num <> o.version)
  AND o.id > ?
ORDER BY o.id
LIMIT ?;

-- name: select-object-version-for-update
SELECT version
FROM objects
WHERE id = ?
FOR UPDATE;

-- name: create-table-crypto_officer_activations
CREATE TABLE IF NOT EXISTS crypto_officer_activations (
        id INTEGER PRIMARY KEY AUTO_INCREMENT,
        activated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        activated_by VARCHAR(255),
        sealed_record TEXT NOT NULL,
        revoked_at TIMESTAMP NULL DEFAULT NULL,
        revoked_by VARCHAR(255)
);

-- name: insert-crypto-officer-activation
INSERT INTO crypto_officer_activations (sealed_record, activated_by)
        VALUES (?, ?);

-- name: select-active-crypto-officer-activation-by
SELECT sealed_record FROM crypto_officer_activations
        WHERE activated_by = ? AND revoked_at IS NULL
        ORDER BY activated_at DESC LIMIT 1;

-- name: select-active-crypto-officer-activation
SELECT sealed_record FROM crypto_officer_activations WHERE revoked_at IS NULL LIMIT 1;

-- name: select-any-active-crypto-officer-activation
SELECT COUNT(*) FROM crypto_officer_activations WHERE revoked_at IS NULL;

-- name: revoke-crypto-officer-activation
UPDATE crypto_officer_activations SET revoked_at = CURRENT_TIMESTAMP, revoked_by = ?, sealed_record = ''
        WHERE activated_by = ? AND revoked_at IS NULL;

-- name: tombstone-revoked-crypto-officer-activations
UPDATE crypto_officer_activations SET sealed_record = ''
        WHERE revoked_at IS NOT NULL AND sealed_record <> '';

-- name: count-all-non-destroyed
SELECT COUNT(*) FROM objects WHERE state != 'Destroyed';

-- name: count-non-destroyed-keys
SELECT COUNT(*) FROM objects
WHERE state NOT IN ('Destroyed', 'Destroyed_Compromised')
AND JSON_UNQUOTE(JSON_EXTRACT(attributes, '$.ObjectType')) IN ('SymmetricKey', 'PrivateKey', 'PublicKey', 'SplitKey');

-- name: key-inventory
SELECT JSON_UNQUOTE(JSON_EXTRACT(attributes, '$.ObjectType')),
JSON_UNQUOTE(JSON_EXTRACT(attributes, '$.CryptographicAlgorithm')),
CAST(JSON_EXTRACT(attributes, '$.CryptographicLength') AS SIGNED), state, COUNT(*) FROM objects
WHERE state NOT IN ('Destroyed', 'Destroyed_Compromised')
AND JSON_UNQUOTE(JSON_EXTRACT(attributes, '$.ObjectType')) IN ('SymmetricKey', 'PrivateKey', 'PublicKey', 'SplitKey')
GROUP BY 1, 2, 3, 4;

-- name: key-deactivation-dates
SELECT CAST(JSON_EXTRACT(attributes, '$.DeactivationDate') AS CHAR) FROM objects
WHERE state IN ('PreActive', 'Active')
AND JSON_UNQUOTE(JSON_EXTRACT(attributes, '$.ObjectType')) IN ('SymmetricKey', 'PrivateKey', 'PublicKey', 'SplitKey')
AND JSON_EXTRACT(attributes, '$.DeactivationDate') IS NOT NULL;

-- ── CRL persistence (MySQL-specific) ─────────────────────────────────────────
-- MySQL uses LONGBLOB for binary data. The row is replaced only by a higher
-- CRL Number; `crl_number` is assigned last because MySQL evaluates the
-- assignments left to right against the already updated values.

-- name: create-table-crls
CREATE TABLE IF NOT EXISTS crls (
    issuer_id    VARCHAR(128) NOT NULL PRIMARY KEY,
    crl_der      LONGBLOB     NOT NULL,
    crl_number   BIGINT       NOT NULL,
    generated_at VARCHAR(32)  NOT NULL,
    next_update  VARCHAR(32)  NOT NULL
);

-- name: upsert-crl
INSERT INTO crls (issuer_id, crl_der, crl_number, generated_at, next_update)
    VALUES (?, ?, ?, ?, ?)
    ON DUPLICATE KEY UPDATE
        crl_der      = IF(VALUES(crl_number) > crl_number, VALUES(crl_der), crl_der),
        generated_at = IF(VALUES(crl_number) > crl_number, VALUES(generated_at), generated_at),
        next_update  = IF(VALUES(crl_number) > crl_number, VALUES(next_update), next_update),
        crl_number   = GREATEST(crl_number, VALUES(crl_number));

-- name: select-crl
SELECT crl_der, generated_at FROM crls WHERE issuer_id = ?;

-- name: list-crl-issuers
SELECT issuer_id, next_update FROM crls ORDER BY issuer_id;

-- Web UI sessions revoked by logout, shared by every KMS instance on this database.

-- name: create-table-ui_session_revocations
CREATE TABLE IF NOT EXISTS ui_session_revocations (
    sid        VARCHAR(64) NOT NULL PRIMARY KEY,
    expires_at BIGINT      NOT NULL
);

-- name: purge-ui-session-revocations
DELETE FROM ui_session_revocations WHERE expires_at <= ?;

-- name: insert-ui-session-revocation
INSERT INTO ui_session_revocations (sid, expires_at) VALUES (?, ?)
    ON DUPLICATE KEY UPDATE sid = sid;

-- name: select-ui-session-revocation
SELECT 1 FROM ui_session_revocations WHERE sid = ?;

-- name: clean-table-ui_session_revocations
DELETE FROM ui_session_revocations;

-- Event notifications: webhook subscriptions and the events whose delivery failed.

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
INSERT INTO event_subscriptions (id, owner, definition, created_at) VALUES (?, ?, ?, ?);

-- name: list-event-subscriptions
SELECT id, owner, definition, created_at FROM event_subscriptions ORDER BY created_at, id;

-- name: delete-event-subscription
DELETE FROM event_subscriptions WHERE id = ?;

-- name: delete-event-dead-letters-of-subscription
DELETE FROM event_dead_letters WHERE subscription_id = ?;

-- name: insert-event-dead-letter
INSERT INTO event_dead_letters (id, subscription_id, payload, attempts, last_error, failed_at)
    VALUES (?, ?, ?, ?, ?, ?);

-- name: purge-event-dead-letters
DELETE FROM event_dead_letters WHERE failed_at < ?;

-- name: list-event-dead-letters
SELECT id, subscription_id, payload, attempts, last_error, failed_at
    FROM event_dead_letters ORDER BY failed_at DESC, id LIMIT ?;

-- name: delete-event-dead-letter
DELETE FROM event_dead_letters WHERE id = ?;

-- name: clean-table-event_subscriptions
DELETE FROM event_subscriptions;

-- name: clean-table-event_dead_letters
DELETE FROM event_dead_letters;

-- Rotation warnings already sent: one row per object, the last threshold (in days) warned.
-- The claim is an INSERT IGNORE then an UPDATE restricted to a different threshold: both
-- affected-row counts are the same with or without CLIENT_FOUND_ROWS.

-- name: create-table-event_expiry_warnings
CREATE TABLE IF NOT EXISTS event_expiry_warnings (
    uid            VARCHAR(128) NOT NULL PRIMARY KEY,
    threshold_days BIGINT       NOT NULL,
    warned_at      BIGINT       NOT NULL
);

-- name: purge-event-expiry-warnings
DELETE FROM event_expiry_warnings WHERE warned_at < ?;

-- name: insert-event-expiry-warning
INSERT IGNORE INTO event_expiry_warnings (uid, threshold_days, warned_at) VALUES (?, ?, ?);

-- name: update-event-expiry-warning
UPDATE event_expiry_warnings SET threshold_days = ?, warned_at = ?
    WHERE uid = ? AND threshold_days <> ?;

-- name: clean-table-event_expiry_warnings
DELETE FROM event_expiry_warnings;

-- name: health-check
SELECT 1;

-- name: select-max-crl-number
SELECT MAX(crl_number) FROM crls;

-- name: set-session-isolation-read-committed
SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED;

-- name: set-session-lock-wait-timeout
SET SESSION innodb_lock_wait_timeout=10;

-- ── AES-GCM invocation counter (NIST SP 800-38D §8.3) ──────────────────────────
-- One row per key, apart from the objects table so that counting never changes an object's
-- version. MySQL has no `RETURNING`: a reservation locks the row, checks the cap, then updates.

-- name: create-table-gcm_invocations
CREATE TABLE IF NOT EXISTS gcm_invocations
(
    object_id VARCHAR(128) NOT NULL PRIMARY KEY,
    `count`   BIGINT       NOT NULL
);

-- name: clean-table-gcm_invocations
DELETE FROM gcm_invocations;

-- Explicit binary collation avoids ERROR 1267 when objects predates a server collation change.
-- HSM keys (uid hsm::...) have no row in objects: their counters stay.
-- The converted ids cannot use the objects primary key, so MariaDB rescans objects for every
-- counter row of a NOT IN or a plain NOT EXISTS. DISTINCT makes both engines materialize the
-- derived table once and probe it through an automatic key.
-- name: purge-orphan-gcm-invocations
DELETE FROM gcm_invocations
WHERE object_id NOT LIKE 'hsm::%'
  AND NOT EXISTS (SELECT 1
                  FROM (SELECT DISTINCT CONVERT(id USING utf8mb4) COLLATE utf8mb4_bin AS id
                        FROM objects) o
                  WHERE o.id = CONVERT(gcm_invocations.object_id USING utf8mb4) COLLATE utf8mb4_bin);

-- name: init-gcm-invocations
INSERT IGNORE INTO gcm_invocations (object_id, `count`) VALUES (?, 0);

-- name: select-gcm-invocations-for-update
SELECT `count` FROM gcm_invocations WHERE object_id = ? FOR UPDATE;

-- name: update-gcm-invocations
UPDATE gcm_invocations SET `count` = `count` + ? WHERE object_id = ?;

-- name: delete-gcm-invocations
DELETE FROM gcm_invocations WHERE object_id = ?;

-- ── NIST800-108-C derivation reservations (issue #1715) ──────────────────────────
-- The HSM derives the same key from the same (master key generation, label, length, counter):
-- one row per tuple ever derived, so that a tuple is derived at most once. Rows are never deleted,
-- not by Destroy and not by a purge. Insert-only: a concurrent cross-region insert of the same row
-- is a duplicate of an identical reservation, harmless.

-- name: create-table-derivation_reservations
CREATE TABLE IF NOT EXISTS derivation_reservations
(
    master_uid   VARCHAR(255) NOT NULL,
    label_digest CHAR(64)     NOT NULL,
    length_bits  INTEGER      NOT NULL,
    counter      BIGINT       NOT NULL,
    keyset_base  VARCHAR(255) NOT NULL,
    PRIMARY KEY (master_uid, label_digest, length_bits, counter),
    INDEX idx_derivation_reservations_keyset (keyset_base, label_digest, length_bits)
);

-- name: clean-table-derivation_reservations
DELETE FROM derivation_reservations;

-- name: reserve-derivation
INSERT IGNORE INTO derivation_reservations (master_uid, label_digest, length_bits, counter, keyset_base)
VALUES (?, ?, ?, ?, ?);

-- name: max-derivation-counter
SELECT MAX(counter) FROM derivation_reservations
WHERE keyset_base = ? AND label_digest = ? AND length_bits = ?;

-- name: create-table-cluster-nodes
CREATE TABLE IF NOT EXISTS cluster_nodes (
    node_id         VARCHAR(64) NOT NULL PRIMARY KEY,
    version         VARCHAR(64) NOT NULL,
    last_heartbeat  BIGINT      NOT NULL,
    is_leader       BOOLEAN     NOT NULL DEFAULT FALSE
);

-- name: clear-cluster-leader
UPDATE cluster_nodes SET is_leader = FALSE;

-- name: upsert-cluster-node
INSERT INTO cluster_nodes (node_id, version, last_heartbeat, is_leader)
VALUES (?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
    version = VALUES(version),
    last_heartbeat = VALUES(last_heartbeat),
    is_leader = VALUES(is_leader);

-- name: delete-stale-cluster-nodes
DELETE FROM cluster_nodes WHERE last_heartbeat < ?;

-- name: select-live-cluster-nodes
SELECT node_id, version, last_heartbeat, is_leader
FROM cluster_nodes WHERE last_heartbeat >= ? ORDER BY node_id;

-- Named lock scoped to the current database (SHA2 hex = 64 chars, the GET_LOCK name limit).
-- Returns 1 when acquired, 0 when held elsewhere, NULL on error.
-- name: try-cron-lock
SELECT GET_LOCK(SHA2(CONCAT(DATABASE(), ':', ?), 256), 0);

-- name: release-cron-lock
SELECT RELEASE_LOCK(SHA2(CONCAT(DATABASE(), ':', ?), 256));

-- Scheduled-job row locks, used when the server refuses GET_LOCK (Galera). A row lock
-- excludes connections to the same database node only.
-- name: create-table-cron-locks
CREATE TABLE IF NOT EXISTS kms_cron_locks
(
    name VARCHAR(128) NOT NULL PRIMARY KEY
);

-- name: has-cron-lock-row
SELECT name FROM kms_cron_locks WHERE name = ?;

-- name: insert-cron-lock-row
INSERT IGNORE INTO kms_cron_locks (name) VALUES (?);

-- name: select-cron-lock-nowait
SELECT name FROM kms_cron_locks WHERE name = ? FOR UPDATE NOWAIT;

-- Scheduled-job TTL leases, used when the server refuses GET_LOCK (Galera). Committed rows are
-- replicated, so the lease excludes the KMS nodes of every Galera node. Times are the database's.
-- name: create-table-cron-leases
CREATE TABLE IF NOT EXISTS kms_cron_leases
(
    name       VARCHAR(128) NOT NULL PRIMARY KEY,
    holder     VARCHAR(64)  NOT NULL,
    expires_at DATETIME(6)  NOT NULL
);

-- name: insert-cron-lease
INSERT IGNORE INTO kms_cron_leases (name, holder, expires_at)
VALUES (?, '', CURRENT_TIMESTAMP(6) - INTERVAL 1 SECOND);

-- name: acquire-cron-lease
UPDATE kms_cron_leases
SET holder = ?, expires_at = CURRENT_TIMESTAMP(6) + INTERVAL ? SECOND
WHERE name = ? AND expires_at < CURRENT_TIMESTAMP(6);

-- name: renew-cron-lease
UPDATE kms_cron_leases
SET expires_at = CURRENT_TIMESTAMP(6) + INTERVAL ? SECOND
WHERE name = ? AND holder = ?;

-- name: release-cron-lease
UPDATE kms_cron_leases
SET expires_at = CURRENT_TIMESTAMP(6) - INTERVAL 1 SECOND
WHERE name = ? AND holder = ?;

-- name: start-transaction
START TRANSACTION;

-- name: rollback
ROLLBACK;
