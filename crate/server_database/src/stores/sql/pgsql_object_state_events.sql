-- Object lifecycle state as an insert-only replicated event log (PostgreSQL).
-- Executed as one multi-statement batch (not a rawsql entry: rawsql ends a query at the first line ending in `;`).

DROP TRIGGER IF EXISTS trg_objects_state_monotonic ON objects;
DROP FUNCTION IF EXISTS objects_state_monotonic_guard();
-- Signatures of releases before events carried their creation (#1956).
DROP FUNCTION IF EXISTS kms_effective_state(varchar);
DROP FUNCTION IF EXISTS kms_merged_attributes(varchar, text, jsonb);

-- Whether an event counts for a row: events carry the creation that held the row when they were
-- written (#1956). NULL on either side (an event or a row written by an older release) keeps the
-- event, as before the column existed.
CREATE OR REPLACE FUNCTION kms_event_of_creation(event_creation varchar, row_creation varchar)
RETURNS boolean
LANGUAGE sql IMMUTABLE AS $f$
  SELECT event_creation IS NULL OR row_creation IS NULL OR event_creation = row_creation
$f$;

-- Lifecycle phase of a state: the join keeps the highest one (0 for an unknown state).
CREATE OR REPLACE FUNCTION kms_state_phase(s text) RETURNS int
LANGUAGE sql IMMUTABLE AS $f$
  SELECT CASE s WHEN 'PreActive' THEN 1 WHEN 'Active' THEN 2 WHEN 'Deactivated' THEN 3
    WHEN 'Compromised' THEN 3 WHEN 'Destroyed' THEN 4 WHEN 'Destroyed_Compromised' THEN 4
    ELSE 0 END
$f$;

CREATE OR REPLACE FUNCTION kms_state_join(a text, b text) RETURNS text
LANGUAGE plpgsql IMMUTABLE AS $f$
DECLARE
  phase int;
  compromised boolean;
BEGIN
  IF a IS NULL THEN RETURN b; END IF;
  IF b IS NULL THEN RETURN a; END IF;
  phase := GREATEST(kms_state_phase(a), kms_state_phase(b));
  compromised := a IN ('Compromised', 'Destroyed_Compromised')
              OR b IN ('Compromised', 'Destroyed_Compromised');
  RETURN CASE
    WHEN phase = 4 AND compromised THEN 'Destroyed_Compromised'
    WHEN phase = 4 THEN 'Destroyed'
    WHEN compromised THEN 'Compromised'
    WHEN phase = 3 THEN 'Deactivated'
    WHEN phase = 2 THEN 'Active'
    WHEN phase = 1 THEN 'PreActive'
    ELSE a END;
END;
$f$;

CREATE OR REPLACE FUNCTION kms_effective_state(p_object_id varchar, p_creation_id varchar)
RETURNS text
LANGUAGE plpgsql STABLE AS $f$
DECLARE
  acc text;
  ev text;
BEGIN
  FOR ev IN
    SELECT e.state FROM object_state_events e
    WHERE e.object_id = p_object_id AND kms_event_of_creation(e.creation_id, p_creation_id)
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
  LOOP
    acc := kms_state_join(acc, ev);
  END LOOP;
  RETURN acc;
END;
$f$;

-- The date attribute an end-of-life operation records with a state.
CREATE OR REPLACE FUNCTION kms_state_date_attribute(s text) RETURNS text
LANGUAGE sql IMMUTABLE AS $f$
  SELECT CASE s WHEN 'Deactivated' THEN 'DeactivationDate' WHEN 'Compromised' THEN 'CompromiseDate'
    WHEN 'Destroyed' THEN 'DestroyDate' WHEN 'Destroyed_Compromised' THEN 'DestroyDate' END
$f$;

-- Attributes of a row whose effective state merges events of several regions (#1933): last-update-wins
-- keeps the `attributes` of one region's row, which can belong to the state that lost. Returns the
-- rebuilt attributes, or NULL when the row needs no rebuild. A rebuild needs:
--   * an end-of-life effective state that the row's `State` attribute contradicts;
--   * a deciding event (the earliest Destroyed one, which also gives `object`, or the latest one in
--     the effective state) whose snapshot carries its own state, i.e. written by an operation that
--     wrote the attributes with the state (Revoke, Destroy). A state-only write (expiry, destroy
--     after use, ...) leaves a stale `State` in both its snapshot and the row, in every region.
--   * another live end-of-life event concurrent with the deciding one: its snapshot carries its own
--     state and a date of that state (DeactivationDate, CompromiseDate, DestroyDate) that the
--     deciding snapshot lacks or holds with another value. A later write of the same region carries
--     the dates it read, so sequential writes and state-only drifts are never merged.
-- The result is the other snapshots in event order, then the deciding snapshot, then the row's
-- attributes (a later write wins over an older snapshot), then the attributes the deciding operation
-- owns (its state date; for a revocation its reason), then (compromised state) the compromise attributes of the latest Compromised snapshot,
-- then `State`. So a merged Destroyed_Compromised keeps the destroy date and the compromise reason.
-- Only the events of the row's creation count (`p_creation_id`, #1956).
-- Inputs are replicated rows only, so every region computes the same value.
CREATE OR REPLACE FUNCTION kms_merged_attributes(p_object_id varchar, p_creation_id varchar,
                                                 eff text, cur jsonb)
RETURNS jsonb
LANGUAGE plpgsql STABLE AS $f$
DECLARE
  main_id uuid;
  main_state text;
  main_attrs jsonb;
  compromise jsonb;
  acc jsonb := '{}'::jsonb;
  snapshot jsonb;
BEGIN
  IF kms_state_phase(eff) < 3 OR cur IS NULL OR NOT cur ? 'State'
     OR cur ->> 'State' IS NOT DISTINCT FROM eff THEN
    RETURN NULL;
  END IF;
  IF eff IN ('Destroyed', 'Destroyed_Compromised') THEN
    SELECT e.event_id, e.state, e.attributes INTO main_id, main_state, main_attrs
    FROM object_state_events e
    WHERE e.object_id = p_object_id AND e.object IS NOT NULL
      AND kms_event_of_creation(e.creation_id, p_creation_id)
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
    ORDER BY e.recorded_at, e.event_id
    LIMIT 1;
  ELSE
    SELECT e.event_id, e.state, e.attributes INTO main_id, main_state, main_attrs
    FROM object_state_events e
    WHERE e.object_id = p_object_id AND e.state = eff
      AND kms_event_of_creation(e.creation_id, p_creation_id)
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
    ORDER BY e.recorded_at DESC, e.event_id DESC
    LIMIT 1;
  END IF;
  IF main_attrs IS NULL OR main_attrs ->> 'State' IS DISTINCT FROM main_state THEN
    RETURN NULL;
  END IF;
  -- A conflict needs another end-of-life write made without knowledge of the deciding one: a live
  -- event whose snapshot carries its own state and a date of that state that the deciding snapshot
  -- does not hold. A later write in the same region starts from the attributes it read, so it
  -- carries the earlier dates; a state-only drift has no consistent snapshot.
  IF NOT EXISTS (
    SELECT 1 FROM object_state_events e
    WHERE e.object_id = p_object_id AND e.event_id <> main_id AND kms_state_phase(e.state) >= 3
      AND kms_event_of_creation(e.creation_id, p_creation_id)
      AND e.attributes ->> 'State' = e.state
      AND e.attributes -> kms_state_date_attribute(e.state) IS NOT NULL
      AND e.attributes -> kms_state_date_attribute(e.state)
          IS DISTINCT FROM main_attrs -> kms_state_date_attribute(e.state)
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id))
  THEN
    RETURN NULL;
  END IF;
  FOR snapshot IN
    SELECT e.attributes FROM object_state_events e
    WHERE e.object_id = p_object_id AND e.attributes IS NOT NULL AND e.event_id <> main_id
      AND kms_event_of_creation(e.creation_id, p_creation_id)
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
    ORDER BY e.recorded_at, e.event_id
  LOOP
    acc := acc || snapshot;
  END LOOP;
  -- The deciding snapshot only fills what the row lacks: it holds every attribute at the time of its
  -- operation, so applying it whole would revert the other region's later edits (name, links, ...).
  -- Then the attributes that operation owns: its state date and, for a revocation, its reason.
  acc := acc || main_attrs || cur || jsonb_strip_nulls(jsonb_build_object(
    kms_state_date_attribute(main_state), main_attrs -> kms_state_date_attribute(main_state),
    'RevocationReason',
    CASE WHEN main_state IN ('Deactivated', 'Compromised') THEN main_attrs -> 'RevocationReason' END,
    'CompromiseOccurrenceDate',
    CASE WHEN main_state = 'Compromised' THEN main_attrs -> 'CompromiseOccurrenceDate' END));
  IF eff IN ('Compromised', 'Destroyed_Compromised') THEN
    SELECT jsonb_strip_nulls(jsonb_build_object(
             'RevocationReason', e.attributes -> 'RevocationReason',
             'CompromiseDate', e.attributes -> 'CompromiseDate',
             'CompromiseOccurrenceDate', e.attributes -> 'CompromiseOccurrenceDate'))
      INTO compromise
    FROM object_state_events e
    WHERE e.object_id = p_object_id AND e.state IN ('Compromised', 'Destroyed_Compromised')
      AND kms_event_of_creation(e.creation_id, p_creation_id)
      AND e.attributes ->> 'State' = e.state
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
    ORDER BY e.recorded_at DESC, e.event_id DESC
    LIMIT 1;
    IF compromise IS NOT NULL THEN
      acc := acc || compromise;
    END IF;
  END IF;
  acc := acc || jsonb_build_object('State', eff);
  IF acc = cur THEN
    RETURN NULL;
  END IF;
  RETURN acc;
END;
$f$;

DROP FUNCTION IF EXISTS kms_attributes_need_merge(jsonb, text);

-- `written_at` is the time of the last local write of the row and replicates with it. A replicated
-- update carries its origin's clock; it is applied without last-update-wins when the local row was
-- last written by that origin, which a `_rederive` rewrite does to a newer local row (#1799). Keep
-- the newer row then. Only such rewrites are compared (a `written_at` later than the row's own
-- commit time, from the remote origin, or an earlier update of this apply transaction): Spock
-- already picked the other rows, and a remote node whose clock stepped back keeps replicating.
-- shortcut: assumes the validated two-region mesh (an apply-written row comes from the applying
-- origin) and compares write times, not commit times; compare origins for larger meshes.
--
-- `creation_id` identifies the creation that wrote the row (#1906). A local insert draws one
-- unless the writer chose it (a published conflict copy); every update keeps it. It is not
-- secret, so `gen_random_uuid()` is used, not the server's KmsRng. When a replicated update
-- carries another creation_id than the local row, the same UID was created in two regions
-- (split brain: both rotated a key to the same `<name>@<generation>`). Only one row survives
-- everywhere, so the discarded one is staged in `object_creation_conflicts` under its
-- creation_id, for the server to publish as a Deactivated copy: its key material is never lost.
-- Only the region whose row loses sees the conflict (Spock skips an older incoming row without
-- firing triggers). The staging table is node-local (out of the replication set) and the server
-- deletes a row when it publishes its copy. A NULL creation_id (row written before the column,
-- or by an older release) disables the check.
--
-- Events carry the creation that held the row when they were written, and only those events
-- (plus the NULL ones of older releases) are derived onto a row (#1956): a Revoke or Destroy of
-- a discarded creation never reaches the kept row. Its staged row already holds the state that
-- its own events derived, which the published copy keeps.
CREATE OR REPLACE FUNCTION objects_state_derive() RETURNS trigger
LANGUAGE plpgsql AS $f$
DECLARE
  eff text;
  merged jsonb;
  destroyed record;
  old_xmin xid;
  rewritten boolean;
  incoming objects%ROWTYPE;
  discarded objects%ROWTYPE;
BEGIN
  IF current_setting('session_replication_role') <> 'replica' THEN
    NEW.written_at := clock_timestamp();
    IF TG_OP = 'INSERT' THEN
      NEW.creation_id := COALESCE(NEW.creation_id, gen_random_uuid()::text);
    END IF;
  ELSIF TG_OP = 'UPDATE' THEN
    incoming := NEW;
    IF NEW.written_at < OLD.written_at THEN
      SELECT o.xmin INTO old_xmin FROM objects o WHERE o.id = OLD.id;
      IF old_xmin = pg_current_xact_id()::xid THEN
        NEW := OLD;
      -- Commit timestamps: Spock requires them, plain PostgreSQL may lack them.
      ELSIF current_setting('track_commit_timestamp') = 'on' THEN
        SELECT c.roident <> 0 AND OLD.written_at > c.timestamp INTO rewritten
        FROM pg_xact_commit_timestamp_origin(old_xmin) c;
        IF rewritten THEN
          NEW := OLD;
        END IF;
      END IF;
    END IF;
    IF OLD.creation_id IS NOT NULL AND incoming.creation_id IS NOT NULL
       AND OLD.creation_id <> incoming.creation_id THEN
      -- `NEW := OLD` above kept the local row: the incoming one is discarded then.
      IF NEW.creation_id = OLD.creation_id THEN
        discarded := incoming;
      ELSE
        discarded := OLD;
      END IF;
      INSERT INTO object_creation_conflicts
        (copy_uid, object_id, creation_id, object, attributes, state, owner, wrapping_key_id,
         domain)
      VALUES (discarded.creation_id, discarded.id, discarded.creation_id, discarded.object,
              discarded.attributes::jsonb, discarded.state, discarded.owner,
              discarded.wrapping_key_id,
              discarded.domain)
      ON CONFLICT DO NOTHING;
    END IF;
  END IF;
  eff := kms_effective_state(NEW.id, NEW.creation_id);
  IF eff IS NULL THEN
    RETURN NEW;
  END IF;
  NEW.state := eff;
  IF eff IN ('Destroyed', 'Destroyed_Compromised') THEN
    SELECT e.object, e.wrapping_key_id INTO destroyed
    FROM object_state_events e
    WHERE e.object_id = NEW.id AND e.object IS NOT NULL
      AND kms_event_of_creation(e.creation_id, NEW.creation_id)
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
    ORDER BY e.recorded_at, e.event_id
    LIMIT 1;
    IF FOUND THEN
      NEW.object := destroyed.object;
      NEW.wrapping_key_id := destroyed.wrapping_key_id;
    END IF;
  END IF;
  -- Only at the commit-time re-derive of a replication apply, when every event of the conflict is
  -- present: a local transaction writes `attributes` before the state event that matches them.
  -- `attributes` is `json` on databases created by old releases: compare and merge as `jsonb`.
  IF current_setting('kms.rederive', true) = 'on' THEN
    merged := kms_merged_attributes(NEW.id, NEW.creation_id, eff, NEW.attributes::jsonb);
    IF merged IS NOT NULL THEN
      NEW.attributes := merged;
      -- `object_attributes` is derived by the KMS: mark it stale so that the next start re-indexes.
      DELETE FROM object_attributes WHERE id = NEW.id AND name = '_version';
    END IF;
  END IF;
  RETURN NEW;
END;
$f$;

DROP TRIGGER IF EXISTS trg_objects_state_derive ON objects;
CREATE TRIGGER trg_objects_state_derive
  BEFORE INSERT OR UPDATE ON objects
  FOR EACH ROW EXECUTE FUNCTION objects_state_derive();
ALTER TABLE objects ENABLE ALWAYS TRIGGER trg_objects_state_derive;

-- Local writes: bump the version in the writing transaction; the `objects` update replicates
-- with it. Replication apply sessions are left to the deferred re-derive triggers below.
CREATE OR REPLACE FUNCTION object_state_events_apply() RETURNS trigger
LANGUAGE plpgsql AS $f$
BEGIN
  IF current_setting('session_replication_role') = 'replica' THEN
    RETURN NULL;
  END IF;
  UPDATE objects SET state = state, version = version + 1 WHERE id = NEW.object_id;
  RETURN NULL;
END;
$f$;

DROP TRIGGER IF EXISTS trg_object_state_events_apply ON object_state_events;
CREATE TRIGGER trg_object_state_events_apply
  AFTER INSERT ON object_state_events
  FOR EACH ROW EXECUTE FUNCTION object_state_events_apply();
ALTER TABLE object_state_events ENABLE ALWAYS TRIGGER trg_object_state_events_apply;

-- Replication apply: re-derive at commit, after every replicated `objects` write of the
-- transaction, so last-update-wins alone picks the row (an earlier local write in the apply
-- transaction would make the replicated one win unconditionally). No version bump: the row
-- stays identical to the other regions' one. Only a change is written: the rewrite takes the
-- remote origin, so that origin's later writes would skip last-update-wins (#1799). Destroyed
-- always rewrites, to re-pick the earliest Destroyed payload; an end-of-life row whose
-- `attributes` state disagrees rewrites to merge them (`kms.rederive` lets the derive trigger know).
CREATE OR REPLACE FUNCTION kms_rederive_object(p_object_id varchar) RETURNS void
LANGUAGE plpgsql AS $f$
DECLARE
  cid varchar;
  eff text;
BEGIN
  SELECT creation_id INTO cid FROM objects WHERE id = p_object_id;
  eff := kms_effective_state(p_object_id, cid);
  PERFORM set_config('kms.rederive', 'on', true);
  UPDATE objects SET state = state
  WHERE id = p_object_id AND eff IS NOT NULL
    AND (state IS DISTINCT FROM eff OR eff IN ('Destroyed', 'Destroyed_Compromised')
         OR kms_merged_attributes(id, creation_id, eff, attributes::jsonb) IS NOT NULL);
  PERFORM set_config('kms.rederive', 'off', true);
END;
$f$;

CREATE OR REPLACE FUNCTION object_state_events_rederive() RETURNS trigger
LANGUAGE plpgsql AS $f$
BEGIN
  PERFORM kms_rederive_object(NEW.object_id);
  RETURN NULL;
END;
$f$;

DROP TRIGGER IF EXISTS trg_object_state_events_rederive ON object_state_events;
CREATE CONSTRAINT TRIGGER trg_object_state_events_rederive
  AFTER INSERT ON object_state_events
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (current_setting('session_replication_role') = 'replica')
  EXECUTE FUNCTION object_state_events_rederive();
ALTER TABLE object_state_events ENABLE ALWAYS TRIGGER trg_object_state_events_rederive;

-- A replicated `objects` write without a state event (for example a later attribute change of the
-- region whose state lost) brings back that region's `attributes` after the merge above: re-merge
-- them at commit too, or the regions keep different rows. Only the attributes are re-merged (the
-- state is derived by `objects_state_derive` on the write itself), and only a change is written. The
-- rewrite of `kms_remerge_attributes` sets `kms.rederive`, so it does not queue this trigger again.
CREATE OR REPLACE FUNCTION kms_remerge_attributes(p_object_id varchar) RETURNS void
LANGUAGE plpgsql AS $f$
DECLARE
  cid varchar;
  eff text;
BEGIN
  SELECT creation_id INTO cid FROM objects WHERE id = p_object_id;
  eff := kms_effective_state(p_object_id, cid);
  IF eff IS NULL THEN
    RETURN;
  END IF;
  PERFORM set_config('kms.rederive', 'on', true);
  UPDATE objects SET state = state
  WHERE id = p_object_id
    AND kms_merged_attributes(id, creation_id, eff, attributes::jsonb) IS NOT NULL;
  PERFORM set_config('kms.rederive', 'off', true);
END;
$f$;

CREATE OR REPLACE FUNCTION objects_attributes_remerge() RETURNS trigger
LANGUAGE plpgsql AS $f$
BEGIN
  PERFORM kms_remerge_attributes(NEW.id);
  RETURN NULL;
END;
$f$;

DROP TRIGGER IF EXISTS trg_objects_attributes_remerge ON objects;
CREATE CONSTRAINT TRIGGER trg_objects_attributes_remerge
  AFTER INSERT OR UPDATE ON objects
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (current_setting('session_replication_role') = 'replica'
                     AND current_setting('kms.rederive', true) IS DISTINCT FROM 'on')
  EXECUTE FUNCTION objects_attributes_remerge();
ALTER TABLE objects ENABLE ALWAYS TRIGGER trg_objects_attributes_remerge;

CREATE OR REPLACE FUNCTION object_state_event_tombstones_apply() RETURNS trigger
LANGUAGE plpgsql AS $f$
BEGIN
  IF current_setting('session_replication_role') = 'replica' THEN
    RETURN NULL;
  END IF;
  UPDATE objects SET state = state, version = version + 1
  WHERE id = (SELECT object_id FROM object_state_events WHERE event_id = NEW.event_id);
  RETURN NULL;
END;
$f$;

DROP TRIGGER IF EXISTS trg_object_state_event_tombstones_apply ON object_state_event_tombstones;
CREATE TRIGGER trg_object_state_event_tombstones_apply
  AFTER INSERT ON object_state_event_tombstones
  FOR EACH ROW EXECUTE FUNCTION object_state_event_tombstones_apply();
ALTER TABLE object_state_event_tombstones
  ENABLE ALWAYS TRIGGER trg_object_state_event_tombstones_apply;

CREATE OR REPLACE FUNCTION object_state_event_tombstones_rederive() RETURNS trigger
LANGUAGE plpgsql AS $f$
BEGIN
  PERFORM kms_rederive_object(
    (SELECT object_id FROM object_state_events WHERE event_id = NEW.event_id));
  RETURN NULL;
END;
$f$;

DROP TRIGGER IF EXISTS trg_object_state_event_tombstones_rederive ON object_state_event_tombstones;
CREATE CONSTRAINT TRIGGER trg_object_state_event_tombstones_rederive
  AFTER INSERT ON object_state_event_tombstones
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (current_setting('session_replication_role') = 'replica')
  EXECUTE FUNCTION object_state_event_tombstones_rederive();
ALTER TABLE object_state_event_tombstones
  ENABLE ALWAYS TRIGGER trg_object_state_event_tombstones_rederive;

-- Records the fingerprint of this batch once it is installed (COMMENT takes no bind parameter).
CREATE OR REPLACE FUNCTION kms_object_state_log_mark(fingerprint text) RETURNS void
LANGUAGE plpgsql AS $f$
BEGIN
  EXECUTE format('COMMENT ON TRIGGER trg_objects_state_derive ON objects IS %L', fingerprint);
END;
$f$;
