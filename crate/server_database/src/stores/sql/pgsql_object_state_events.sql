-- Object lifecycle state as an insert-only replicated event log (PostgreSQL).
-- Executed as one multi-statement batch (not a rawsql entry: rawsql ends a query at the first line ending in `;`).

DROP TRIGGER IF EXISTS trg_objects_state_monotonic ON objects;
DROP FUNCTION IF EXISTS objects_state_monotonic_guard();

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

CREATE OR REPLACE FUNCTION kms_effective_state(p_object_id varchar) RETURNS text
LANGUAGE plpgsql STABLE AS $f$
DECLARE
  acc text;
  ev text;
BEGIN
  FOR ev IN
    SELECT e.state FROM object_state_events e
    WHERE e.object_id = p_object_id
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
  LOOP
    acc := kms_state_join(acc, ev);
  END LOOP;
  RETURN acc;
END;
$f$;

-- Attributes of a row whose effective state merges events of several regions (#1933): last-update-wins
-- keeps the `attributes` of one region's row, which can belong to the state that lost. Rebuilt
-- from the end-of-life snapshots of the live events: the row's attributes, then the other
-- snapshots in event order, then the snapshot of the event that gives the effective state (the
-- earliest Destroyed one, which also gives `object`, or the latest one in that state), then `State`.
-- So a merged Destroyed_Compromised keeps both the destroy date and the compromise. Inputs are
-- replicated rows only, so every region computes the same value. Unchanged when that event has
-- no snapshot (written by an older KMS).
CREATE OR REPLACE FUNCTION kms_merged_attributes(p_object_id varchar, eff text, cur jsonb)
RETURNS jsonb
LANGUAGE plpgsql STABLE AS $f$
DECLARE
  main_id uuid;
  main_attrs jsonb;
  acc jsonb := cur;
  snapshot jsonb;
BEGIN
  IF eff IN ('Destroyed', 'Destroyed_Compromised') THEN
    SELECT e.event_id, e.attributes INTO main_id, main_attrs
    FROM object_state_events e
    WHERE e.object_id = p_object_id AND e.object IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
    ORDER BY e.recorded_at, e.event_id
    LIMIT 1;
  ELSE
    SELECT e.event_id, e.attributes INTO main_id, main_attrs
    FROM object_state_events e
    WHERE e.object_id = p_object_id AND e.state = eff
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
    ORDER BY e.recorded_at DESC, e.event_id DESC
    LIMIT 1;
  END IF;
  IF main_attrs IS NULL THEN
    RETURN cur;
  END IF;
  FOR snapshot IN
    SELECT e.attributes FROM object_state_events e
    WHERE e.object_id = p_object_id AND e.attributes IS NOT NULL AND e.event_id <> main_id
      AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t WHERE t.event_id = e.event_id)
    ORDER BY e.recorded_at, e.event_id
  LOOP
    acc := acc || snapshot;
  END LOOP;
  RETURN acc || main_attrs || jsonb_build_object('State', eff);
END;
$f$;

-- Whether a row's `attributes` state disagrees with its effective end-of-life state.
CREATE OR REPLACE FUNCTION kms_attributes_need_merge(attrs jsonb, eff text) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $f$
  SELECT kms_state_phase(eff) >= 3 AND attrs ? 'State' AND attrs ->> 'State' IS DISTINCT FROM eff
$f$;

-- `written_at` is the time of the last local write of the row and replicates with it. A replicated
-- update carries its origin's clock; it is applied without last-update-wins when the local row was
-- last written by that origin, which a `_rederive` rewrite does to a newer local row (#1799). Keep
-- the newer row then. Only such rewrites are compared (a `written_at` later than the row's own
-- commit time, from the remote origin, or an earlier update of this apply transaction): Spock
-- already picked the other rows, and a remote node whose clock stepped back keeps replicating.
-- shortcut: assumes the validated two-region mesh (an apply-written row comes from the applying
-- origin) and compares write times, not commit times; compare origins for larger meshes.
CREATE OR REPLACE FUNCTION objects_state_derive() RETURNS trigger
LANGUAGE plpgsql AS $f$
DECLARE
  eff text;
  destroyed record;
  old_xmin xid;
  rewritten boolean;
BEGIN
  IF current_setting('session_replication_role') <> 'replica' THEN
    NEW.written_at := clock_timestamp();
  ELSIF TG_OP = 'UPDATE' AND NEW.written_at < OLD.written_at THEN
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
  eff := kms_effective_state(NEW.id);
  IF eff IS NULL THEN
    RETURN NEW;
  END IF;
  NEW.state := eff;
  IF eff IN ('Destroyed', 'Destroyed_Compromised') THEN
    SELECT e.object, e.wrapping_key_id INTO destroyed
    FROM object_state_events e
    WHERE e.object_id = NEW.id AND e.object IS NOT NULL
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
    IF kms_attributes_need_merge(NEW.attributes::jsonb, eff) THEN
      NEW.attributes := kms_merged_attributes(NEW.id, eff, NEW.attributes::jsonb);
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
  eff text := kms_effective_state(p_object_id);
BEGIN
  PERFORM set_config('kms.rederive', 'on', true);
  UPDATE objects SET state = state
  WHERE id = p_object_id AND eff IS NOT NULL
    AND (state IS DISTINCT FROM eff OR eff IN ('Destroyed', 'Destroyed_Compromised')
         OR kms_attributes_need_merge(attributes::jsonb, eff));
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
