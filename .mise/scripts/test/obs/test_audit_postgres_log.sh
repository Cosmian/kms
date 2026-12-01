#!/usr/bin/env bash
# PostgreSQL audit backend integration test.
#
# Proves the PostgreSQL audit backend is correctly wired end-to-end:
#
#   KMS audit middleware → PgAuditSink (PostgreSQL) → ckms audit verify --audit-postgres-url
#
# Unlike test_audit_log.sh (the file backend's equivalent), this does not re-derive
# hash-chain/field-coverage guards — those are already covered by
# crate/server_database's and crate/clients/clap's #[ignore]-gated unit tests (run via
# `mise run test:obs:audit-postgres`, which invokes this script). This test's job is proving
# the *wiring*: server config → PostgreSQL backend → CLI verify, none of which the unit
# tests exercise (they talk to PgAuditSink/PgAuditReader directly, never through a real
# running KMS server or its config file).
# It also proves that the checkpoint cron of a real server writes signed audit:checkpoint events
# to PostgreSQL and that `ckms audit verify --checkpoint-key` accepts them (see the last guard).
# Server configs are the complete fixtures test_data/configs/server/test/audit_postgres*.toml.
#
# Requires a running PostgreSQL instance reachable at KMS_AUDIT_POSTGRES_URL — see
# `mise run test:obs:audit-postgres`, which starts the dedicated `postgres-audit` Docker
# Compose service before calling this script.
#
# Usage:
#   KMS_AUDIT_POSTGRES_URL=postgresql://... bash .mise/scripts/test/obs/test_audit_postgres_log.sh [--variant fips|non-fips]
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
source "${SCRIPT_DIR}/../../../lib/kms_build.sh"
source "${SCRIPT_DIR}/../../../lib/kms_server.sh"
source "${SCRIPT_DIR}/../../../lib/audit_e2e.sh"

init_build_env "$@"
setup_test_logging

: "${KMS_AUDIT_POSTGRES_URL:?KMS_AUDIT_POSTGRES_URL must be set — see .mise/tasks/test/obs/audit-postgres}"
# A UUID, not $$: a reused PID across CI runners/containers could otherwise collide
# with a leftover instance_id from an earlier run against the same database.
INSTANCE_ID="audit-pg-e2e-$(python3 -c 'import uuid; print(uuid.uuid4())')"

cleanup() {
  kms_stop
}
trap cleanup EXIT

echo "==========================================="
echo "PostgreSQL audit backend integration test"
echo "Proves: KMS server + audit middleware + ckms audit verify, wired to PostgreSQL"
echo "==========================================="

echo "==> Building KMS server + ckms CLI..."
kms_build_all

kms_bin=$(get_kms_bin)
ckms_bin=$(get_ckms_bin)

# From rule://test-configs section 3: fails when the key is absent from the fixture.
set_toml_value() { # <file> <key> <already-quoted-value>
  grep -qE "^$2 *= " "$1" || print_error "key '$2' missing in $1"
  sed -E "s|^($2 *= *).*|\1$3|" "$1" >"$1.tmp" && mv "$1.tmp" "$1"
}

# Complete fixtures from test_data, only scalar values changed. kms_stop (the EXIT trap) removes
# _KMS_TMP_DIR and _KMS_SQLITE_DIR.
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
_KMS_TMP_DIR="$(mktemp -d /tmp/kms-audit-pg-test-XXXXXX)"
_KMS_SQLITE_DIR="${_KMS_TMP_DIR}/kms-data"
mkdir -p "${_KMS_SQLITE_DIR}"
KMS_PORT="$(kms_pick_free_port)"
KMS_URL="http://127.0.0.1:${KMS_PORT}"
KMS_LOG_FILE="${_KMS_TMP_DIR}/kms.log"
echo "==> Starting KMS server on port ${KMS_PORT} with the PostgreSQL audit backend..."
KMS_CONFIG_FILE="${_KMS_TMP_DIR}/kms.toml"
cp "${REPO_ROOT}/test_data/configs/server/test/audit_postgres.toml" "${KMS_CONFIG_FILE}"
set_toml_value "${KMS_CONFIG_FILE}" port "${KMS_PORT}"
set_toml_value "${KMS_CONFIG_FILE}" sqlite_path "\"${_KMS_SQLITE_DIR}\""
set_toml_value "${KMS_CONFIG_FILE}" url "\"${KMS_AUDIT_POSTGRES_URL}\""
set_toml_value "${KMS_CONFIG_FILE}" instance_id "\"${INSTANCE_ID}\""

kms_start_from_bin "${kms_bin}"
# shellcheck disable=SC2034 # consumed by the audit_e2e.sh helpers sourced above
ckms_conf="${_KMS_TMP_DIR}/ckms.toml"
cp "${REPO_ROOT}/test_data/configs/client/plain_owner.toml" "${ckms_conf}"
set_toml_value "${ckms_conf}" server_url "\"${KMS_URL}\""

# ── Exercise KMIP operations ──────────────────────────────────────────────────

audit_exercise_kmip_ops

# ── GUARD: events actually reached PostgreSQL for this run's instance_id ─────
# Polls `ckms audit export` instead of a fixed sleep: the writer task is
# asynchronous, and a fixed delay is either too slow (flaky under load) or wastes
# time on every green run. Waits specifically for the Destroy event on this run's
# key — the last real (non-deliberate-failure) operation `audit_exercise_kmip_ops`
# issues — rather than a total row count, since an incidental startup-readiness
# probe (see kms_wait_ready) can add its own audit event and make any fixed total
# fragile.

echo "==> Waiting for the Destroy event to reach PostgreSQL (up to 30s)..."
export_jsonl="$(mktemp -t audit-pg-e2e-export-XXXXXX.jsonl)"
deadline=$((SECONDS + 30))
destroy_seen=false
while [ "${SECONDS}" -lt "${deadline}" ]; do
  "${ckms_bin}" audit export \
    --audit-postgres-url "${KMS_AUDIT_POSTGRES_URL}" \
    --audit-instance-id "${INSTANCE_ID}" \
    >"${export_jsonl}" 2>/dev/null || true
  if python3 -c "
import json
for l in open('${export_jsonl}'):
    if not l.strip(): continue
    d = json.loads(l)
    if d.get('operation') == 'Destroy' and d.get('result') == 'Success' and d.get('object_uid') == '${AUDIT_SYM_UID}':
        raise SystemExit(0)
raise SystemExit(1)
" 2>/dev/null; then
    destroy_seen=true
    break
  fi
  sleep 1
done

if [ "${destroy_seen}" != "true" ]; then
  echo "ERROR: the Destroy event for key ${AUDIT_SYM_UID} never reached PostgreSQL within 30s." >&2
  echo "       Exported so far:" >&2
  cat "${export_jsonl}" >&2
  echo "--- KMS server log (tail) ---" >&2
  tail -n 60 "${KMS_LOG_FILE}" >&2
  exit 1
fi

# Destroy landing proves the writer has caught up through it; the deliberate
# failing export issued right after it (still in flight when Destroy appeared)
# needs a short settle window of its own.
deadline=$((SECONDS + 10))
failure_seen=false
while [ "${SECONDS}" -lt "${deadline}" ]; do
  "${ckms_bin}" audit export \
    --audit-postgres-url "${KMS_AUDIT_POSTGRES_URL}" \
    --audit-instance-id "${INSTANCE_ID}" \
    >"${export_jsonl}" 2>/dev/null || true
  if python3 -c "
import json
for line in open('${export_jsonl}'):
    if not line.strip(): continue
    event = json.loads(line)
    result = event.get('result')
    if isinstance(result, dict) and 'Failure' in result and event.get('object_uid') == '${AUDIT_NONEXISTENT_UID}':
        raise SystemExit(0)
raise SystemExit(1)
" 2>/dev/null; then
    failure_seen=true
    break
  fi
  sleep 1
done

if [ "${failure_seen}" != "true" ]; then
  echo "ERROR: the deliberate Failure event never reached PostgreSQL within 10s of Destroy." >&2
  echo "       Exported so far:" >&2
  cat "${export_jsonl}" >&2
  exit 1
fi

events_seen=$(grep -c . "${export_jsonl}" || true)
echo "GUARD OK: ${events_seen} audit events reached PostgreSQL for instance_id=${INSTANCE_ID}."

audit_assert_events_jsonl "${export_jsonl}"
rm -f "${export_jsonl}"

# ── GUARD: ckms audit verify against the PostgreSQL backend ─────────────────

echo "==> Verifying the PostgreSQL audit chain (instance_id=${INSTANCE_ID})..."
verify_out=$("${ckms_bin}" audit verify \
  --audit-postgres-url "${KMS_AUDIT_POSTGRES_URL}" \
  --audit-instance-id "${INSTANCE_ID}")
echo "${verify_out}"
if ! echo "${verify_out}" | grep -q "chain OK: ${events_seen} events verified"; then
  echo "ERROR: verify's reported event count does not match the ${events_seen} exported events." >&2
  exit 1
fi
echo "GUARD OK: PostgreSQL audit chain verified for instance_id=${INSTANCE_ID}."

# ── GUARD: verify rejects an unknown instance_id (no vacuous success) ───────

echo "==> Verifying that an unknown instance_id is rejected, not vacuously verified..."
if "${ckms_bin}" audit verify \
  --audit-postgres-url "${KMS_AUDIT_POSTGRES_URL}" \
  --audit-instance-id "${INSTANCE_ID}-does-not-exist" >/dev/null 2>&1; then
  echo "ERROR: ckms audit verify succeeded for an instance_id that was never seeded." >&2
  exit 1
fi
echo "GUARD OK: unknown instance_id was rejected."

# ── GUARD: tamper → restart → seal-and-roll → verify across generations ─────
# Proves the real server's startup path (not just PgAuditSink in isolation) seals a
# corrupted generation and keeps serving on a fresh one, and that the CLI then reports
# the sealed generation as failed while the new one verifies clean.

echo "==> Stopping KMS and corrupting the last stored row of generation 0..."
kill "${KMS_PID}" 2>/dev/null || true
wait "${KMS_PID}" 2>/dev/null || true
KMS_PID=""

tamper_out=$(
  docker compose --project-directory "${REPO_ROOT}" exec -T postgres-audit \
    psql -U kms_audit -d kms_audit -v ON_ERROR_STOP=1 <<SQL
ALTER TABLE kms_audit_events DISABLE TRIGGER kms_audit_no_update;
UPDATE kms_audit_events SET row_hash = decode(repeat('00', 32), 'hex')
 WHERE instance_id = '${INSTANCE_ID}' AND chain_generation = 0
   AND id = (SELECT max(id) FROM kms_audit_events
              WHERE instance_id = '${INSTANCE_ID}' AND chain_generation = 0);
ALTER TABLE kms_audit_events ENABLE TRIGGER kms_audit_no_update;
SQL
)
if ! echo "${tamper_out}" | grep -qx 'UPDATE 1'; then
  echo "ERROR: expected to tamper exactly one row, psql said: ${tamper_out}" >&2
  exit 1
fi

echo "==> Restarting KMS: it must seal generation 0 and start generation 1..."
kms_start_from_bin "${kms_bin}"

export_jsonl="$(mktemp -t audit-pg-e2e-roll-XXXXXX.jsonl)"
"${ckms_bin}" audit export \
  --audit-postgres-url "${KMS_AUDIT_POSTGRES_URL}" \
  --audit-instance-id "${INSTANCE_ID}" \
  >"${export_jsonl}"
if ! python3 -c "
import json
for l in open('${export_jsonl}'):
    if not l.strip(): continue
    d = json.loads(l)
    if d.get('operation') != 'audit:reanchor': continue
    det = d.get('details')
    det = json.loads(det) if isinstance(det, str) else (det or {})
    if det.get('reason') == 'hash_mismatch' and det.get('sealed_generation') == 0 and det.get('new_generation') == 1:
        raise SystemExit(0)
raise SystemExit(1)
"; then
  echo "ERROR: no audit:reanchor (hash_mismatch, generation 0 -> 1) event found after restart." >&2
  cat "${export_jsonl}" >&2
  exit 1
fi
rm -f "${export_jsonl}"
echo "GUARD OK: restart sealed generation 0 and recorded an audit:reanchor into generation 1."

echo "==> Verifying across generations (generation 0 must fail, generation 1 must pass)..."
set +e
verify_out=$("${ckms_bin}" audit verify \
  --audit-postgres-url "${KMS_AUDIT_POSTGRES_URL}" \
  --audit-instance-id "${INSTANCE_ID}" 2>&1)
verify_rc=$?
set -e
echo "${verify_out}"
if [ "${verify_rc}" -eq 0 ] ||
  ! echo "${verify_out}" | grep -q "1 of 2 generations failed verification" ||
  ! echo "${verify_out}" | grep -q "generation(s) 1 verified OK"; then
  echo "ERROR: verify must exit non-zero, flag generation 0 and verify generation 1 clean (rc=${verify_rc})." >&2
  exit 1
fi
echo "GUARD OK: verify flags the sealed generation 0 and verifies generation 1."

# ── GUARD: signed checkpoints, verified from PostgreSQL with --checkpoint-key ─
# Proves the checkpoint cron of a real server writes audit:checkpoint events into PostgreSQL and
# that `ckms audit verify --checkpoint-key` accepts them with the signing key's public key and
# rejects them with another one. The server refuses to start without its signing key, so the key
# is created on the running (checkpoint-less) server first; the sqlite dir keeps it across the
# restart onto the audit_postgres_checkpoint.toml fixture, which logs to a fresh instance_id.

echo "==> Creating the checkpoint signing key and a decoy key..."
cp_dir="${_KMS_TMP_DIR}/checkpoint"
mkdir -p "${cp_dir}"
_pub_uid() { python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key_unique_identifier"])'; }
signer_pub_uid=$(audit_ckms_json ec keys create --curve nist-p256 audit-pg-checkpoint-signer | _pub_uid)
decoy_pub_uid=$(audit_ckms_json ec keys create --curve nist-p256 | _pub_uid)
audit_ckms ec keys export --key-id "${signer_pub_uid}" --key-format pkcs8-pem "${cp_dir}/signer.pem"
audit_ckms ec keys export --key-id "${decoy_pub_uid}" --key-format pkcs8-pem "${cp_dir}/decoy.pem"

echo "==> Restarting KMS with signed checkpoints (one per new event)..."
kill "${KMS_PID}" 2>/dev/null || true
wait "${KMS_PID}" 2>/dev/null || true
KMS_PID=""
INSTANCE_ID_CP="${INSTANCE_ID}-checkpoint"
KMS_CONFIG_FILE="${_KMS_TMP_DIR}/kms_checkpoint.toml"
cp "${REPO_ROOT}/test_data/configs/server/test/audit_postgres_checkpoint.toml" "${KMS_CONFIG_FILE}"
set_toml_value "${KMS_CONFIG_FILE}" port "${KMS_PORT}"
set_toml_value "${KMS_CONFIG_FILE}" sqlite_path "\"${_KMS_SQLITE_DIR}\""
set_toml_value "${KMS_CONFIG_FILE}" url "\"${KMS_AUDIT_POSTGRES_URL}\""
set_toml_value "${KMS_CONFIG_FILE}" instance_id "\"${INSTANCE_ID_CP}\""
kms_start_from_bin "${kms_bin}"
audit_exercise_kmip_ops

# Done once the log's last event is a checkpoint anchored at or after this run's Destroy: that
# signature covers every earlier event. (A checkpoint written while Destroy was landing anchors an
# older head, and the cron then writes another one.)
echo "==> Waiting for a checkpoint covering the Destroy event (up to 40s)..."
export_jsonl="$(mktemp -t audit-pg-e2e-checkpoint-XXXXXX.jsonl)"
deadline=$((SECONDS + 40))
checkpoint_seen=false
while [ "${SECONDS}" -lt "${deadline}" ]; do
  "${ckms_bin}" audit export \
    --audit-postgres-url "${KMS_AUDIT_POSTGRES_URL}" \
    --audit-instance-id "${INSTANCE_ID_CP}" \
    >"${export_jsonl}" 2>/dev/null || true
  if python3 -c "
import json
events = [json.loads(l) for l in open('${export_jsonl}') if l.strip()]
destroy = [e['id'] for e in events if e.get('operation') == 'Destroy' and e.get('object_uid') == '${AUDIT_SYM_UID}']
last = events[-1]
head = 0
if last.get('operation') == 'audit:checkpoint':
    details = last.get('details')
    head = (json.loads(details) if isinstance(details, str) else details)['head_id']
raise SystemExit(0 if destroy and head >= destroy[0] else 1)
" 2>/dev/null; then
    checkpoint_seen=true
    break
  fi
  sleep 1
done
if [ "${checkpoint_seen}" != "true" ]; then
  echo "ERROR: no audit:checkpoint covering the Destroy event reached PostgreSQL within 40s." >&2
  cat "${export_jsonl}" >&2
  echo "--- KMS server log (tail) ---" >&2
  tail -n 60 "${KMS_LOG_FILE}" >&2
  exit 1
fi
rm -f "${export_jsonl}"
kill "${KMS_PID}" 2>/dev/null || true
wait "${KMS_PID}" 2>/dev/null || true
KMS_PID=""

echo "==> Verifying the checkpoints with the signing key (instance_id=${INSTANCE_ID_CP})..."
verify_out=$("${ckms_bin}" audit verify \
  --audit-postgres-url "${KMS_AUDIT_POSTGRES_URL}" \
  --audit-instance-id "${INSTANCE_ID_CP}" \
  --checkpoint-key "${cp_dir}/signer.pem" 2>&1) || {
  echo "${verify_out}" >&2
  echo "ERROR: verify --checkpoint-key failed with the signing key." >&2
  exit 1
}
echo "${verify_out}"
if ! echo "${verify_out}" | grep -Eq "instance_id=${INSTANCE_ID_CP}: [1-9][0-9]* checkpoints? verified"; then
  echo "ERROR: verify --checkpoint-key did not report verified checkpoints." >&2
  exit 1
fi
echo "GUARD OK: PostgreSQL checkpoints verified with the signing key."

echo "==> Verifying with another key must fail..."
set +e
verify_out=$("${ckms_bin}" audit verify \
  --audit-postgres-url "${KMS_AUDIT_POSTGRES_URL}" \
  --audit-instance-id "${INSTANCE_ID_CP}" \
  --checkpoint-key "${cp_dir}/decoy.pem" 2>&1)
verify_rc=$?
set -e
echo "${verify_out}"
if [ "${verify_rc}" -eq 0 ] || ! echo "${verify_out}" | grep -q "CHECKPOINT INVALID"; then
  echo "ERROR: verify with a key that did not sign the checkpoints must fail (rc=${verify_rc})." >&2
  exit 1
fi
echo "GUARD OK: checkpoints signed by another key are rejected."

echo ""
echo "==========================================="
echo "PostgreSQL audit backend integration test PASSED"
echo "==========================================="
