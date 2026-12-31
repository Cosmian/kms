#!/usr/bin/env bash
set -euo pipefail

# CEF-over-TCP-syslog integration test (rsyslog Docker).
#
# Validates the pipeline:
#
#   ckms audit export --format cef | TCP (octet-counting) → rsyslog → file
#
# Compared to the UDP CEF test, this proves:
#   - TCP delivery (no silent drops, ordered delivery)
#   - RFC 6587 octet-counting framing
#   - Interop with a real rsyslog daemon (rsyslog/syslog_appliance_alpine)
#
# Test flow:
#   1. Start rsyslog container (TCP listener on port 514 → host 51514)
#   2. Build KMS server + ckms CLI
#   3. Start KMS with audit logging enabled
#   4. Exercise KMIP operations to produce audit events
#   5. Export audit log as CEF
#   6. Send CEF lines via TCP with octet-counting framing
#   7. Read rsyslog output file and assert every CEF field is preserved
#   8. Clean up
#
# Usage:
#   bash .mise/scripts/test/obs/test_siem_cef_tcp_syslog.sh [--variant fips|non-fips]
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=.mise/scripts/common.sh
source "${SCRIPT_DIR}/../../common.sh"
# shellcheck source=.mise/lib/kms_build.sh
source "${SCRIPT_DIR}/../../../lib/kms_build.sh"
# shellcheck source=.mise/lib/kms_server.sh
source "${SCRIPT_DIR}/../../../lib/kms_server.sh"
# shellcheck source=.mise/lib/ckms.sh
source "${MISE_CONFIG_ROOT:-$(get_repo_root "${SCRIPT_DIR}")}/.mise/lib/ckms.sh"
init_build_env "$@"
setup_test_logging

HELPER="${SCRIPT_DIR}/cef_helper.py"
REPO_ROOT="$(get_repo_root "${SCRIPT_DIR}")"
COMPOSE_FILE="${REPO_ROOT}/docker-compose.yml"
RSYSLOG_PROJECT="kms-siem-rsyslog-$$"

AUDIT_JSONL=""
VERIFY_CEF=""
VENV_DIR=""
RSYSLOG_DIR=""
RSYSLOG_STARTED=false

rsyslog_compose() {
  COMPOSE_PROJECT_NAME="${RSYSLOG_PROJECT}" RSYSLOG_LOG_DIR="${RSYSLOG_DIR:-/tmp}" \
    docker compose -f "${COMPOSE_FILE}" --profile siem-rsyslog "$@"
}

cleanup() {
  local rc=$?
  kms_stop
  if [ "${RSYSLOG_STARTED}" = true ]; then
    if [ "${rc}" -ne 0 ]; then
      echo "--- rsyslog container logs ---" >&2
      rsyslog_compose logs --tail=50 rsyslog >&2 || true
    fi
    rsyslog_compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  if [ -n "${VENV_DIR:-}" ]; then rm -rf -- "${VENV_DIR:?}" 2>/dev/null || true; fi
  if [ -n "${RSYSLOG_DIR:-}" ]; then rm -rf -- "${RSYSLOG_DIR:?}" 2>/dev/null || true; fi
  if [ -n "${AUDIT_JSONL:-}" ]; then rm -f -- "${AUDIT_JSONL}" 2>/dev/null || true; fi
  if [ -n "${VERIFY_CEF:-}" ]; then rm -f -- "${VERIFY_CEF}" 2>/dev/null || true; fi
  exit "${rc}"
}
trap cleanup EXIT

echo "==========================================="
echo "CEF-over-TCP-syslog integration test"
echo "Proves: siems.md CEF export → TCP syslog"
echo "==========================================="

# ── Prerequisite: Docker ──────────────────────────────────────────────────────

if ! command -v docker &>/dev/null; then
  echo "ERROR: Docker is not available — skipping TCP syslog test." >&2
  exit 1
fi
if ! docker info &>/dev/null 2>&1; then
  echo "ERROR: Docker daemon is not running — skipping TCP syslog test." >&2
  exit 1
fi

# ── Start rsyslog container ────────────────────────────────────────────────────

RSYSLOG_DIR="$(mktemp -d /tmp/kms-siem-rsyslog-XXXXXX)"
RSYSLOG_LOG="${RSYSLOG_DIR}/kms-cef.log"
touch "${RSYSLOG_LOG}"

echo "==> Starting rsyslog service via docker compose (--profile siem-rsyslog)..."
RSYSLOG_STARTED=true
rsyslog_compose up -d --wait rsyslog

SYSLOG_TCP_PORT="$(rsyslog_compose port rsyslog 514 | head -n1 | sed 's/.*://')"
[ -n "${SYSLOG_TCP_PORT}" ] || print_error "Could not resolve published rsyslog TCP port"
echo "    rsyslog is ready on TCP port ${SYSLOG_TCP_PORT}."

# ── Build ─────────────────────────────────────────────────────────────────────

echo "==> Building KMS server + ckms CLI..."
# kms_build_all consumes variant from init_build_env; script flags must not be passed to Cargo
# shellcheck disable=SC2119
kms_build_all
kms_bin=$(get_kms_bin)

# ── Python venv setup (jc) ───────────────────────────────────────────────────

echo "==> Setting up Python virtualenv with jc..."
VENV_DIR="$(mktemp -d -t siem-venv-XXXXXX)"
"$(pick_python312)" -m venv "${VENV_DIR}"
# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"
pip install --quiet --require-hashes -r "${SCRIPT_DIR}/requirements-cef.txt"
echo "    Python venv OK ($(python3 --version), jc $(pip show jc | grep ^Version | awk '{print $2}'))"

# ── Start KMS server with audit logging ───────────────────────────────────────

AUDIT_JSONL="$(mktemp -t kms-audit-XXXXXX.jsonl)"
KMS_PORT="$(kms_pick_free_port)"

echo "==> Starting KMS server on port ${KMS_PORT} with audit logging..."
kms_config_from_fixture "$(get_repo_root)/test_configs/server/test/siem_audit_file.toml" \
  "${KMS_PORT}" "$(mktemp -d /tmp/kms-siem-cef-tcp-XXXXXX)"
set_toml_value "${KMS_CONFIG_FILE}" path "\"${AUDIT_JSONL}\""

kms_start_from_bin "${kms_bin}"
kms_write_ckms_conf "${KMS_URL}" >/dev/null

# ── Exercise KMIP operations ──────────────────────────────────────────────────

echo "==> Exercising KMIP operations..."

CREATE_OUT=$(ckms_json sym keys create --algorithm aes --number-of-bits 256)
SYM_UID=$(echo "${CREATE_OUT}" | extract_uid)
echo "    Created AES-256 key: ${SYM_UID}"

TMPDIR_CEF="$(mktemp -d -t cef-tcp-data-XXXXXX)"
PLAINTEXT="${TMPDIR_CEF}/plaintext.txt"
ENCRYPTED="${TMPDIR_CEF}/encrypted.bin"
echo "Hello, CEF TCP syslog test!" >"${PLAINTEXT}"
ckms_run sym encrypt "${PLAINTEXT}" --key-id "${SYM_UID}" --output-file "${ENCRYPTED}"
ckms_run sym decrypt "${ENCRYPTED}" --key-id "${SYM_UID}" --output-file "${TMPDIR_CEF}/decrypted.txt"
ckms_run sym keys revoke "test cleanup" --key-id "${SYM_UID}"
ckms_run sym keys destroy --key-id "${SYM_UID}"
rm -rf -- "${TMPDIR_CEF:?}"

echo "==> Waiting for audit events to flush..."
sleep 2

audit_lines=$(grep -c . "${AUDIT_JSONL}")
echo "    Audit file has ${audit_lines} event(s)."
if [ "${audit_lines}" -lt 3 ]; then
  echo "ERROR: expected at least 3 audit events, got ${audit_lines}" >&2
  cat "${AUDIT_JSONL}" >&2
  exit 1
fi

# ── Export CEF ────────────────────────────────────────────────────────────────

CEF_EXPORT_FILE="$(mktemp -t kms-cef-XXXXXX.txt)"
"${CKMS_BIN}" audit export \
  --path "${AUDIT_JSONL}" \
  --format cef \
  >"${CEF_EXPORT_FILE}" 2>/dev/null

cef_lines=$(grep -c '^CEF:' "${CEF_EXPORT_FILE}" 2>/dev/null || echo 0)
echo "    CEF export produced ${cef_lines} line(s)."

if [ "${cef_lines}" -lt 1 ]; then
  echo "ERROR: CEF export produced no output from audit file with ${audit_lines} events" >&2
  cat "${CEF_EXPORT_FILE}" >&2
  exit 1
fi

# Guard: every audit event must have a CEF representation.
if [ "${cef_lines}" -ne "${audit_lines}" ]; then
  echo "ERROR: CEF line count (${cef_lines}) != audit event count (${audit_lines})." >&2
  echo "       Every audit event must produce exactly one CEF line." >&2
  echo "CEF export:" >&2
  cat "${CEF_EXPORT_FILE}" >&2
  echo "Audit JSONL:" >&2
  cat "${AUDIT_JSONL}" >&2
  exit 1
fi

echo "    Guard OK: ${cef_lines}/${audit_lines} events have CEF representation."

# ── Send CEF lines via TCP with RFC 6587 octet-counting framing ───────────────

echo "==> Sending ${cef_lines} CEF line(s) via TCP (octet-counting framing) to port ${SYSLOG_TCP_PORT}..."

# Format per RFC 6587 §3.4.1: "<byte-count> <message>"
# The message includes the syslog PRI header + CEF line.
# rsyslog's imtcp module with default framing supports this format.

sent=0
while IFS= read -r line; do
  [[ "${line}" == CEF:* ]] || continue
  # Assemble a minimal RFC 3164 syslog message (PRI 134 = local0.info)
  syslog_msg="<134>$(date '+%b %d %H:%M:%S') kms-audit: ${line}"
  # RFC 6587 octet-counting: space between count and message, count = byte length of message
  byte_count=$(LC_ALL=C printf '%s' "${syslog_msg}" | wc -c | tr -d ' ')
  printf '%d %s' "${byte_count}" "${syslog_msg}" |
    nc -w 5 127.0.0.1 "${SYSLOG_TCP_PORT}" 2>/dev/null || true
  sent=$((sent + 1))
  sleep 0.05
done <"${CEF_EXPORT_FILE}"
rm -f "${CEF_EXPORT_FILE}"

echo "    Sent ${sent} TCP frame(s)."
if [ "${sent}" -ne "${cef_lines}" ]; then
  echo "ERROR: sent ${sent} TCP frames but expected to send ${cef_lines}" >&2
  exit 1
fi

# ── Wait for rsyslog to flush ─────────────────────────────────────────────────

echo "==> Waiting for rsyslog to write messages to file..."
rsyslog_flushed() {
  local lines
  lines=$(grep -c 'CEF:' "${RSYSLOG_LOG}" 2>/dev/null || true)
  [ "${lines:-0}" -ge "${cef_lines}" ]
}
wait_for_command 20 rsyslog_flushed || true

# Stop rsyslog so it flushes all buffers
rsyslog_compose stop rsyslog >/dev/null 2>&1 || true

rsyslog_lines=$(grep -c 'CEF:' "${RSYSLOG_LOG}" 2>/dev/null || echo 0)
echo "    rsyslog log file has ${rsyslog_lines} CEF line(s)."

# Guard: all sent messages must be received
if [ "${rsyslog_lines}" -ne "${cef_lines}" ]; then
  echo "ERROR: rsyslog received ${rsyslog_lines}/${cef_lines} CEF messages." >&2
  echo "       TCP delivery must not drop messages." >&2
  echo "rsyslog log file:" >&2
  cat "${RSYSLOG_LOG}" >&2
  exit 1
fi

echo "    Guard OK: all ${cef_lines} CEF messages received by rsyslog."

# ── Extract CEF lines from rsyslog output for verification ────────────────────

VERIFY_CEF="$(mktemp -t kms-cef-verify-XXXXXX.txt)"
grep 'CEF:' "${RSYSLOG_LOG}" | sed 's/.*CEF:/CEF:/' >"${VERIFY_CEF}"

# ── Verify CEF field integrity and v27 compliance via Python helper ──────────

echo "==> Verifying CEF field integrity and v27 compliance via Python helper..."
python3 "${HELPER}" --jsonl "${AUDIT_JSONL}" --cef "${VERIFY_CEF}"

rm -f "${VERIFY_CEF}"
VERIFY_CEF=""

echo ""
echo "CEF-over-TCP-syslog integration test PASSED."
echo "Verified: all ${cef_lines} KMS audit events exported as CEF,"
echo "  transported via TCP (RFC 6587 octet-counting), received and written by rsyslog."
