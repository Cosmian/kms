#!/usr/bin/env bash
set -euo pipefail

# Monitoring stack integration test.
#
# Proves metrics OTLP export + monitoring stack (VictoriaMetrics + Grafana):
#
#   KMS --otlp → OTel collector → Prometheus endpoint → VictoriaMetrics
#   Grafana → VictoriaMetrics (health check)
#
# Test flow:
#   1. Start OTel collector (Docker, gRPC 4317, Prometheus scrape 8889)
#   2. Start VictoriaMetrics (Docker, receives OTel collector Prometheus remote_write)
#   3. Start Grafana (Docker, health check only)
#   4. Build KMS + ckms
#   5. Start KMS with --otlp pointing to OTel collector
#   6. Exercise 3+ KMIP operations to generate metrics
#   7. Wait up to 60s for OTel collector to receive KMS metrics
#   8. GUARD: required metrics in OTel collector Prometheus scrape endpoint
#   9. GUARD: VictoriaMetrics has kms_server_uptime_seconds_total and kms_database_operations_total
#  10. GUARD: Grafana /api/health returns HTTP 200 + database:ok
#  11. Print evidence
#
# Usage:
#   bash .mise/scripts/test/obs/test_monitoring.sh [--variant fips|non-fips]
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

REPO_ROOT="$(get_repo_root "${SCRIPT_DIR}")"
COMPOSE_FILE="${REPO_ROOT}/docker-compose.yml"
MON_PROJECT="kms-monitoring-$$"
COLLECTOR_CONFIG_FILE=""
MON_STARTED=false

mon_compose() {
  COMPOSE_PROJECT_NAME="${MON_PROJECT}" \
    OTEL_MON_CONFIG_FILE="${COLLECTOR_CONFIG_FILE:-./monitoring/ci-otel-collector-config.yaml}" \
    OTEL_GRPC_PORT_SPEC="127.0.0.1::4317" \
    OTEL_HTTP_PORT_SPEC="127.0.0.1::4318" \
    OTEL_METRICS_PORT_SPEC="127.0.0.1::8889" \
    docker compose -f "${COMPOSE_FILE}" --profile monitoring-test "$@"
}

cleanup() {
  local rc=$?
  kms_stop
  if [ "${MON_STARTED}" = true ]; then
    if [ "${rc}" -ne 0 ]; then
      echo "--- Monitoring stack logs ---" >&2
      mon_compose logs --tail=30 >&2 || true
    fi
    mon_compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  [ -n "${COLLECTOR_CONFIG_FILE:-}" ] && { rm -f -- "${COLLECTOR_CONFIG_FILE}" || true; }
  exit "${rc}"
}
trap cleanup EXIT INT TERM

echo "==========================================="
echo "Monitoring stack integration test"
echo "Proves: OTel collector + VictoriaMetrics + Grafana"
echo "==========================================="

# ── Prerequisites ─────────────────────────────────────────────────────────────

require_cmd docker "Docker is required for OTel collector, VictoriaMetrics, and Grafana."
require_cmd curl "curl is required for querying VictoriaMetrics, Prometheus, and Grafana."
require_cmd python3 "python3 is required for JSON parsing."

if ! docker info &>/dev/null 2>&1; then
  echo "ERROR: Docker daemon is not running." >&2
  exit 1
fi

# ── Start monitoring stack via docker compose ────────────────────────────────

# Generate the OTel collector config dynamically.
# The collector:
#   - receives KMS metrics via gRPC (port 4317, published to an ephemeral host port)
#   - forwards metrics to VictoriaMetrics over Compose service-name DNS
#   - exposes a Prometheus scrape endpoint on an ephemeral host port for assertions
COLLECTOR_CONFIG_FILE="$(mktemp /tmp/otel-collector-XXXXXXXX)"
cat >"${COLLECTOR_CONFIG_FILE}" <<'EOF'
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: "0.0.0.0:4317"
      http:
        endpoint: "0.0.0.0:4318"

processors:
  batch:
    timeout: 5s

exporters:
  prometheusremotewrite:
    endpoint: "http://victoria-metrics:8428/api/v1/write"
    tls:
      insecure: true
  # Also expose a Prometheus scrape endpoint on the host for debugging
  prometheus:
    endpoint: "0.0.0.0:8889"
    send_timestamps: true
    metric_expiration: 5m
service:
  telemetry:
    logs:
      level: warn
    metrics:
      level: none
  pipelines:
    metrics:
      receivers: [otlp]
      processors: [batch]
      exporters: [prometheusremotewrite, prometheus]
EOF
chmod 644 "${COLLECTOR_CONFIG_FILE}"

echo "==> Starting monitoring stack via docker compose (--profile monitoring-test)..."
MON_STARTED=true
mon_compose up -d --wait otel-collector victoria-metrics grafana

OTEL_GRPC_PORT="$(mon_compose port otel-collector 4317 | head -n1 | sed 's/.*://')"
OTEL_PROM_PORT="$(mon_compose port otel-collector 8889 | head -n1 | sed 's/.*://')"
VM_PORT="$(mon_compose port victoria-metrics 8428 | head -n1 | sed 's/.*://')"
GRAFANA_PORT="$(mon_compose port grafana 3000 | head -n1 | sed 's/.*://')"
for p in "${OTEL_GRPC_PORT}" "${OTEL_PROM_PORT}" "${VM_PORT}" "${GRAFANA_PORT}"; do
  [ -n "${p}" ] || print_error "Could not resolve published port for monitoring-test stack"
done
echo "==> Assigned ports: OTel gRPC=${OTEL_GRPC_PORT}, OTel Prom=${OTEL_PROM_PORT}, VM=${VM_PORT}, Grafana=${GRAFANA_PORT}"
# ── Build KMS ─────────────────────────────────────────────────────────────────

echo "==> Building KMS server + ckms CLI..."
# kms_build_all consumes variant from init_build_env; script flags must not be passed to Cargo
# shellcheck disable=SC2119
kms_build_all
kms_bin=$(get_kms_bin)

# ── Start KMS with --otlp ─────────────────────────────────────────────────────

KMS_PORT="$(kms_pick_free_port)"

echo "==> Starting KMS on port ${KMS_PORT} with --otlp grpc://127.0.0.1:${OTEL_GRPC_PORT}..."
kms_write_config "${KMS_PORT}" "$(mktemp -d /tmp/kms-mon-test-XXXXXX)"

# Add OTLP metrics export to the existing [logging] section (avoid duplicate section)
python3 -c "
import sys
config = open('${KMS_CONFIG_FILE}').read()
# Insert otlp keys after [logging] section header
config = config.replace('[logging]\n', '[logging]\notlp = \"http://127.0.0.1:${OTEL_GRPC_PORT}\"\notlp_allow_insecure = true\n', 1)
open('${KMS_CONFIG_FILE}', 'w').write(config)
"

kms_start_from_bin "${kms_bin}"
kms_write_ckms_conf "${KMS_URL}" >/dev/null

# ── Exercise KMIP operations to generate metrics ─────────────────────────────

echo "==> Exercising KMIP operations to generate metrics..."

CREATE_OUT=$(ckms_json sym keys create --algorithm aes --number-of-bits 256)
SYM_UID=$(echo "${CREATE_OUT}" | extract_uid)
echo "    Created AES-256 key: ${SYM_UID}"

TMPDIR_DATA="$(mktemp -d /tmp/mon-test-XXXXXX)"
echo "Hello, monitoring test!" >"${TMPDIR_DATA}/plaintext.txt"
ckms_run sym encrypt "${TMPDIR_DATA}/plaintext.txt" --key-id "${SYM_UID}" --output-file "${TMPDIR_DATA}/encrypted.bin"
echo "    Encrypted."
ckms_run sym keys revoke "test cleanup" --key-id "${SYM_UID}"
ckms_run sym keys destroy --key-id "${SYM_UID}"
echo "    Destroyed."
rm -rf -- "${TMPDIR_DATA:?}"

echo "==> Waiting up to 60s for KMS metrics to arrive at OTel collector Prometheus endpoint..."
echo "    Proof pipeline: KMS --gRPC-> OTel collector --Prometheus--> (debug endpoint)"

# ── GUARD 1: KMS metrics present on OTel collector Prometheus endpoint ────────
# The Prometheus scrape endpoint on the collector is the authoritative proof that
# KMS is successfully sending metrics to the OTel collector via gRPC.

found_metrics=false
metric_count=0
for i in $(seq 1 12); do
  metric_count=$(
    curl -sf "http://127.0.0.1:${OTEL_PROM_PORT}/metrics" 2>/dev/null |
      grep -c "^kms_" 2>/dev/null
    true
  )
  if [ "${metric_count}" -gt 0 ]; then
    found_metrics=true
    echo "    Found ${metric_count} KMS metric lines on OTel Prometheus endpoint (after $((i * 5))s)"
    break
  fi
  echo "    Attempt ${i}/12: KMS metrics not yet on OTel Prometheus endpoint..."
  sleep 5
done

if [ "${found_metrics}" = false ]; then
  echo "ERROR: KMS metrics not found on OTel collector Prometheus endpoint after 60s." >&2
  echo "       KMS is not exporting metrics to the OTel collector." >&2
  echo "       Check: --otlp grpc://127.0.0.1:${OTEL_GRPC_PORT} in KMS config." >&2
  echo "OTel collector logs (last 20 lines):" >&2
  mon_compose logs --tail=20 otel-collector >&2 || echo "(no logs)" >&2
  exit 1
fi
echo "GUARD OK: ${metric_count} KMS metric lines on OTel collector Prometheus endpoint."

# ── GUARD 2: Required metric names present ────────────────────────────────────

required_metrics=(
  "kms_active_connections"
  "kms_active_users"
  "kms_database_operations_total"
  "kms_server_uptime_seconds_total"
)
prom_output=$(curl -sf "http://127.0.0.1:${OTEL_PROM_PORT}/metrics" 2>/dev/null || echo "")
for m in "${required_metrics[@]}"; do
  # Here-string, not a pipe: `grep -q` exits at the first match and, under pipefail, the SIGPIPE
  # of `echo` on a large scrape reported a present metric as missing.
  if grep -q "^${m}" <<<"${prom_output}"; then
    echo "    Found metric: ${m}"
  else
    echo "ERROR: Required metric '${m}' not found on OTel Prometheus endpoint." >&2
    echo "       Available KMS metrics:" >&2
    echo "${prom_output}" | grep "^kms_" | head -10 >&2
    exit 1
  fi
done
echo "GUARD OK: all required KMS metric names present."

# ── GUARD 3: VictoriaMetrics has KMS metrics ─────────────────────────────────

echo "==> Waiting up to 60s for VictoriaMetrics to ingest KMS metrics via remote_write..."
found_vm_metrics=false
vm_uptime_count=0
vm_db_count=0

for i in $(seq 1 12); do
  vm_uptime_count=$(curl -sf "http://127.0.0.1:${VM_PORT}/api/v1/query?query=kms_server_uptime_seconds_total" 2>/dev/null | grep -c '"kms_server_uptime_seconds_total"' || true)
  vm_db_count=$(curl -sf "http://127.0.0.1:${VM_PORT}/api/v1/query?query=kms_database_operations_total" 2>/dev/null | grep -c '"kms_database_operations_total"' || true)
  if [ "${vm_uptime_count}" -gt 0 ] && [ "${vm_db_count}" -gt 0 ]; then
    found_vm_metrics=true
    echo "    Found KMS metrics in VictoriaMetrics after $((i * 5))s (uptime: ${vm_uptime_count}, db: ${vm_db_count})"
    break
  fi
  echo "    Attempt ${i}/12: metrics not yet queryable in VictoriaMetrics..."
  sleep 5
done

if [ "${found_vm_metrics}" = false ]; then
  echo "ERROR: KMS metrics not queryable in VictoriaMetrics after 60s." >&2
  echo "       uptime_count=${vm_uptime_count}, db_count=${vm_db_count}" >&2
  exit 1
fi
echo "GUARD OK: KMS metrics queryable in VictoriaMetrics (uptime: ${vm_uptime_count}, db: ${vm_db_count})."

# ── GUARD 4: Grafana health check ────────────────────────────────────────────

echo "==> Checking Grafana health..."
grafana_health=$(curl -sf "http://127.0.0.1:${GRAFANA_PORT}/api/health" 2>/dev/null || echo '{}')
grafana_db=$(echo "${grafana_health}" | python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d.get('database','?'))" 2>/dev/null || echo "error")
echo "    Grafana health database: ${grafana_db}."

if [ "${grafana_db}" != "ok" ]; then
  echo "ERROR: Grafana health check failed: database=${grafana_db}" >&2
  echo "       Response: ${grafana_health}" >&2
  exit 1
fi
echo "GUARD OK: Grafana /api/health returns database=ok."

# ── Print evidence ────────────────────────────────────────────────────────────

echo ""
echo "==> Evidence — KMS metrics on OTel collector Prometheus endpoint:"
echo "${prom_output}" | grep "^# HELP kms_" | sed 's/# HELP /  /' | head -10
echo "  Grafana health: database=${grafana_db}"

echo ""
echo "Monitoring stack integration test PASSED."
echo "Evidence: KMS metrics flowing to OTel collector (${metric_count} lines), Grafana healthy."
echo "Proves metrics OTLP export + monitoring stack (OTel collector + VictoriaMetrics + Grafana)."
