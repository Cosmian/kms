#!/usr/bin/env bash
# HAProxy + Cosmian KMS PKCS#11 integration test (issue #852)
#
# Proves that HAProxy terminates TLS with a private key that exists only in the KMS:
#
#   curl --TLS--> HAProxy --OpenSSL 3--> pkcs11-provider --PKCS#11--> libcosmian_pkcs11 --KMIP Sign--> KMS
#                    \--plain HTTP--> local HTTP backend
#
#   1. A KMS (test_data fixtures) creates an RSA-2048 key pair and a self-signed server certificate.
#   2. HAProxy's `crt` file is the certificate; its `<crt>.key` sibling is a PEM block that contains
#      only a `pkcs11:` URI (pkcs11_tls_provision_key_cert). No private key is on disk.
#   3. curl completes a verified TLS handshake through HAProxy and receives the backend's response,
#      and the KMS server log shows the KMIP `Sign` operation(s) that served the handshake.
#   4. After the KMS is stopped, a new handshake fails: HAProxy cannot sign without the KMS.
#
# Constraints of the current provider stack, reflected in the HAProxy configuration below:
#   - TLS 1.2 with RSA PKCS#1 v1.5 signatures (#1584): `ssl-min-ver`/`ssl-max-ver TLSv1.2` and
#     `sigalgs RSA+SHA256` on the `bind` line.
#   - libcosmian_pkcs11 does not survive fork() (#1583): HAProxy must run as ONE process. It does
#     when started in the foreground without `-W` (master-worker) and without `-D` (daemon); the TLS
#     work is then done by the threads of that process (`nbthread`).
#
# Runs non-fips only (the PKCS#11 library is built with the non-fips feature set, like every pkcs11 leaf).
#
# Usage:
#   mise run test:pkcs11:haproxy --variant non-fips
#   WITH_HAPROXY=1 bash .mise/scripts/test/pkcs11/test_haproxy.sh --variant non-fips   (inside the nix shell)
set -euo pipefail
set -x

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
source "${SCRIPT_DIR}/../../../lib/pkcs11_tls.sh"

init_build_env "$@"
setup_test_logging

if [ "${VARIANT}" != "non-fips" ]; then
  echo "Note: HAProxy PKCS#11 tests force the non-fips variant (the PKCS#11 library is built non-fips)."
fi
VARIANT="non-fips"
# shellcheck disable=SC2034  # read by kms_build_all (.mise/lib/kms_build.sh)
FEATURES_FLAG=(--features non-fips)

echo "========================================="
echo "Running HAProxy PKCS#11 TLS integration test"
echo "========================================="

require_cmd haproxy "haproxy is required (run with WITH_HAPROXY=1 inside the nix shell)."
require_cmd curl
require_cmd openssl
require_cmd python3

kms_build_all

WORK_DIR="$(mktemp -d /tmp/kms-haproxy-pkcs11-XXXXXX)"
PKI_DIR="${WORK_DIR}/pki"
HAPROXY_DIR="${WORK_DIR}/haproxy"
HAPROXY_PID=""
BACKEND_PID=""
cleanup() {
  if [ -n "${HAPROXY_PID}" ]; then kill "${HAPROXY_PID}" 2>/dev/null || true; fi
  if [ -n "${BACKEND_PID}" ]; then kill "${BACKEND_PID}" 2>/dev/null || true; fi
  kms_stop || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT INT TERM

# ── KMS, key pair and certificate ────────────────────────────────────────────
pkcs11_tls_start_kms "${WORK_DIR}"
pkcs11_tls_provision_key_cert haproxy-tls "${PKI_DIR}"
echo "KMS private key id (PKCS#11 CKA_ID): ${PKCS11_TLS_KEY_ID}"

# No private key material is on disk: the key file is a PKCS#11 URI.
if grep -rq "PRIVATE KEY" "${PKI_DIR}"; then
  echo "ERROR: a private key was written to ${PKI_DIR}" >&2
  exit 1
fi
openssl asn1parse -in "${PKI_DIR}/haproxy-tls.key.pem" | grep -q "pkcs11:id=${PKCS11_TLS_KEY_ID};type=private"

# ── Plain-HTTP backend that HAProxy fronts ───────────────────────────────────
mkdir -p "${HAPROXY_DIR}/www"
echo "hello from the HAProxy backend, TLS key held by the KMS" >"${HAPROXY_DIR}/www/index.html"
BACKEND_PORT="$(kms_pick_free_port)"
python3 -m http.server "${BACKEND_PORT}" --bind 127.0.0.1 --directory "${HAPROXY_DIR}/www" \
  >"${HAPROXY_DIR}/backend.log" 2>&1 &
BACKEND_PID=$!
wait_for_port 127.0.0.1 "${BACKEND_PORT}" 30

# ── HAProxy, with pkcs11-provider activated for this process only ────────────
OPENSSL_CONF_FILE="${WORK_DIR}/openssl-pkcs11.cnf"
pkcs11_tls_write_openssl_conf "${OPENSSL_CONF_FILE}"

# HAProxy looks for the key of `crt <file>` in `<file>.key` when the certificate file holds none: the
# `.key` file is the pkcs11 URI block. (A single file holding the certificate and the URI block was not
# decoded on the Linux CI.)
cp "${PKI_DIR}/haproxy-tls.key.pem" "${PKI_DIR}/haproxy-tls.crt.key"

HAPROXY_PORT="$(kms_pick_free_port)"
HAPROXY_CONF_FILE="${HAPROXY_DIR}/haproxy.cfg"
cat >"${HAPROXY_CONF_FILE}" <<EOF
global
    nbthread 2
    log stdout format raw local0 info

defaults
    mode http
    log global
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend https
    bind 127.0.0.1:${HAPROXY_PORT} ssl crt ${PKI_DIR}/haproxy-tls.crt ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2 sigalgs RSA+SHA256
    default_backend app

backend app
    server s1 127.0.0.1:${BACKEND_PORT}
EOF

# HAProxy runs against its own OpenSSL 3: drop the shell's OpenSSL library/module paths (they take
# precedence over its RUNPATH) and give it only the pkcs11-provider configuration. No `-W` and no
# `-D`: a single foreground process (#1583).
PKCS11_PROVIDER_DEBUG="file:${HAPROXY_DIR}/provider.log" COSMIAN_PKCS11_LOGGING_LEVEL=warn \
  env -u LD_LIBRARY_PATH -u DYLD_LIBRARY_PATH -u LD_PRELOAD -u OPENSSL_MODULES OPENSSL_CONF="${OPENSSL_CONF_FILE}" \
  haproxy -f "${HAPROXY_CONF_FILE}" >"${HAPROXY_DIR}/haproxy.log" 2>&1 &
HAPROXY_PID=$!
wait_for_port 127.0.0.1 "${HAPROXY_PORT}" 30 || {
  cat "${HAPROXY_DIR}/haproxy.log" >&2 || true
  grep -v "ctx_status" "${HAPROXY_DIR}/provider.log" | tail -n 80 >&2 || true
  exit 1
}

# One process: a forked HAProxy worker would hang in libcosmian_pkcs11 (#1583).
if [ -n "$(pgrep -P "${HAPROXY_PID}" || true)" ]; then
  echo "ERROR: HAProxy forked a child process; libcosmian_pkcs11 requires a single process (#1583)" >&2
  exit 1
fi

# ── TLS handshake served by the KMS ──────────────────────────────────────────
sign_ops() { { grep -c '\[Sign\]' "${KMS_LOG_FILE}" || true; }; }
signs_before="$(sign_ops)"

response="$(curl --silent --show-error --max-time 30 --cacert "${PKI_DIR}/haproxy-tls.crt" \
  "https://localhost:${HAPROXY_PORT}/")"
echo "HAProxy answered: ${response}"
[ "${response}" = "hello from the HAProxy backend, TLS key held by the KMS" ]

signs_after="$(sign_ops)"
if [ "${signs_after}" -le "${signs_before}" ]; then
  echo "ERROR: no KMIP Sign operation reached the KMS during the TLS handshake" >&2
  exit 1
fi
echo "OK: verified TLS handshake; the KMS served $((signs_after - signs_before)) KMIP Sign operation(s)."

# ── Negative control: without the KMS, HAProxy cannot complete a handshake ───
kms_stop
if curl --silent --max-time 30 --cacert "${PKI_DIR}/haproxy-tls.crt" "https://localhost:${HAPROXY_PORT}/" >/dev/null 2>&1; then
  echo "ERROR: HAProxy completed a TLS handshake with the KMS stopped" >&2
  exit 1
fi
echo "OK: with the KMS stopped, the TLS handshake fails."

echo "========================================="
echo "HAProxy PKCS#11 TLS integration test passed!"
echo "========================================="
