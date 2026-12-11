#!/usr/bin/env bash
# stunnel + Cosmian KMS PKCS#11 integration test (issue #850)
#
# Proves that stunnel terminates TLS with a private key that exists only in the KMS:
#
#   curl --TLS--> stunnel --OpenSSL 3--> pkcs11-provider --PKCS#11--> libcosmian_pkcs11 --KMIP Sign--> KMS
#                    \--plain TCP--> local HTTP backend
#
#   1. A KMS (test_data fixtures) creates an RSA-2048 key pair and a self-signed server certificate.
#   2. stunnel is configured with the certificate file and, as `key`, a PEM file that contains only a
#      `pkcs11:` URI (pkcs11_tls_provision_key_cert). No private key is on disk.
#   3. curl completes a verified TLS handshake through stunnel and receives the backend's response,
#      and the KMS server log shows the KMIP `Sign` operation(s) that served the handshake.
#   4. After the KMS is stopped, a new handshake fails: stunnel cannot sign without the KMS.
#
# Constraints of the current provider stack, reflected in the stunnel configuration below:
#   - TLS 1.2 with RSA PKCS#1 v1.5 signatures (#1584): `sslVersion = TLSv1.2`, and
#     `SignatureAlgorithms = RSA+SHA256` in the OpenSSL configuration (stunnel 5.73 has no `sigalgs`
#     option; OpenSSL applies the `system_default` ssl_conf section to every SSL_CTX).
#   - libcosmian_pkcs11 does not survive fork() (#1583): stunnel must serve every connection from a
#     thread of one process. A stunnel built with the pthread model (the default on Linux and in
#     nixpkgs) does; the script refuses a fork-model build. `foreground = yes` keeps stunnel from
#     daemonizing (a fork).
#
# Runs non-fips only (the PKCS#11 library is built with the non-fips feature set, like every pkcs11 leaf).
#
# Usage:
#   mise run test:pkcs11:stunnel --variant non-fips
#   WITH_STUNNEL=1 bash .mise/scripts/test/pkcs11/test_stunnel.sh --variant non-fips   (inside the nix shell)
set -euo pipefail
set -x

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
source "${SCRIPT_DIR}/../../../lib/pkcs11_tls.sh"

init_build_env "$@"
setup_test_logging

if [ "${VARIANT}" != "non-fips" ]; then
  echo "Note: stunnel PKCS#11 tests force the non-fips variant (the PKCS#11 library is built non-fips)."
fi
VARIANT="non-fips"
# shellcheck disable=SC2034  # read by kms_build_all (.mise/lib/kms_build.sh)
FEATURES_FLAG=(--features non-fips)

echo "========================================="
echo "Running stunnel PKCS#11 TLS integration test"
echo "========================================="

require_cmd stunnel "stunnel is required (run with WITH_STUNNEL=1 inside the nix shell)."
require_cmd curl
require_cmd openssl
require_cmd python3

# A fork-model stunnel would hang in libcosmian_pkcs11 (#1583): fail early with the reason.
if stunnel -version 2>&1 | grep -qi "FORK"; then
  echo "ERROR: this stunnel is built with the fork threading model; a pthread build is required (#1583)" >&2
  exit 1
fi

kms_build_all

WORK_DIR="$(mktemp -d /tmp/kms-stunnel-pkcs11-XXXXXX)"
PKI_DIR="${WORK_DIR}/pki"
STUNNEL_DIR="${WORK_DIR}/stunnel"
STUNNEL_PID=""
BACKEND_PID=""
cleanup() {
  if [ -n "${STUNNEL_PID}" ]; then kill "${STUNNEL_PID}" 2>/dev/null || true; fi
  if [ -n "${BACKEND_PID}" ]; then kill "${BACKEND_PID}" 2>/dev/null || true; fi
  kms_stop || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT INT TERM

# ── KMS, key pair and certificate ────────────────────────────────────────────
pkcs11_tls_start_kms "${WORK_DIR}"
pkcs11_tls_provision_key_cert stunnel-tls "${PKI_DIR}"
echo "KMS private key id (PKCS#11 CKA_ID): ${PKCS11_TLS_KEY_ID}"

# No private key material is on disk: the key file is a PKCS#11 URI.
if grep -rq "PRIVATE KEY" "${PKI_DIR}"; then
  echo "ERROR: a private key was written to ${PKI_DIR}" >&2
  exit 1
fi
openssl asn1parse -in "${PKI_DIR}/stunnel-tls.key.pem" | grep -q "pkcs11:id=${PKCS11_TLS_KEY_ID};type=private"

# ── Plain-HTTP backend that stunnel protects ─────────────────────────────────
mkdir -p "${STUNNEL_DIR}/www"
echo "hello from the stunnel backend, TLS key held by the KMS" >"${STUNNEL_DIR}/www/index.html"
BACKEND_PORT="$(kms_pick_free_port)"
python3 -m http.server "${BACKEND_PORT}" --bind 127.0.0.1 --directory "${STUNNEL_DIR}/www" \
  >"${STUNNEL_DIR}/backend.log" 2>&1 &
BACKEND_PID=$!
wait_for_port 127.0.0.1 "${BACKEND_PORT}" 30

# ── stunnel, with pkcs11-provider activated for this process only ────────────
OPENSSL_CONF_FILE="${WORK_DIR}/openssl-pkcs11.cnf"
pkcs11_tls_write_openssl_conf "${OPENSSL_CONF_FILE}"
awk '{print} /^providers = provider_sect$/ {print "ssl_conf = ssl_sect"}' "${OPENSSL_CONF_FILE}" >"${OPENSSL_CONF_FILE}.tmp"
mv "${OPENSSL_CONF_FILE}.tmp" "${OPENSSL_CONF_FILE}"
printf '\n[ssl_sect]\nsystem_default = system_default_sect\n\n[system_default_sect]\nSignatureAlgorithms = RSA+SHA256\n' >>"${OPENSSL_CONF_FILE}"

# Print a core's stack trace when GDB is available.
print_stunnel_core_backtrace() {
  local core_file="$1"
  echo "--- stunnel core backtrace: ${core_file}" >&2
  if command -v gdb >/dev/null 2>&1; then
    gdb --batch --quiet \
      --ex "set pagination off" \
      --ex "thread apply all bt 20" \
      "${STUNNEL_BIN}" "${core_file}" >&2 || echo "gdb could not read the core dump" >&2
  else
    echo "gdb is unavailable; core dump: ${core_file}" >&2
  fi
}

# Print recent logs when stunnel fails or exits unexpectedly.
dump_stunnel_diagnostics() {
  cat "${STUNNEL_DIR}/stdout.log" "${STUNNEL_DIR}/stunnel.log" >&2 || true
  echo "--- pkcs11-provider log (tail)" >&2
  grep -v "decoder.c\|store.c\|ctx_status" "${STUNNEL_DIR}/provider.log" | tail -n 80 >&2 || true
  echo "--- libcosmian_pkcs11 log (tail)" >&2
  tail -n 80 "${STUNNEL_DIR}/cosmian-pkcs11.log" >&2 || true
  local core_file
  local found_core=false
  for core_file in "${STUNNEL_DIR}"/core "${STUNNEL_DIR}"/core.*; do
    [ -f "${core_file}" ] || continue
    found_core=true
    print_stunnel_core_backtrace "${core_file}"
  done
  if [ "${found_core}" = false ] && [ -n "${STUNNEL_PID}" ] && command -v coredumpctl >/dev/null 2>&1; then
    core_file="${STUNNEL_DIR}/stunnel.core"
    if coredumpctl dump --output="${core_file}" "${STUNNEL_PID}" >&2 && [ -s "${core_file}" ]; then
      found_core=true
      print_stunnel_core_backtrace "${core_file}"
    else
      rm -f -- "${core_file}"
      echo "coredumpctl could not retrieve a core for stunnel PID ${STUNNEL_PID}" >&2
    fi
  fi
  if [ "${found_core}" = false ] && [ -r /proc/sys/kernel/core_pattern ]; then
    echo "No core file found in ${STUNNEL_DIR}; kernel core_pattern: $(cat /proc/sys/kernel/core_pattern)" >&2
  fi
}

STUNNEL_PORT="$(kms_pick_free_port)"
STUNNEL_CONF_FILE="${STUNNEL_DIR}/stunnel.conf"
STUNNEL_BIN="$(command -v stunnel)"
cat >"${STUNNEL_CONF_FILE}" <<EOF
foreground = yes
stack = 1048576
pid =
output = ${STUNNEL_DIR}/stunnel.log
debug = info

[https]
accept = 127.0.0.1:${STUNNEL_PORT}
connect = 127.0.0.1:${BACKEND_PORT}
cert = ${PKI_DIR}/stunnel-tls.crt
key = ${PKI_DIR}/stunnel-tls.key.pem
sslVersion = TLSv1.2
EOF

# stunnel runs against its own OpenSSL 3: drop the shell's OpenSSL library/module paths (they take
# precedence over its RUNPATH) and give it only the pkcs11-provider configuration.
if ! ulimit -c unlimited 2>/dev/null; then
  echo "WARNING: unable to enable core dumps; stunnel backtrace may be unavailable" >&2
fi
(
  cd "${STUNNEL_DIR}"
  exec env -u LD_LIBRARY_PATH -u DYLD_LIBRARY_PATH -u LD_PRELOAD -u OPENSSL_MODULES \
    PKCS11_PROVIDER_DEBUG="file:${STUNNEL_DIR}/provider.log,level=5" \
    COSMIAN_PKCS11_LOGGING_FOLDER="${STUNNEL_DIR}" COSMIAN_PKCS11_LOGGING_LEVEL=debug \
    OPENSSL_CONF="${OPENSSL_CONF_FILE}" \
    "${STUNNEL_BIN}" "${STUNNEL_CONF_FILE}"
) >"${STUNNEL_DIR}/stdout.log" 2>&1 &
STUNNEL_PID=$!
wait_for_port 127.0.0.1 "${STUNNEL_PORT}" 30 || {
  dump_stunnel_diagnostics
  exit 1
}

# ── TLS handshake served by the KMS ──────────────────────────────────────────
sign_ops() { { grep -c '\[Sign\]' "${KMS_LOG_FILE}" || true; }; }
signs_before="$(sign_ops)"

response="$(curl --silent --show-error --max-time 30 --cacert "${PKI_DIR}/stunnel-tls.crt" \
  "https://localhost:${STUNNEL_PORT}/")"
echo "stunnel answered: ${response}"
[ "${response}" = "hello from the stunnel backend, TLS key held by the KMS" ]

signs_after="$(sign_ops)"
if [ "${signs_after}" -le "${signs_before}" ]; then
  echo "ERROR: no KMIP Sign operation reached the KMS during the TLS handshake" >&2
  exit 1
fi
echo "OK: verified TLS handshake; the KMS served $((signs_after - signs_before)) KMIP Sign operation(s)."

# ── Negative control: without the KMS, stunnel cannot complete a handshake ───
kms_stop
if curl --silent --max-time 30 --cacert "${PKI_DIR}/stunnel-tls.crt" "https://localhost:${STUNNEL_PORT}/" >/dev/null 2>&1; then
  echo "ERROR: stunnel completed a TLS handshake with the KMS stopped" >&2
  exit 1
fi
stunnel_state="$(ps -o stat= -p "${STUNNEL_PID}" 2>/dev/null || true)"
if [ -z "${stunnel_state}" ] || [[ "${stunnel_state}" == *Z* ]]; then
  echo "ERROR: stunnel terminated while handling the failed handshake with the KMS stopped" >&2
  dump_stunnel_diagnostics
  exit 1
fi
echo "OK: with the KMS stopped, the TLS handshake fails."

echo "========================================="
echo "stunnel PKCS#11 TLS integration test passed!"
echo "========================================="
