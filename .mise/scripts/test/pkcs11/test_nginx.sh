#!/usr/bin/env bash
# Nginx + Cosmian KMS PKCS#11 integration test (issue #851)
#
# Proves that nginx terminates TLS with a private key that exists only in the KMS:
#
#   curl --TLS--> nginx --OpenSSL 3--> pkcs11-provider --PKCS#11--> libcosmian_pkcs11 --KMIP Sign--> KMS
#
#   1. A KMS (test_data fixtures) creates an RSA-2048 key pair and a self-signed server certificate.
#   2. nginx is configured with the certificate file and, as `ssl_certificate_key`, a PEM file that
#      contains only a `pkcs11:` URI (pkcs11_tls_provision_key_cert). No private key is on disk.
#   3. curl completes a verified TLS handshake and receives nginx's response, and the KMS server log
#      shows the KMIP `Sign` operation(s) that served the handshake.
#   4. After the KMS is stopped, a new handshake fails: nginx cannot sign without the KMS.
#
# Constraints of the current provider stack, reflected in the nginx configuration below:
#   - TLS 1.2 with RSA PKCS#1 v1.5 signatures. libcosmian_pkcs11 advertises CKM_RSA_PKCS_PSS but not
#     CKM_SHA256_RSA_PKCS_PSS, and pkcs11-provider 0.5 fails its PSS fallback, so the TLS 1.3 (RSA-PSS
#     only) handshake does not complete.
#   - `master_process off`: libcosmian_pkcs11 owns a Tokio runtime and a KMS client created before
#     nginx forks its workers; in a forked worker they no longer run and the first PKCS#11 call hangs.
#
# Runs non-fips only (the PKCS#11 library is built with the non-fips feature set, like every pkcs11 leaf).
#
# Usage:
#   mise run test:pkcs11:nginx --variant non-fips
#   WITH_NGINX=1 bash .mise/scripts/test/pkcs11/test_nginx.sh --variant non-fips   (inside the nix shell)
set -euo pipefail
set -x

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
source "${SCRIPT_DIR}/../../../lib/pkcs11_tls.sh"

init_build_env "$@"
setup_test_logging

if [ "${VARIANT}" != "non-fips" ]; then
  echo "Note: nginx PKCS#11 tests force the non-fips variant (the PKCS#11 library is built non-fips)."
fi
VARIANT="non-fips"
# shellcheck disable=SC2034  # read by kms_build_all (.mise/lib/kms_build.sh)
FEATURES_FLAG=(--features non-fips)

echo "========================================="
echo "Running nginx PKCS#11 TLS integration test"
echo "========================================="

require_cmd nginx "nginx is required (run with WITH_NGINX=1 inside the nix shell)."
require_cmd curl
require_cmd openssl
require_cmd python3

kms_build_all

WORK_DIR="$(mktemp -d /tmp/kms-nginx-pkcs11-XXXXXX)"
PKI_DIR="${WORK_DIR}/pki"
NGINX_PID=""
cleanup() {
  if [ -n "${NGINX_PID}" ]; then kill "${NGINX_PID}" 2>/dev/null || true; fi
  kms_stop || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT INT TERM

# ── KMS, key pair and certificate ────────────────────────────────────────────
pkcs11_tls_start_kms "${WORK_DIR}"
pkcs11_tls_provision_key_cert nginx-tls "${PKI_DIR}"
echo "KMS private key id (PKCS#11 CKA_ID): ${PKCS11_TLS_KEY_ID}"

# No private key material is on disk: the key file is a PKCS#11 URI.
if grep -rq "PRIVATE KEY" "${PKI_DIR}"; then
  echo "ERROR: a private key was written to ${PKI_DIR}" >&2
  exit 1
fi
openssl asn1parse -in "${PKI_DIR}/nginx-tls.key.pem" | grep -q "pkcs11:id=${PKCS11_TLS_KEY_ID};type=private"

# ── nginx, with pkcs11-provider activated for this process only ──────────────
OPENSSL_CONF_FILE="${WORK_DIR}/openssl-pkcs11.cnf"
pkcs11_tls_write_openssl_conf "${OPENSSL_CONF_FILE}"

NGINX_PORT="$(kms_pick_free_port)"
NGINX_PREFIX="${WORK_DIR}/nginx"
NGINX_CONF_FILE="${NGINX_PREFIX}/nginx-tls.cfg"
mkdir -p "${NGINX_PREFIX}"
cat >"${NGINX_CONF_FILE}" <<EOF
daemon off;
master_process off;
pid ${NGINX_PREFIX}/nginx.pid;
error_log ${NGINX_PREFIX}/error.log warn;
events {}
http {
  access_log off;
  client_body_temp_path ${NGINX_PREFIX}/body;
  proxy_temp_path ${NGINX_PREFIX}/proxy;
  fastcgi_temp_path ${NGINX_PREFIX}/fastcgi;
  uwsgi_temp_path ${NGINX_PREFIX}/uwsgi;
  scgi_temp_path ${NGINX_PREFIX}/scgi;
  server {
    listen 127.0.0.1:${NGINX_PORT} ssl;
    ssl_certificate ${PKI_DIR}/nginx-tls.crt;
    ssl_certificate_key ${PKI_DIR}/nginx-tls.key.pem;
    ssl_protocols TLSv1.2;
    ssl_conf_command SignatureAlgorithms RSA+SHA256;
    location / { return 200 "hello from nginx, TLS key held by the KMS\n"; }
  }
}
EOF

# nginx runs against its own OpenSSL 3: drop the shell's OpenSSL library/module paths (they take
# precedence over its RUNPATH) and give it only the pkcs11-provider configuration.
PKCS11_PROVIDER_DEBUG="file:${NGINX_PREFIX}/provider.log" COSMIAN_PKCS11_LOGGING_LEVEL=warn \
  env -u LD_LIBRARY_PATH -u DYLD_LIBRARY_PATH -u LD_PRELOAD -u OPENSSL_MODULES OPENSSL_CONF="${OPENSSL_CONF_FILE}" \
  nginx -p "${NGINX_PREFIX}" -c "${NGINX_CONF_FILE}" -e "${NGINX_PREFIX}/error.log" \
  >"${NGINX_PREFIX}/stdout.log" 2>&1 &
NGINX_PID=$!
wait_for_port 127.0.0.1 "${NGINX_PORT}" 30 || {
  cat "${NGINX_PREFIX}/stdout.log" "${NGINX_PREFIX}/error.log" >&2 || true
  grep -v "decoder.c\|store.c\|ctx_status" "${NGINX_PREFIX}/provider.log" | head -n 40 >&2 || true
  exit 1
}

# ── TLS handshake served by the KMS ──────────────────────────────────────────
sign_ops() { { grep -c '\[Sign\]' "${KMS_LOG_FILE}" || true; }; }
signs_before="$(sign_ops)"

response="$(curl --silent --show-error --max-time 30 --cacert "${PKI_DIR}/nginx-tls.crt" \
  "https://localhost:${NGINX_PORT}/")"
echo "nginx answered: ${response}"
[ "${response}" = "hello from nginx, TLS key held by the KMS" ]

signs_after="$(sign_ops)"
if [ "${signs_after}" -le "${signs_before}" ]; then
  echo "ERROR: no KMIP Sign operation reached the KMS during the TLS handshake" >&2
  exit 1
fi
echo "OK: verified TLS handshake; the KMS served $((signs_after - signs_before)) KMIP Sign operation(s)."

# ── Negative control: without the KMS, nginx cannot complete a handshake ─────
kms_stop
if curl --silent --max-time 30 --cacert "${PKI_DIR}/nginx-tls.crt" "https://localhost:${NGINX_PORT}/" >/dev/null 2>&1; then
  echo "ERROR: nginx completed a TLS handshake with the KMS stopped" >&2
  exit 1
fi
echo "OK: with the KMS stopped, the TLS handshake fails."

echo "========================================="
echo "nginx PKCS#11 TLS integration test passed!"
echo "========================================="
