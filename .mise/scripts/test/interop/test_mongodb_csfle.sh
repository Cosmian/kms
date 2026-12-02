#!/usr/bin/env bash
set -euo pipefail

# MongoDB CSFLE (explicit encryption) with the Cosmian KMS as KMIP provider.
#
# A MongoDB Community container is the key vault. `pymongo[encryption]` (libmongocrypt) creates a
# data encryption key (DEK) whose key-encryption key lives in the KMS: libmongocrypt registers it
# through the KMIP socket server over mutual TLS and unwraps the DEK with it on every use. The
# test checks that:
#   - the DEK in the key vault references a KMIP unique identifier that exists in the KMS;
#   - a field encrypted with the DEK is opaque in MongoDB and decrypts back through the KMS;
#   - a KMIP client without TLS client certificate is refused by the KMS;
#   - once that key is revoked and destroyed in the KMS, a new client can no longer decrypt.
# Automatic encryption (`AutoEncryptionOpts`) needs MongoDB Enterprise or Atlas and is out of scope.
#
# Required: docker, python3 >= 3.12, openssl, the KMS server and ckms binaries (built here).
# Usage: test_mongodb_csfle.sh --variant <fips|non-fips> --link <static|dynamic>

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../../lib/common.sh"
source "${SCRIPT_DIR}/../../../lib/kms_server.sh"

VARIANT_ARG="non-fips"
LINK_ARG="static"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --variant) VARIANT_ARG="$2" && shift 2 ;;
    --link) LINK_ARG="$2" && shift 2 ;;
    *) print_error "Unknown argument: $1" ;;
  esac
done
kms_init_env "${VARIANT_ARG}" "${LINK_ARG}"

require_cmd docker "Docker is required to run the MongoDB container."
docker_ready || print_error "The Docker daemon is not reachable."
require_cmd openssl "openssl is required to issue the KMS server certificate."
PYTHON_BIN="$(pick_python312)"

REPO_ROOT="$(get_repo_root)"
CERTS_DIR="${REPO_ROOT}/test_data/certificates/client_server"
WORK_DIR="$(mktemp -d /tmp/kms-mongodb-csfle-XXXXXX)"
MONGO_CONTAINER="kms-mongodb-csfle-$$"
cleanup() {
  local rc=$?
  if [[ "${rc}" -ne 0 && -s "${KMS_LOG_FILE:-}" ]]; then tail -n 40 "${KMS_LOG_FILE}" >&2 || true; fi
  docker rm -f "${MONGO_CONTAINER}" >/dev/null 2>&1 || true
  kms_stop
  rm -rf -- "${WORK_DIR:?}"
  exit "${rc}"
}
trap cleanup EXIT

# From rule://test-configs section 3: fails when the key is absent from the fixture.
set_toml_value() { # <file> <key> <already-quoted-value>
  grep -qE "^$2 *= " "$1" || print_error "key '$2' missing in $1"
  sed -E "s|^($2 *= *).*|\1$3|" "$1" >"$1.tmp" && mv "$1.tmp" "$1"
}

print_header "MongoDB CSFLE (KMIP) integration test (${VARIANT_NAME})"

# --- Python environment: hash-pinned pymongo[encryption] -------------------------------------
# Python runs without the Nix shell's OpenSSL settings meant for the KMS (as test_pykmip.sh does).
pyenv() { env -u LD_LIBRARY_PATH -u OPENSSL_CONF -u OPENSSL_MODULES "$@"; }
pyenv "${PYTHON_BIN}" -m venv "${WORK_DIR}/venv"
pyenv "${WORK_DIR}/venv/bin/python" -m pip install --quiet --require-hashes \
  -r "${SCRIPT_DIR}/requirements-mongodb-csfle.txt"

# --- TLS material -----------------------------------------------------------------------------
# libmongocrypt verifies the KMIP server name with Python's ssl module, which ignores the
# certificate CN, and pymongo forbids disabling hostname checks for KMS TLS. The test_data server
# certificate has no SAN, so issue a short-lived one (SAN localhost/127.0.0.1) from the same test CA.
openssl req -new -newkey rsa:2048 -nodes -keyout "${WORK_DIR}/server.key" \
  -subj "/C=FR/O=AcmeTest/CN=localhost" -out "${WORK_DIR}/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"${WORK_DIR}/server.ext"
openssl x509 -req -in "${WORK_DIR}/server.csr" -CA "${CERTS_DIR}/ca/ca.crt" -CAkey "${CERTS_DIR}/ca/ca.key" \
  -set_serial 856 -days 2 -extfile "${WORK_DIR}/server.ext" -out "${WORK_DIR}/server.crt" 2>/dev/null
# pymongo wants the client certificate and its key in one PEM file.
cat "${CERTS_DIR}/owner/owner.client.acme.com.crt" "${CERTS_DIR}/owner/owner.client.acme.com.key" \
  >"${WORK_DIR}/client.pem"

# --- KMS: complete mTLS + socket server fixture, only scalar values changed -------------------
KMS_CONFIG_FILE="${WORK_DIR}/kms.toml"
KMS_LOG_FILE="${WORK_DIR}/kms.log"
KMS_PORT="$(kms_pick_free_port)"
KMIP_PORT="$(kms_pick_free_port)"
KMS_URL="https://127.0.0.1:${KMS_PORT}"
mkdir -p "${WORK_DIR}/kms-data" "${WORK_DIR}/workspace" "${WORK_DIR}/tmp"
cp "${REPO_ROOT}/test_data/configs/server/auth/cert.toml" "${KMS_CONFIG_FILE}"
set_toml_value "${KMS_CONFIG_FILE}" port "${KMS_PORT}"
set_toml_value "${KMS_CONFIG_FILE}" hostname '"127.0.0.1"'
set_toml_value "${KMS_CONFIG_FILE}" socket_server_port "${KMIP_PORT}"
set_toml_value "${KMS_CONFIG_FILE}" kms_public_url "\"https://localhost:${KMS_PORT}/google_cse\""
# Google CSE is not exercised here; its fixture bypass (disable_tokens_validation) is refused by a
# KMS built without the `insecure` feature.
set_toml_value "${KMS_CONFIG_FILE}" google_cse_enable false
set_toml_value "${KMS_CONFIG_FILE}" sqlite_path "\"${WORK_DIR}/kms-data\""
set_toml_value "${KMS_CONFIG_FILE}" root_data_path "\"${WORK_DIR}/workspace\""
set_toml_value "${KMS_CONFIG_FILE}" tmp_path "\"${WORK_DIR}/tmp\""
set_toml_value "${KMS_CONFIG_FILE}" tls_cert_file "\"${WORK_DIR}/server.crt\""
set_toml_value "${KMS_CONFIG_FILE}" tls_key_file "\"${WORK_DIR}/server.key\""
set_toml_value "${KMS_CONFIG_FILE}" clients_ca_cert_file "\"${CERTS_DIR}/ca/ca.crt\""
CKMS_CONF="${WORK_DIR}/ckms_owner.toml"
cp "${REPO_ROOT}/test_data/configs/client/cert_owner.toml" "${CKMS_CONF}"
set_toml_value "${CKMS_CONF}" server_url "\"${KMS_URL}\""
set_toml_value "${CKMS_CONF}" tls_client_pem_cert_path "\"${CERTS_DIR}/owner/owner.client.acme.com.crt\""
set_toml_value "${CKMS_CONF}" tls_client_pem_key_path "\"${CERTS_DIR}/owner/owner.client.acme.com.key\""

print_status "Building KMS server and ckms..."
kms_build_server "${FEATURES_FLAG[@]+"${FEATURES_FLAG[@]}"}"
kms_build_cli "${FEATURES_FLAG[@]+"${FEATURES_FLAG[@]}"}"
"$(get_kms_bin)" --config "${KMS_CONFIG_FILE}" >"${KMS_LOG_FILE}" 2>&1 &
KMS_PID=$!
CKMS_BIN="$(get_ckms_bin)"
run_ckms() { CKMS_CONF_PATH="${CKMS_CONF}" "${CKMS_BIN}" "$@"; }
# The readiness probe needs a client certificate: wait until ckms is answered over mTLS.
for _ in $(seq 1 120); do
  run_ckms locate >/dev/null 2>&1 && break
  kill -0 "${KMS_PID}" 2>/dev/null || print_error "the KMS server exited during startup"
  sleep 1
done
run_ckms locate >/dev/null 2>&1 || print_error "the KMS server did not answer over mTLS within 120s"

# --- MongoDB Community container (key vault and data store) -----------------------------------
MONGO_IMAGE="$(compose_image mongodb)"
print_status "Starting ${MONGO_IMAGE}..."
docker run -d --name "${MONGO_CONTAINER}" -p 127.0.0.1::27017 "${MONGO_IMAGE}" >/dev/null
MONGO_PORT="$(docker port "${MONGO_CONTAINER}" 27017/tcp | head -n 1 | sed 's/.*://')"
[[ -n "${MONGO_PORT}" ]] || print_error "could not resolve the published MongoDB port"
for _ in $(seq 1 60); do
  docker exec "${MONGO_CONTAINER}" mongosh --quiet --eval 'db.adminCommand({ping: 1}).ok' 2>/dev/null |
    grep -qx 1 && break
  sleep 1
done
docker exec "${MONGO_CONTAINER}" mongosh --quiet --eval 'db.adminCommand({ping: 1}).ok' 2>/dev/null |
  grep -qx 1 || print_error "MongoDB did not become ready within 60s"

helper() { # <setup|decrypt>
  pyenv "${WORK_DIR}/venv/bin/python" "${SCRIPT_DIR}/mongodb_csfle_helper.py" "$1" \
    --mongo-uri "mongodb://127.0.0.1:${MONGO_PORT}" \
    --kmip-endpoint "localhost:${KMIP_PORT}" \
    --ca "${CERTS_DIR}/ca/ca.crt" \
    --client-pem "${WORK_DIR}/client.pem"
}

# --- 1. DEK creation, field encryption, mTLS enforcement (asserted by the helper) --------------
print_status "Creating a DEK through KMIP and encrypting a field..."
KMIP_KEY_ID="$(helper setup | sed -n 's/^KMIP_KEY_ID=//p')"
[[ -n "${KMIP_KEY_ID}" ]] || print_error "the helper did not report the KMIP key id"

# --- 2. The key-encryption key referenced by the key vault is held by the KMS ------------------
print_status "Checking key ${KMIP_KEY_ID} in the KMS..."
ATTRIBUTES="$(run_ckms attributes get -i "${KMIP_KEY_ID}")"
grep -q '"ObjectType": "SecretData"' <<<"${ATTRIBUTES}" ||
  print_error "KMS object ${KMIP_KEY_ID} is not the SecretData key created by libmongocrypt: ${ATTRIBUTES}"
print_success "the DEK is wrapped by KMS object ${KMIP_KEY_ID}"

# --- 3. A new client decrypts through the KMS ---------------------------------------------------
[[ "$(helper decrypt)" == "123-45-6789" ]] || print_error "decryption through the KMS returned the wrong value"
print_success "a fresh client decrypts the stored field through the KMS"

# --- 4. Without the key in the KMS the data is unreadable ---------------------------------------
run_ckms secret-data revoke -s "${KMIP_KEY_ID}" "csfle test" >/dev/null
run_ckms secret-data destroy -s "${KMIP_KEY_ID}" >/dev/null
DECRYPT_RC=0
helper decrypt >/dev/null 2>&1 || DECRYPT_RC=$?
[[ "${DECRYPT_RC}" -eq 3 ]] ||
  print_error "expected the KMS to refuse the destroyed key (helper exit 3), got exit ${DECRYPT_RC}"
print_success "decryption fails once the key is destroyed in the KMS"
