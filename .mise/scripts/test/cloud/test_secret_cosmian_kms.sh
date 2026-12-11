#!/usr/bin/env bash
set -euo pipefail
set -x

# Secret backend integration test — Cosmian KMS
#
# Starts a local Cosmian KMS server (no auth, SQLite), imports a SecretData
# object with a known value via the KMIP HTTP API, runs the Rust #[ignore]
# integration test, then cleans up.
#
# No external credentials required; the server runs on localhost.
# Required tools: cargo, python3

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
# shellcheck source=.mise/lib/kms_server.sh
source "${SCRIPT_DIR}/../../../lib/kms_server.sh"
# shellcheck source=.mise/lib/test_slots.sh
source "${SCRIPT_DIR}/../../../lib/test_slots.sh"

init_build_env "$@"
setup_test_logging

require_cmd cargo "Cargo is required."
require_cmd python3 "python3 is required for JSON parsing."

echo "========================================="
echo "Running secret backend test: Cosmian KMS"
echo "Variant: ${VARIANT_NAME}"
echo "========================================="

KMS_HOST="127.0.0.1"
KMS_PORT=$(kms_pick_free_port)
KMS_URL="http://${KMS_HOST}:${KMS_PORT}"
SQLITE_PATH="$(mktemp -d -t kms-secret-test-XXXXXX)"
KMS_CONF_PATH="$(mktemp -t kms-secret-test-conf-XXXXXX.toml)"
KMS_PID=""

# The secret value we will store and expect back
SECRET_VALUE="ci-secret-value"
# UTF-8 hex encoding of SECRET_VALUE
SECRET_HEX="63692d7365637265742d76616c7565"
# Length in bits (15 bytes * 8)
SECRET_BITS=120

cleanup() {
  if [ -n "${KMS_PID:-}" ]; then
    echo "Stopping KMS server (PID ${KMS_PID})..."
    kill "${KMS_PID}" 2>/dev/null || true
    wait "${KMS_PID}" 2>/dev/null || true
  fi
  rm -rf "${SQLITE_PATH}" "${KMS_CONF_PATH}"
}
trap cleanup EXIT

# ── Write KMS config ─────────────────────────────────────────────────────────
# Complete fixture (rule 4.20); only scalar values of existing keys vary.
REPO_ROOT=$(get_repo_root "${SCRIPT_DIR}")
set_toml_value() { # <file> <key> <already-quoted-value>
  grep -qE "^$2 *= " "$1" || {
    echo "ERROR: key '$2' missing in $1" >&2
    return 1
  }
  sed -E "s|^($2 *= *).*|\1$3|" "$1" >"$1.tmp" && mv "$1.tmp" "$1"
}
cp "${REPO_ROOT}/test_data/configs/server/auth/none.toml" "${KMS_CONF_PATH}"
set_toml_value "${KMS_CONF_PATH}" hostname "\"${KMS_HOST}\""
set_toml_value "${KMS_CONF_PATH}" port "${KMS_PORT}"
set_toml_value "${KMS_CONF_PATH}" sqlite_path "\"${SQLITE_PATH}\""
set_toml_value "${KMS_CONF_PATH}" clear_database true

# ── Build & start KMS server ─────────────────────────────────────────────────
echo "Building KMS server..."
# shellcheck disable=SC2068
cargo build ${FEATURES_FLAG[@]+${FEATURES_FLAG[@]}} --bin cosmian_kms

echo "Starting KMS server on port ${KMS_PORT}..."
"$(get_cargo_target_dir)/debug/cosmian_kms" \
  --config "${KMS_CONF_PATH}" \
  &
KMS_PID=$!

echo "Waiting for KMS to be ready..."
if ! _wait_for_port "${KMS_HOST}" "${KMS_PORT}" 60; then
  echo "ERROR: KMS server failed to start on port ${KMS_PORT}" >&2
  exit 1
fi
echo "KMS server ready."

# ── Import a SecretData object ────────────────────────────────────────────────
# Build a KMIP Register request carrying a SecretData (Password type) whose
# key material is the UTF-8 bytes of SECRET_VALUE.
echo "Registering SecretData object with value '${SECRET_VALUE}'..."
REGISTER_PAYLOAD=$(
  cat <<EOF
{
  "tag": "Register",
  "value": [
    {
      "tag": "ObjectType",
      "type": "Enumeration",
      "value": "SecretData"
    },
    {
      "tag": "Attributes",
      "value": []
    },
    {
      "tag": "SecretData",
      "value": [
        {
          "tag": "SecretDataType",
          "type": "Enumeration",
          "value": "Password"
        },
        {
          "tag": "KeyBlock",
          "value": [
            {
              "tag": "KeyFormatType",
              "type": "Enumeration",
              "value": "Opaque"
            },
            {
              "tag": "KeyValue",
              "value": [
                {
                  "tag": "KeyMaterial",
                  "type": "ByteString",
                  "value": "${SECRET_HEX}"
                }
              ]
            },
            {
              "tag": "CryptographicLength",
              "type": "Integer",
              "value": ${SECRET_BITS}
            }
          ]
        }
      ]
    }
  ]
}
EOF
)

KMIP_JSON="${REPO_ROOT}/.mise/scripts/lib/kmip_json.py"
REGISTER_RESPONSE=$(printf '%s' "${REGISTER_PAYLOAD}" | python3 "${KMIP_JSON}" post --url "${KMS_URL}" -)

echo "Register response: ${REGISTER_RESPONSE}"

# Extract the UniqueIdentifier from the TTLV JSON response (the explicit check below reports a miss)
OBJECT_ID=$(printf '%s' "${REGISTER_RESPONSE}" | python3 "${KMIP_JSON}" find UniqueIdentifier --first) || true

if [ -z "${OBJECT_ID:-}" ]; then
  echo "ERROR: failed to extract UniqueIdentifier from Register response" >&2
  exit 1
fi
echo "Registered SecretData with ID: ${OBJECT_ID}"

# ── Run the integration test ──────────────────────────────────────────────────
echo "Running Cosmian KMS secret backend integration test..."
# shellcheck disable=SC2068
KMS_TEST_COSMIAN_KMS_URI="cosmian-kms://${KMS_HOST}:${KMS_PORT}/${OBJECT_ID}" \
  KMS_TEST_COSMIAN_KMS_EXPECTED="${SECRET_VALUE}" \
  cargo test ${FEATURES_FLAG[@]+${FEATURES_FLAG[@]}} -p cosmian_kms_server --lib -- \
  --ignored --nocapture test_secret_cosmian_kms

echo "Cosmian KMS secret backend test completed successfully."
