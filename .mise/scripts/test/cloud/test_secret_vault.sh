#!/usr/bin/env bash
set -euo pipefail
set -x

# Secret backend integration test — HashCorp Vault KV-v2
#
# Starts a dev-mode Vault container, creates a test secret, runs the Rust
# #[ignore] integration test, then cleans up.
#
# Required tools: docker, cargo
# Feature flag:   secret-vault

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=.mise/scripts/common.sh
source "${SCRIPT_DIR}/../../common.sh"

init_build_env "$@"
setup_test_logging

require_cmd cargo "Cargo is required."
require_cmd docker "Docker is required to run the Vault container."
require_cmd curl "curl is required for Vault readiness checks."

echo "========================================="
echo "Running secret backend test: HashCorp Vault"
echo "Variant: ${VARIANT_NAME}"
echo "========================================="

REPO_ROOT="$(get_repo_root "${SCRIPT_DIR}")"
COMPOSE_FILE="${REPO_ROOT}/docker-compose.yml"
VAULT_PROJECT="kms-secret-vault-$$"
VAULT_TOKEN="ci-root-token"

# Test secret parameters
VAULT_MOUNT="secret"
VAULT_PATH="kms-ci/db"
VAULT_FIELD="password"
SECRET_VALUE="ci-secret-value"

vault_compose() {
  COMPOSE_PROJECT_NAME="${VAULT_PROJECT}" VAULT_TOKEN="${VAULT_TOKEN}" \
    docker compose -f "${COMPOSE_FILE}" --profile secret-vault "$@"
}

cleanup() {
  local rc=$?
  if [ "${rc}" -ne 0 ]; then
    echo "--- Vault container logs ---" >&2
    vault_compose logs --tail=50 vault >&2 || true
  fi
  echo "Stopping Vault container..."
  vault_compose down -v --remove-orphans >/dev/null 2>&1 || true
  exit "${rc}"
}
trap cleanup EXIT

echo "Starting Vault dev service via docker compose (--profile secret-vault)..."
vault_compose up -d --wait vault

VAULT_PORT="$(vault_compose port vault 8200 | head -n1 | sed 's/.*://')"
[ -n "${VAULT_PORT}" ] || print_error "Could not resolve published Vault port"
VAULT_ADDR="http://127.0.0.1:${VAULT_PORT}"
echo "Vault is ready at ${VAULT_ADDR}"

echo "Enabling KV-v2 secrets engine at mount '${VAULT_MOUNT}'..."
curl -sf -X POST \
  -H "X-Vault-Token: ${VAULT_TOKEN}" \
  -d '{"type":"kv","options":{"version":"2"}}' \
  "${VAULT_ADDR}/v1/sys/mounts/${VAULT_MOUNT}" || true # may already exist in dev mode

echo "Writing test secret ${VAULT_MOUNT}/${VAULT_PATH}#${VAULT_FIELD}..."
curl -sf -X POST \
  -H "X-Vault-Token: ${VAULT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"data\":{\"${VAULT_FIELD}\":\"${SECRET_VALUE}\"}}" \
  "${VAULT_ADDR}/v1/${VAULT_MOUNT}/data/${VAULT_PATH}"

echo "Building cosmian_kms_server..."
cargo build ${FEATURES_FLAG[@]+${FEATURES_FLAG[@]}} -p cosmian_kms_server

echo "Running Vault integration test..."
VAULT_ADDR="${VAULT_ADDR}" \
  VAULT_TOKEN="${VAULT_TOKEN}" \
  KMS_TEST_VAULT_URI="vault://${VAULT_MOUNT}/${VAULT_PATH}#${VAULT_FIELD}" \
  KMS_TEST_VAULT_EXPECTED="${SECRET_VALUE}" \
  cargo test ${FEATURES_FLAG[@]+${FEATURES_FLAG[@]}} -p cosmian_kms_server --lib -- \
  --ignored --nocapture test_secret_vault

echo "Vault secret backend test completed successfully."
