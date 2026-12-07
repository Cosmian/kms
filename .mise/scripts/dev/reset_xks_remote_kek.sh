#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(git -C "${SCRIPT_DIR}" rev-parse --show-toplevel)"
# shellcheck disable=SC1091 # The repository root is resolved at runtime before sourcing.
source "${REPO_ROOT}/.mise/lib/common.sh"

[[ "${KMS_XKS_RESET_LEGACY_KEK:-}" == "true" ]] ||
  print_error "Set KMS_XKS_RESET_LEGACY_KEK=true to authorize this CI-only reset."

KMS_XKS_HOST="aws-xks-kms.cosmian.dev"
LEGACY_KEK_UID="hsm::1854668662::my_key"
CKMS_BIN="${CKMS_BIN:-${REPO_ROOT}/target/release/ckms}"
XKS_TEST_KEYS=("aws_xks_kek" "encrypt_only_key" "decrypt_only_key")

require_cmd git
require_cmd grep
require_cmd jq "jq is required to verify the remote HSM key attributes."
[[ -x "${CKMS_BIN}" ]] || print_error "CKMS executable not found: ${CKMS_BIN}"

export COSMIAN_KMS_CLI_FORMAT="json"

ckms() {
  "${CKMS_BIN}" --url "https://${KMS_XKS_HOST}" "$@"
}

object_exists() {
  local object_id="$1" output
  if output="$(ckms attributes get --id "${object_id}" 2>&1)"; then
    jq -e '.attributes | type == "object"' <<<"${output}" >/dev/null ||
      print_error "CKMS returned invalid attributes for ${object_id}."
    return 0
  fi

  if grep -Eq 'Object_Not_Found|Item_Not_Found' <<<"${output}"; then
    return 1
  fi

  printf '%s\n' "${output}" >&2
  print_error "Could not inspect remote KMS object ${object_id}."
}

revoke_and_destroy() {
  local object_id="$1"
  ckms sym keys revoke \
    --key-id "${object_id}" \
    --reason-code cessation-of-operation \
    "Resetting persistent XKS CI test data"
  ckms sym keys destroy --key-id "${object_id}" --remove
}

print_header "Reset CI-only remote XKS HSM KEK"
print_status "Target: ${KMS_XKS_HOST}"
print_warning "This operation permanently replaces the KEK and removes persistent XKS CI test keys."

if object_exists "${LEGACY_KEK_UID}"; then
  print_status "The existing HSM KEK will be replaced."
else
  print_status "The configured HSM KEK is absent; a compliant key will be created."
fi

xks_keys_to_remove=()
for object_id in "${XKS_TEST_KEYS[@]}"; do
  if object_exists "${object_id}"; then
    xks_keys_to_remove+=("${object_id}")
  else
    print_status "XKS test key ${object_id} is already absent."
  fi
done

probe_id="hsm::1854668662::kms-ci-reset-probe-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}"
if object_exists "${probe_id}"; then
  print_status "Removing stale HSM reset probe ${probe_id}."
  revoke_and_destroy "${probe_id}"
fi

if ! ckms sym keys create "${probe_id}" --algorithm aes --number-of-bits 256 --sensitive; then
  print_error "HSM creation preflight failed; no persistent XKS data was removed."
fi

probe_attributes="$(ckms attributes get --id "${probe_id}" --attribute Sensitive)"
if ! jq -e '.attributes.Sensitive == true' <<<"${probe_attributes}" >/dev/null; then
  revoke_and_destroy "${probe_id}"
  print_error "HSM creation preflight did not produce a sensitive key."
fi
revoke_and_destroy "${probe_id}"

for object_id in "${xks_keys_to_remove[@]}"; do
  print_status "Removing disposable XKS test key ${object_id}."
  revoke_and_destroy "${object_id}"
done

if object_exists "${LEGACY_KEK_UID}"; then
  print_status "Removing the non-compliant HSM KEK."
  revoke_and_destroy "${LEGACY_KEK_UID}"
fi

print_status "Creating the configured HSM KEK as a sensitive AES key."
ckms sym keys create "${LEGACY_KEK_UID}" --algorithm aes --number-of-bits 256 --sensitive

new_kek_attributes="$(ckms attributes get \
  --id "${LEGACY_KEK_UID}" \
  --attribute Sensitive)"
jq -e '.attributes.Sensitive == true' <<<"${new_kek_attributes}" >/dev/null ||
  print_error "The replacement HSM KEK is not marked sensitive."

print_success "The configured HSM KEK is marked sensitive; server startup will verify its HSM provenance."
