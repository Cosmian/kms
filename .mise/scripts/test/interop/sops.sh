#!/usr/bin/env bash
# SOPS interoperability tests for the KMS Vault Transit and OpenPGP sources.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "${SCRIPT_DIR}/../../common.sh"
REPO_ROOT="$(get_repo_root)"
source "${REPO_ROOT}/.mise/lib/kms_build.sh"
source "${REPO_ROOT}/.mise/lib/pkcs11_helpers.sh"
source "${REPO_ROOT}/.mise/lib/spire_test.sh"

init_build_env "$@"
setup_test_logging
require_cmd sops
require_cmd gpg
require_cmd gnupg-pkcs11-scd
require_cmd curl
require_cmd python3

TEST_DATA="${REPO_ROOT}/test_data/spire"
KMS_CA_CERT="${TEST_DATA}/certs/ca.crt"
# Test-only Auth Verifier admin credentials, the same as test:spire.
AUTH_ADMIN_USER="admin"
AUTH_ADMIN_PASSWORD="kms-test-admin-password"
WORK_DIR="$(mktemp -d /tmp/kms-sops-XXXXXX)"
AUTH_PID=""
KMS_PID=""
CURRENT_TEST_STEP="setup"
GNUPGHOME="${WORK_DIR}/gnupg"
export GNUPGHOME
mkdir -m 700 "${GNUPGHOME}"

# On exit: print the service logs of a failed run, stop the KMS, the Auth Verifier and the
# gpg-agent of GNUPGHOME (with its gnupg-pkcs11-scd), then remove WORK_DIR.
cleanup() {
  local rc=$?
  if [ "${rc}" -ne 0 ]; then
    print_warning "Test failed during: ${CURRENT_TEST_STEP}"
    [ -s "${WORK_DIR}/auth.log" ] && tail -n 40 "${WORK_DIR}/auth.log" >&2 || true
    [ -s "${WORK_DIR}/kms.log" ] && tail -n 40 "${WORK_DIR}/kms.log" >&2 || true
  fi
  [ -n "${KMS_PID}" ] && kill "${KMS_PID}" 2>/dev/null || true
  [ -n "${AUTH_PID}" ] && kill "${AUTH_PID}" 2>/dev/null || true
  gpgconf --kill all 2>/dev/null || true
  rm -rf -- "${WORK_DIR:?}"
  exit "${rc}"
}
trap cleanup EXIT

spire_ensure_certs "${TEST_DATA}"
AUTH_BIN="$(spire_build_auth_verifier "${REPO_ROOT}")"
kms_build_server "${FEATURES_FLAG[@]+"${FEATURES_FLAG[@]}"}"
kms_build_cli "${FEATURES_FLAG[@]+"${FEATURES_FLAG[@]}"}"
kms_build_all

AUTH_PORT="$(kms_pick_free_port)"
KMS_PORT="$(kms_pick_free_port)"
KMS_URL="https://localhost:${KMS_PORT}"
cp "${TEST_DATA}/config/auth_verifier.toml" "${WORK_DIR}/auth.toml"
cp "${TEST_DATA}/config/kms.toml" "${WORK_DIR}/kms.toml"
spire_set_toml_value "${WORK_DIR}/auth.toml" host_port "${AUTH_PORT}"
spire_set_toml_value "${WORK_DIR}/auth.toml" connection_url "\"sqlite://${WORK_DIR}/auth.db\""
spire_set_toml_value "${WORK_DIR}/kms.toml" port "${KMS_PORT}"
spire_set_toml_value "${WORK_DIR}/kms.toml" sqlite_path "\"${WORK_DIR}/kms-data\""
spire_set_toml_value "${WORK_DIR}/kms.toml" vault_auth_verifier_url "\"https://127.0.0.1:${AUTH_PORT}\""
mkdir -p "${WORK_DIR}/kms-data"

"${AUTH_BIN}" "${WORK_DIR}/auth.toml" >"${WORK_DIR}/auth.log" 2>&1 &
AUTH_PID=$!
wait_for_port 127.0.0.1 "${AUTH_PORT}" 60
"$(get_kms_bin)" --config "${WORK_DIR}/kms.toml" >"${WORK_DIR}/kms.log" 2>&1 &
KMS_PID=$!
wait_for_port 127.0.0.1 "${KMS_PORT}" 120

ADMIN_CKMS_CONF=""
# Run `ckms vault approle <args>` with the Auth Verifier admin credentials.
ckms_approle() {
  "$(get_ckms_bin)" --conf-path "${ADMIN_CKMS_CONF}" --accept-invalid-certs vault approle "$@" \
    --auth-verifier-url "https://localhost:${AUTH_PORT}" \
    --auth-verifier-ca-cert "${KMS_CA_CERT}" \
    --admin-user "${AUTH_ADMIN_USER}" --admin-password "${AUTH_ADMIN_PASSWORD}"
}

CURRENT_TEST_STEP="AppRole client config"
ADMIN_CKMS_CONF="${WORK_DIR}/ckms-admin.toml"
cp "${REPO_ROOT}/test_configs/client/pem_cert.toml" "${ADMIN_CKMS_CONF}" ||
  print_error "cannot copy the mTLS client config fixture"
spire_set_toml_value "${ADMIN_CKMS_CONF}" server_url "\"${KMS_URL}\""
spire_set_toml_value "${ADMIN_CKMS_CONF}" accept_invalid_certs "true"
spire_set_toml_value "${ADMIN_CKMS_CONF}" tls_client_pem_cert_path "\"${TEST_DATA}/certs/admin.crt\""
spire_set_toml_value "${ADMIN_CKMS_CONF}" tls_client_pem_key_path "\"${TEST_DATA}/certs/admin.key\""
ROLE_NAME="sops-test"
ckms_approle create-role "${ROLE_NAME}" --token-ttl 3600 --token-policies default >/dev/null
ROLE_ID="$(ckms_approle get-role-id "${ROLE_NAME}" | tr -d '[:space:]')"
SECRET_ID="$(ckms_approle generate-secret-id "${ROLE_NAME}" | awk '/^secret_id:/{print $2}')"
LOGIN="$(curl -sf --cacert "${KMS_CA_CERT}" -X POST \
  -d "{\"role_id\":\"${ROLE_ID}\",\"secret_id\":\"${SECRET_ID}\"}" \
  "${KMS_URL}/v1/auth/approle/login")"
VAULT_TOKEN="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["auth"]["client_token"])' "${LOGIN}")"
export VAULT_ADDR="${KMS_URL}" VAULT_TOKEN
export VAULT_CACERT="${KMS_CA_CERT}"

CURRENT_TEST_STEP="KMS API-token client config"
CKMS_CONF="$(spire_write_api_token_conf "${VAULT_ADDR}" "${ADMIN_CKMS_CONF}")"
export CKMS_CONF

# Call the KMS Vault-compatible Transit API: kms_transit <method> <path> [json_body].
kms_transit() {
  local method="$1" path="$2" body="${3:-}"
  curl -sf --cacert "${KMS_CA_CERT}" -X "${method}" -H "X-Vault-Token: ${VAULT_TOKEN}" \
    ${body:+-d "${body}"} "${VAULT_ADDR}/v1/transit/${path}"
}

# Fail unless the SOPS metadata of <file> holds <new_recipient> and no longer <old_recipient>,
# e.g. `key_name: sops-v2` or `fp: <fingerprint>` (matched whatever the YAML indentation).
assert_rotated() { # <file> <new_recipient> <old_recipient>
  grep -Fq "$2" "$1" || print_error "$1 is not encrypted for '$2' after updatekeys"
  if grep -Fq "$3" "$1"; then
    print_error "$1 is still encrypted for '$3' after updatekeys"
  fi
}

print_header "SOPS Vault Transit source"
kms_transit POST "keys/sops-v1" '{"type":"aes256-gcm96"}' >/dev/null
kms_transit POST "keys/sops-v2" '{"type":"aes256-gcm96"}' >/dev/null
mkdir -p "${WORK_DIR}/transit"
cat >"${WORK_DIR}/transit/.sops.yaml" <<EOF
creation_rules:
  - path_regex: \\.yaml$
    hc_vault_transit_uri: ${KMS_URL}/v1/transit/keys/sops-v1
EOF
printf 'database:\n  password: transit-secret\n' >"${WORK_DIR}/transit/secrets.yaml"
pushd "${WORK_DIR}/transit" >/dev/null
CURRENT_TEST_STEP="Transit SOPS encryption"
SOPS_CONFIG="${PWD}/.sops.yaml" sops -e --in-place secrets.yaml
CURRENT_TEST_STEP="Transit encrypted metadata check"
grep -q 'sops:' secrets.yaml
CURRENT_TEST_STEP="Transit decryption and plaintext check"
if ! SOPS_CONFIG="${PWD}/.sops.yaml" sops -d secrets.yaml | grep -Fq 'password: transit-secret'; then
  print_error "Transit decryption did not preserve the password"
fi
cat >.sops.yaml <<EOF2
creation_rules:
  - path_regex: \\.yaml$
    hc_vault_transit_uri: ${KMS_URL}/v1/transit/keys/sops-v2
EOF2
CURRENT_TEST_STEP="Transit key rotation"
SOPS_CONFIG="${PWD}/.sops.yaml" sops updatekeys --yes secrets.yaml
CURRENT_TEST_STEP="Transit rotation metadata check"
assert_rotated secrets.yaml "key_name: sops-v2" "key_name: sops-v1"
CURRENT_TEST_STEP="Transit post-rotation decryption and plaintext check"
if ! SOPS_CONFIG="${PWD}/.sops.yaml" sops -d secrets.yaml | grep -Fq 'password: transit-secret'; then
  print_error "Transit post-rotation decryption did not preserve the password"
fi
popd >/dev/null

# Create an RSA key pair and its self-signed certificate, both tagged gnupg-card, in the KMS:
# the PKCS#11 provider exposes them to gnupg-pkcs11-scd as a smartcard key.
create_card_key() { # <certificate_cn>
  local rsa_json public_key_id
  rsa_json="$(COSMIAN_KMS_CLI_FORMAT=json "$(get_ckms_bin)" rsa keys create \
    --size_in_bits 2048 --tag gnupg-card)"
  public_key_id="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["public_key_unique_identifier"])' "${rsa_json}")"
  "$(get_ckms_bin)" certificates certify \
    --public-key-id-to-certify "${public_key_id}" \
    --subject-name "CN=$1" \
    --days 1095 \
    --tag gnupg-card >/dev/null
}

# Register an OpenPGP key bound to the card key <keygrip>, check that its secret key is held by
# the card and print its fingerprint. Call it as `VAR="$(...)"`: failures exit the subshell.
create_openpgp_card_key() { # <keygrip> <name> <email>
  local params="${WORK_DIR}/pgp-key-$1.params" records fingerprint serial
  cat >"${params}" <<EOF
Key-Type: RSA
Key-Grip: $1
Key-Usage: cert,sign,encrypt
Name-Real: $2
Name-Email: $3
Expire-Date: 0
%no-protection
%commit
EOF
  gpg --batch --generate-key "${params}" >&2 ||
    print_error "gpg cannot register an OpenPGP key for the card key $1"
  records="$(gpg --batch --with-colons --list-secret-keys "<$3>")" ||
    print_error "gpg does not list the OpenPGP key <$3>"
  fingerprint="$(awk -F: '$1 == "fpr" {print $10; exit}' <<<"${records}")"
  # Field 15 of the colon `sec` record is the serial number of the token holding the secret key;
  # '+' marks a software key and '#' an offline stub (GnuPG doc/DETAILS).
  serial="$(awk -F: '$1 == "sec" {print $15; exit}' <<<"${records}")"
  case "${serial}" in
    '' | '+' | '#') print_error "OpenPGP key <$3> is not held by the PKCS#11 card" ;;
  esac
  echo "${fingerprint}"
}

print_header "SOPS OpenPGP source"
mkdir -p "${WORK_DIR}/pgp"
PKCS11_LIB="$(get_cosmian_pkcs11_lib)"
# The second card key is the target of the OpenPGP key rotation.
CURRENT_TEST_STEP="OpenPGP RSA keys and certificates creation"
create_card_key "SOPS PKCS#11 CI"
create_card_key "SOPS PKCS#11 CI rotation"
CURRENT_TEST_STEP="OpenPGP smartcard setup (gpg-agent + gnupg-pkcs11-scd)"
cat >"${GNUPGHOME}/gnupg-pkcs11-scd.conf" <<EOF
providers cosmian
provider-cosmian-library ${PKCS11_LIB}
provider-cosmian-allow-protected-auth
EOF
cat >"${GNUPGHOME}/gpg-agent.conf" <<EOF
scdaemon-program $(command -v gnupg-pkcs11-scd)
EOF
gpgconf --kill gpg-agent || true
SCD_LEARN="$(gpg-connect-agent 'scd learn --force' /bye)"
gpg --card-status >/dev/null
# gnupg-pkcs11-scd is not an OpenPGP card, so `--quick-generate-key ... card` cannot read its
# key attributes; bind each OpenPGP key to a PKCS#11 key through its keygrip instead.
PGP_KEYGRIP_V1="$(awk '$1 == "S" && $2 == "KEYPAIRINFO" {print $3; exit}' <<<"${SCD_LEARN}")"
PGP_KEYGRIP_V2="$(awk -v first="${PGP_KEYGRIP_V1}" \
  '$1 == "S" && $2 == "KEYPAIRINFO" && $3 != first {print $3; exit}' <<<"${SCD_LEARN}")"
[[ -n "${PGP_KEYGRIP_V1}" && -n "${PGP_KEYGRIP_V2}" ]] ||
  print_error "'scd learn' does not report the two PKCS#11 keys"
CURRENT_TEST_STEP="OpenPGP card keys registration"
PGP_FINGERPRINT_V1="$(create_openpgp_card_key "${PGP_KEYGRIP_V1}" \
  "SOPS PKCS#11 CI" sops-pkcs11-ci@example.com)"
PGP_FINGERPRINT_V2="$(create_openpgp_card_key "${PGP_KEYGRIP_V2}" \
  "SOPS PKCS#11 CI rotation" sops-pkcs11-ci-rotation@example.com)"
cat >"${WORK_DIR}/pgp/.sops.yaml" <<EOF
creation_rules:
  - path_regex: \\.yaml$
    pgp: ${PGP_FINGERPRINT_V1}
EOF
printf 'database:\n  password: pgp-secret\n' >"${WORK_DIR}/pgp/secrets.yaml"
pushd "${WORK_DIR}/pgp" >/dev/null
CURRENT_TEST_STEP="OpenPGP SOPS encryption"
SOPS_CONFIG="${PWD}/.sops.yaml" sops -e --in-place secrets.yaml
CURRENT_TEST_STEP="OpenPGP encrypted metadata check"
grep -q 'sops:' secrets.yaml
CURRENT_TEST_STEP="OpenPGP decryption and plaintext check"
if ! SOPS_CONFIG="${PWD}/.sops.yaml" sops -d secrets.yaml | grep -Fq 'password: pgp-secret'; then
  print_error "OpenPGP decryption did not preserve the password"
fi
cat >.sops.yaml <<EOF2
creation_rules:
  - path_regex: \\.yaml$
    pgp: ${PGP_FINGERPRINT_V2}
EOF2
CURRENT_TEST_STEP="OpenPGP key rotation"
SOPS_CONFIG="${PWD}/.sops.yaml" sops updatekeys --yes secrets.yaml
CURRENT_TEST_STEP="OpenPGP rotation metadata check"
assert_rotated secrets.yaml "fp: ${PGP_FINGERPRINT_V2}" "fp: ${PGP_FINGERPRINT_V1}"
CURRENT_TEST_STEP="OpenPGP post-rotation decryption and plaintext check"
if ! SOPS_CONFIG="${PWD}/.sops.yaml" sops -d secrets.yaml | grep -Fq 'password: pgp-secret'; then
  print_error "OpenPGP post-rotation decryption did not preserve the password"
fi
popd >/dev/null

print_success "SOPS Vault Transit and OpenPGP round-trips passed"
