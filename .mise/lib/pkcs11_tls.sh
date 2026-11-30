#!/usr/bin/env bash
# .mise/lib/pkcs11_tls.sh — Shared helpers for tests where a TLS or signing server uses a private
# key held by the KMS through the OpenSSL 3 `pkcs11-provider` (nginx, stunnel, HAProxy, ...).
#
# Source this from a test script:
#   source "${SCRIPT_DIR}/../../../lib/pkcs11_tls.sh"
#
# Chain under test: server --OpenSSL 3--> pkcs11-provider --PKCS#11--> libcosmian_pkcs11 --KMIP--> KMS.
# The server never holds a key file: its key is a PEM-wrapped `pkcs11:` URI, every signature is a
# KMIP `Sign` served by the KMS.
#
# Builds on pkcs11_helpers.sh (get_cosmian_pkcs11_lib), kms_server.sh (kms_start_from_bin, kms_stop)
# and common.sh; the caller has already run kms_build_all and exported CKMS_BIN-equivalent via
# `get_ckms_bin`.
#
# Provides:
#   pkcs11_tls_find_provider                          — path of the pkcs11-provider OpenSSL module
#   pkcs11_tls_start_kms <work_dir>                   — start a plain-HTTP KMS from test_data fixtures
#   pkcs11_tls_provision_key_cert <label> <outdir>    — RSA-2048 key pair + self-signed server cert
#   pkcs11_tls_write_openssl_conf <outfile>           — OpenSSL 3 config loading pkcs11-provider
#
# Globals set:
#   KMS_URL, KMS_PORT, KMS_PID, KMS_CKMS_CONF, CKMS_CONF   (pkcs11_tls_start_kms)
#   PKCS11_TLS_KEY_ID, PKCS11_TLS_CERT_ID                  (pkcs11_tls_provision_key_cert)
#
# Environment:
#   PKCS11_TLS_PROVIDER_MODULE — absolute path of the provider module (exported by shell.nix when
#                            WITH_NGINX=1); otherwise the usual distribution paths are searched.
#   PKCS11_TLS_KMS_HOST      — address the KMS listens on (default 127.0.0.1); a KMS that containers
#                            must reach needs 0.0.0.0 (read by pkcs11_tls_start_kms).
#   PKCS11_TLS_CERT_CN / _SAN / _EKU — subject common name (default localhost), subjectAltName
#                            (default DNS:localhost,IP:127.0.0.1) and extendedKeyUsage (default
#                            serverAuth) of the certificate made by pkcs11_tls_provision_key_cert.

# ── Guard against double-sourcing ─────────────────────────────────────────────
[ -n "${_MISE_PKCS11_TLS_SH_LOADED:-}" ] && return 0
_MISE_PKCS11_TLS_SH_LOADED=1

_PKCS11_TLS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=.mise/lib/pkcs11_helpers.sh
source "${_PKCS11_TLS_DIR}/pkcs11_helpers.sh"

# Fails when the key is absent from the fixture (a bare sed would leave the fixture value in place).
# Rule 4.20: runtime variation is limited to scalar values of keys that already exist.
_pkcs11_tls_set_toml_value() { # <file> <key> <already-quoted-value>
  grep -qE "^$2 *= " "$1" || print_error "key '$2' missing in $1"
  sed -E "s|^($2 *= *).*|\1$3|" "$1" >"$1.tmp" && mv "$1.tmp" "$1"
}

# Print the path of the pkcs11-provider module (pkcs11.so / pkcs11.dylib) or fail.
pkcs11_tls_find_provider() {
  local candidate
  for candidate in "${PKCS11_TLS_PROVIDER_MODULE:-}" \
    /usr/lib/*/ossl-modules/pkcs11.so /usr/lib64/ossl-modules/pkcs11.so \
    /usr/local/lib/ossl-modules/pkcs11.so /opt/homebrew/lib/ossl-modules/pkcs11.dylib; do
    if [ -n "${candidate}" ] && [ -f "${candidate}" ]; then
      echo "${candidate}"
      return 0
    fi
  done
  echo "ERROR: pkcs11-provider module not found; set PKCS11_TLS_PROVIDER_MODULE or run with WITH_NGINX=1" >&2
  return 1
}

# Start a plain-HTTP, unauthenticated, SQLite-backed KMS on a free port from complete test_data
# fixtures (server/auth/none.toml + client/default.toml), changing only scalar values.
# Leaves a ckms client config in CKMS_CONF. Stop with `kms_stop`.
# Usage: pkcs11_tls_start_kms <work_dir>
pkcs11_tls_start_kms() {
  local work_dir="$1" repo_root
  repo_root="$(get_repo_root)"
  KMS_PORT="$(kms_pick_free_port)"
  KMS_URL="http://127.0.0.1:${KMS_PORT}"
  KMS_CONFIG_FILE="${work_dir}/kms.toml"
  # shellcheck disable=SC2034  # read by kms_start_from_bin and the caller
  KMS_LOG_FILE="${work_dir}/kms.log"
  mkdir -p "${work_dir}/kms-data"
  cp "${repo_root}/test_data/configs/server/auth/none.toml" "${KMS_CONFIG_FILE}"
  _pkcs11_tls_set_toml_value "${KMS_CONFIG_FILE}" port "${KMS_PORT}"
  _pkcs11_tls_set_toml_value "${KMS_CONFIG_FILE}" hostname "\"${PKCS11_TLS_KMS_HOST:-127.0.0.1}\""
  _pkcs11_tls_set_toml_value "${KMS_CONFIG_FILE}" sqlite_path "\"${work_dir}/kms-data\""
  KMS_CKMS_CONF="${work_dir}/ckms.toml"
  cp "${repo_root}/test_data/configs/client/default.toml" "${KMS_CKMS_CONF}"
  _pkcs11_tls_set_toml_value "${KMS_CKMS_CONF}" server_url "\"${KMS_URL}\""
  export CKMS_CONF="${KMS_CKMS_CONF}"
  kms_start_from_bin "$(get_kms_bin)"
}

# Wrap a `pkcs11:` URI in the PEM file format that pkcs11-provider decodes as a private key
# (ASN.1 SEQUENCE { VisibleString "PKCS#11 Provider URI v1.0", UTF8String <uri> }), so that a server
# can use it wherever it expects a private key file (nginx `ssl_certificate_key`, stunnel `key`, ...).
# Usage: _pkcs11_tls_write_key_uri_pem <pkcs11-uri> <outfile>
_pkcs11_tls_write_key_uri_pem() {
  local uri="$1" outfile="$2" asn1 der
  asn1="$(mktemp)"
  der="$(mktemp)"
  # The description is quoted: an unquoted `#` starts a comment in OpenSSL config syntax.
  printf 'asn1=SEQUENCE:uri\n[uri]\ndesc=VISIBLESTRING:"PKCS#11 Provider URI v1.0"\nuri=UTF8:%s\n' "${uri}" >"${asn1}"
  openssl asn1parse -genconf "${asn1}" -noout -out "${der}"
  {
    echo "-----BEGIN PKCS#11 PROVIDER URI-----"
    openssl base64 -in "${der}"
    echo "-----END PKCS#11 PROVIDER URI-----"
  } >"${outfile}"
  rm -f "${asn1}" "${der}"
}

# Create an RSA-2048 key pair and a self-signed TLS server certificate (CN=localhost, SAN
# DNS:localhost + IP:127.0.0.1, 30 days; see PKCS11_TLS_CERT_* above) in the running KMS, both tagged <label>, then write to <outdir>:
#   <label>.crt      — the certificate, PEM (public data; servers read their certificate from a file)
#   <label>.key.pem  — the pkcs11 URI of the private key, PEM-wrapped; it contains NO key material
# Requires: CKMS_CONF pointing at the KMS (pkcs11_tls_start_kms), ckms from get_ckms_bin.
# Sets: PKCS11_TLS_KEY_ID (private key id = PKCS#11 CKA_ID), PKCS11_TLS_CERT_ID.
# Usage: pkcs11_tls_provision_key_cert <label> <outdir>
pkcs11_tls_provision_key_cert() {
  local label="$1" outdir="$2" ckms_bin key_json public_key_id cert_json extensions
  ckms_bin="$(get_ckms_bin)"
  mkdir -p "${outdir}"

  key_json="$(COSMIAN_KMS_CLI_FORMAT=json "${ckms_bin}" rsa keys create --size_in_bits 2048 --tag "${label}")"
  PKCS11_TLS_KEY_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["private_key_unique_identifier"])' "${key_json}")"
  public_key_id="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["public_key_unique_identifier"])' "${key_json}")"

  # No issuer: the server self-signs with the private key linked to the public key. The extension
  # paragraph is named v3_ca because that is the section name `ckms certificates certify` reads.
  extensions="${outdir}/${label}.ext"
  printf '[ v3_ca ]\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
    "${PKCS11_TLS_CERT_EKU:-serverAuth}" "${PKCS11_TLS_CERT_SAN:-DNS:localhost,IP:127.0.0.1}" >"${extensions}"
  cert_json="$(COSMIAN_KMS_CLI_FORMAT=json "${ckms_bin}" certificates certify \
    --public-key-id-to-certify "${public_key_id}" \
    --subject-name "CN=${PKCS11_TLS_CERT_CN:-localhost},O=Cosmian" \
    --days 30 \
    --certificate-extensions "${extensions}" \
    --tag "${label}")"
  PKCS11_TLS_CERT_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["unique_identifier"])' "${cert_json}")"
  export PKCS11_TLS_KEY_ID PKCS11_TLS_CERT_ID

  "${ckms_bin}" certificates export --certificate-id "${PKCS11_TLS_CERT_ID}" --format pem "${outdir}/${label}.crt" >/dev/null
  _pkcs11_tls_write_key_uri_pem "pkcs11:id=${PKCS11_TLS_KEY_ID};type=private" "${outdir}/${label}.key.pem"
}

# Write an OpenSSL 3 configuration that loads the default provider and pkcs11-provider, the latter
# pointed at libcosmian_pkcs11 (which reads the KMS URL from CKMS_CONF). Hand it to the server
# process only (OPENSSL_CONF=<outfile> <server> ...): never export it to the whole test script.
# Usage: pkcs11_tls_write_openssl_conf <outfile>
# `pkcs11-module-quirks = no-operation-state`: libcosmian_pkcs11 has no C_GetOperationState. Without the quirk,
# pkcs11-provider 0.5 calls it whenever OpenSSL duplicates a signing context (every TLS 1.2 ServerKeyExchange)
# and leaves its error on the OpenSSL error queue; SSL_get_error() then reports the pending handshake as a
# fatal SSL error and nginx drops the connection (seen on Linux/nix CI, not on macOS).
pkcs11_tls_write_openssl_conf() {
  local outfile="$1" provider_module pkcs11_lib
  provider_module="$(pkcs11_tls_find_provider)"
  pkcs11_lib="$(get_cosmian_pkcs11_lib)"
  cat >"${outfile}" <<EOF
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = ${provider_module}
pkcs11-module-path = ${pkcs11_lib}
pkcs11-module-quirks = no-operation-state
activate = 1
EOF
}
