#!/usr/bin/env bash
# Kerberos PKINIT (MIT KDC) + Cosmian KMS PKCS#11 integration test (issue #847)
#
# Proves that a Kerberos user obtains a TGT with a certificate and a private key held by the KMS:
#
#   kinit --> PKINIT plugin --> libcosmian_pkcs11 --KMIP--> KMS (host)
#     \---------AS-REQ (PKINIT, signed with the KMS key)---------> MIT krb5kdc
#
#   1. A KMS (test_data fixtures) creates RSA-2048 key pairs and self-signed client certificates
#      (CN = principal), each tagged with the name of its user. No private key is written to disk.
#   2. A Linux container (Dockerfile next to this script: MIT krb5-kdc with krb5-pkinit, kinit, a
#      Rust toolchain) builds libcosmian_pkcs11.so and runs kerberos_pkinit/kerberos_run.sh: a realm
#      whose users have a random key that nobody knows, so PKINIT is the only way to get a ticket. The KDC
#      trusts the users' certificates (pkinit_anchors) and authorizes them by subject (the
#      `pkinit_cert_match` string of each principal, evaluated by the `dbmatch` certauth module).
#   3. Success: `kinit -X X509_user_identity=PKCS11:module_name=<libcosmian_pkcs11.so> alice` obtains
#      a krbtgt ticket and the KMS log shows the KMIP `Sign` that signed the AS-REQ.
#   4. Failures, each of which must be refused: a user without certificate in the KMS, a certificate
#      that is not mapped to the principal, a mapped certificate that the KDC does not trust, another
#      user's certificate, a certificate revoked in the KMS, a private key revoked in the KMS, and
#      finally a KMS that is stopped.
#
# What the KMS does not hold: the KDC's own key, the realm master key and its stash file (a plain
# file next to the KDC database). MIT krb5 has no KMIP or PKCS#11 hook to protect them.
#
# Constraints of the current provider stack:
#   - kinit loads the PKINIT plugin and libcosmian_pkcs11 in its own process and never forks:
#     libcosmian_pkcs11 does not survive fork() (#1583).
#   - PKINIT signs the AuthPack with RSA PKCS#1 v1.5; RSA-PSS is not advertised (#1584).
#
# Needs Docker; runs non-fips only.
#
# Usage:
#   mise run test:pkcs11:kerberos-pkinit --variant non-fips
#   bash .mise/scripts/test/pkcs11/test_kerberos_pkinit.sh --variant non-fips
set -euo pipefail
set -x

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
source "${SCRIPT_DIR}/../../../lib/pkcs11_tls.sh"

init_build_env "$@"
setup_test_logging

if [ "${VARIANT}" != "non-fips" ]; then
  echo "Note: Kerberos PKINIT tests force the non-fips variant (the PKCS#11 library is built non-fips)."
fi
VARIANT="non-fips"
# shellcheck disable=SC2034  # read by kms_build_server/kms_build_cli (.mise/lib/kms_build.sh)
FEATURES_FLAG=(--features non-fips)

echo "========================================="
echo "Running Kerberos PKINIT PKCS#11 integration test"
echo "========================================="

require_cmd docker "docker is required: the MIT KDC and kinit run in a Linux container."
require_cmd openssl
require_cmd python3

# The KMS runs on the host; only ckms (provisioning) is needed here, the PKCS#11 library is built for
# Linux in the container.
kms_build_server
kms_build_cli

REPO_ROOT="$(get_repo_root)"
WORK_DIR="$(mktemp -d /tmp/kms-kerberos-pkinit-XXXXXX)"
PKI_DIR="${WORK_DIR}/pki"
CONTAINER="kms-kerberos-pkinit-$$"
IMAGE="kms-kerberos-pkinit-test"
# Named volume: cargo registry, rustup toolchain and the Linux build, kept between runs and shared
# with test_strongswan.sh (same toolchain, same library).
CACHE_VOLUME="kms-strongswan-cache"
RUN_SCRIPT=/src/.mise/scripts/test/pkcs11/kerberos_pkinit/kerberos_run.sh
in_container() { docker exec "${CONTAINER}" "$@"; }
cleanup() {
  docker exec "${CONTAINER}" chown -R "$(id -u):$(id -g)" /work 2>/dev/null || true
  docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
  kms_stop || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT INT TERM

# ── KMS and the identities ───────────────────────────────────────────────────
# From the container the host KMS is reached through host.docker.internal: Docker Desktop forwards it
# to the host's loopback, on Linux the KMS must listen on the docker bridge, so on all interfaces.
if [ "$(uname)" = "Linux" ]; then PKCS11_TLS_KMS_HOST=0.0.0.0; fi
export PKCS11_TLS_KMS_HOST
pkcs11_tls_start_kms "${WORK_DIR}"
export PKCS11_TLS_CERT_EKU="clientAuth"
declare -A KEY_ID CERT_ID
# The KMS tag of a user is its name: it selects the certificate that kinit sees through the module.
for user in alice bob mallory dave erin frank; do
  PKCS11_TLS_CERT_CN="${user}" PKCS11_TLS_CERT_SAN="email:${user}@pkinit.test" pkcs11_tls_provision_key_cert "${user}" "${PKI_DIR}/${user}"
  KEY_ID[${user}]="${PKCS11_TLS_KEY_ID}"
  CERT_ID[${user}]="${PKCS11_TLS_CERT_ID}"
done
# carol has a principal but no certificate in the KMS.

# No private key material is on disk: kinit only needs public certificates.
if grep -rq "PRIVATE KEY" "${PKI_DIR}"; then
  echo "ERROR: a private key was written to ${PKI_DIR}" >&2
  exit 1
fi

# The container reaches the KMS through host.docker.internal.
cp "${KMS_CKMS_CONF}" "${WORK_DIR}/ckms-kerberos.toml"
_pkcs11_tls_set_toml_value "${WORK_DIR}/ckms-kerberos.toml" server_url "\"http://host.docker.internal:${KMS_PORT}\""

# ── Linux environment and libcosmian_pkcs11.so ───────────────────────────────
docker build -q -t "${IMAGE}" "${SCRIPT_DIR}/kerberos_pkinit" >/dev/null
docker volume create "${CACHE_VOLUME}" >/dev/null
docker run -d --name "${CONTAINER}" -w /src --add-host host.docker.internal:host-gateway \
  -v "${REPO_ROOT}:/src:ro" -v "${CACHE_VOLUME}:/cache" -v "${WORK_DIR}:/work" -e CARGO_TARGET_DIR=/cache/target \
  "${IMAGE}" sleep infinity >/dev/null
# The first run compiles OpenSSL and the workspace (tens of minutes); the volume makes later runs incremental.
in_container bash /src/.mise/scripts/test/pkcs11/strongswan/build_pkcs11_lib.sh /work/lib

krb() { docker exec -e WORK_DIR=/work -e PKCS11_LIB=/work/lib/libcosmian_pkcs11.so "${CONTAINER}" bash "${RUN_SCRIPT}" "$@"; }

# ── Realm: the KDC trusts and maps the users' certificates ───────────────────
krb setup alice bob carol mallory dave erin frank
# dave's principal is deliberately not mapped to his certificate; mallory's certificate is mapped but not trusted.
for user in alice bob mallory erin frank; do
  krb map "${user}" "${user}"
done
# Self-signed certificates: kinit must trust its own certificate, the KDC only those of the users it accepts.
for user in alice bob mallory dave erin frank; do
  krb trust client-anchors "${user}" "/work/pki/${user}/${user}.crt"
done
for user in alice bob dave erin frank; do
  krb trust anchors "${user}" "/work/pki/${user}/${user}.crt"
done
krb start

# ── Success: the KMS key signs the AS-REQ, the KDC issues a TGT ──────────────
sign_ops() { { grep -c '\[Sign\]' "${KMS_LOG_FILE}" || true; }; }
signs_before="$(sign_ops)"
krb kinit alice || {
  krb kdclog >&2
  exit 1
}
krb klist alice | tee "${WORK_DIR}/alice.klist"
grep -q "krbtgt/PKINIT.TEST@PKINIT.TEST" "${WORK_DIR}/alice.klist" || {
  echo "ERROR: no TGT in alice's credential cache" >&2
  exit 1
}
signs_after="$(sign_ops)"
if [ "${signs_after}" -le "${signs_before}" ]; then
  echo "ERROR: no KMIP Sign operation reached the KMS during kinit" >&2
  exit 1
fi
echo "OK: alice got a TGT; the KMS served $((signs_after - signs_before)) KMIP Sign operation(s)."
krb kinit bob
echo "OK: bob got a TGT."

# ── Failures ─────────────────────────────────────────────────────────────────
# kinit must have run and failed with the expected line of its trace: a missing binary is not a refusal.
expect_denied() { # <reason> <expected kinit trace line> <kinit args...>
  local reason="$1" message="$2" output
  shift 2
  if output="$(krb kinit "$@" 2>&1)"; then
    echo "ERROR: kinit unexpectedly succeeded: ${reason}" >&2
    exit 1
  fi
  echo "${output}"
  if ! grep -q "${message}" <<<"${output}"; then
    echo "ERROR: kinit failed (${reason}) without the expected message '${message}'" >&2
    exit 1
  fi
  echo "OK: denied: ${reason}"
}
expect_denied "carol has no certificate in the KMS" "PKINIT client has no configured identity" carol
expect_denied "dave's trusted certificate is not mapped to his principal" "Client name mismatch" dave
expect_denied "mallory's mapped certificate is not trusted by the KDC" "Preauthentication failed" mallory
krb kdclog 5 | grep -q "preauth (pkinit) verify failure" || {
  echo "ERROR: the KDC log does not show a PKINIT verification failure for mallory" >&2
  exit 1
}
expect_denied "bob's certificate does not belong to alice" "Certificate mismatch" alice bob

# Revocation in the KMS: the module stops serving the object or refuses to sign with it.
"$(get_ckms_bin)" certificates revoke --certificate-id "${CERT_ID[erin]}" "kerberos test"
expect_denied "erin's certificate is revoked in the KMS" "PKINIT client has no configured identity" erin
"$(get_ckms_bin)" rsa keys revoke --key-id "${KEY_ID[frank]}" "kerberos test"
expect_denied "frank's private key is revoked in the KMS (kinit reaches the signature and gets none)" "PKINIT client making DH request" frank
krb kinit alice
echo "OK: alice is still accepted after the revocations of other users."

# ── Negative control: without the KMS nobody can get a ticket ────────────────
kms_stop
expect_denied "the KMS is stopped" "PKINIT client has no configured identity" alice

echo "========================================="
echo "Kerberos PKINIT PKCS#11 integration test passed!"
echo "========================================="
