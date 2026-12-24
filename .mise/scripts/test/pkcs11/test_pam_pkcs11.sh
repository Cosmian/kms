#!/usr/bin/env bash
# pam_pkcs11 + Cosmian KMS PKCS#11 integration test (issue #848)
#
# Proves that a PAM smart-card style login works when the user's certificate and private key are
# held by the KMS:
#
#   pamtester --> PAM --> pam_pkcs11 --> libcosmian_pkcs11 --KMIP--> KMS (host)
#
#   1. A KMS (test_data fixtures) creates RSA-2048 key pairs and self-signed client certificates
#      (CN = login name). No private key is written to disk.
#   2. A Linux container (Dockerfile next to this script: pam_pkcs11, pamtester, faketime, a Rust
#      toolchain) builds libcosmian_pkcs11.so and configures a PAM service whose only module is
#      pam_pkcs11: certificate chain verified against a trust directory, certificate subject
#      mapped to a login (subject mapper), and a random challenge signed by the KMS private key (KMIP `Sign`).
#   3. Success: `pamtester <service> alice authenticate` succeeds and the KMS log shows `Sign`.
#   4. Failures, each of which must be refused: a login without certificate, a certificate whose
#      subject is not mapped to a login, a mapped certificate that is not trusted, an expired
#      certificate, a certificate revoked in the KMS, a private key revoked in the KMS, and finally
#      a KMS that is stopped. With the KMS stopped, pam_pkcs11 either refuses or crashes on a NULL
#      certificate list (its own bug, #1786); only that crash, identified by its gdb frame, is accepted.
#
# Constraints of the current provider stack:
#   - pamtester loads pam_pkcs11 and libcosmian_pkcs11 in its own process and never forks:
#     libcosmian_pkcs11 does not survive fork() (#1583).
#   - pam_pkcs11 signs the challenge with CKM_SHA1_RSA_PKCS; RSA-PSS is not advertised (#1584).
#
# Needs Docker; runs non-fips only.
#
# Usage:
#   mise run test:pkcs11:pam-pkcs11 --variant non-fips
#   bash .mise/scripts/test/pkcs11/test_pam_pkcs11.sh --variant non-fips
set -euo pipefail
set -x

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
source "${SCRIPT_DIR}/../../../lib/pkcs11_tls.sh"

init_build_env "$@"
setup_test_logging

if [ "${VARIANT}" != "non-fips" ]; then
  echo "Note: pam_pkcs11 tests force the non-fips variant (the PKCS#11 library is built non-fips)."
fi
VARIANT="non-fips"
# shellcheck disable=SC2034  # read by kms_build_server/kms_build_cli (.mise/lib/kms_build.sh)
FEATURES_FLAG=(--features non-fips)

echo "========================================="
echo "Running pam_pkcs11 PKCS#11 integration test"
echo "========================================="

require_cmd docker "docker is required: pam_pkcs11 and pamtester run in a Linux container."
require_cmd openssl
require_cmd python3

# The KMS runs on the host; only ckms (provisioning) is needed here, the PKCS#11 library is built for
# Linux in the container.
kms_build_server
kms_build_cli

REPO_ROOT="$(get_repo_root)"
WORK_DIR="$(mktemp -d /tmp/kms-pam-pkcs11-XXXXXX)"
PKI_DIR="${WORK_DIR}/pki"
CONTAINER="kms-pam-pkcs11-$$"
IMAGE="kms-pam-pkcs11-test"
# Named volume: cargo registry, rustup toolchain and the Linux build, kept between runs and shared
# with test_strongswan.sh (same toolchain, same library).
CACHE_VOLUME="kms-strongswan-cache"
# libcosmian_pkcs11 lists the certificates carrying this tag as token objects.
PAM_TAG=pam-login
RUN_SCRIPT=/src/.mise/scripts/test/pkcs11/pam_pkcs11/pam_pkcs11_run.sh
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
for user in alice bob mallory dave erin frank; do
  PKCS11_TLS_CERT_CN="${user}" PKCS11_TLS_CERT_SAN="email:${user}@pam.test" pkcs11_tls_provision_key_cert "${PAM_TAG}" "${PKI_DIR}/${user}"
  KEY_ID[${user}]="${PKCS11_TLS_KEY_ID}"
  CERT_ID[${user}]="${PKCS11_TLS_CERT_ID}"
done
# carol has a login but no certificate in the KMS.

# No private key material is on disk: the login only needs public certificates.
if grep -rq "PRIVATE KEY" "${PKI_DIR}"; then
  echo "ERROR: a private key was written to ${PKI_DIR}" >&2
  exit 1
fi

# The container reaches the KMS through host.docker.internal.
cp "${KMS_CKMS_CONF}" "${WORK_DIR}/ckms-pam.toml"
_pkcs11_tls_set_toml_value "${WORK_DIR}/ckms-pam.toml" server_url "\"http://host.docker.internal:${KMS_PORT}\""

# ── Linux environment and libcosmian_pkcs11.so ───────────────────────────────
docker build -q -t "${IMAGE}" "${SCRIPT_DIR}/pam_pkcs11" >/dev/null
docker volume create "${CACHE_VOLUME}" >/dev/null
docker run -d --name "${CONTAINER}" -w /src --add-host host.docker.internal:host-gateway \
  -v "${REPO_ROOT}:/src:ro" -v "${CACHE_VOLUME}:/cache" -v "${WORK_DIR}:/work" -e CARGO_TARGET_DIR=/cache/target \
  "${IMAGE}" sleep infinity >/dev/null
# The first run compiles OpenSSL and the workspace (tens of minutes); the volume makes later runs incremental.
in_container bash /src/.mise/scripts/test/pkcs11/strongswan/build_pkcs11_lib.sh /work/lib

pam() { docker exec -e WORK_DIR=/work -e "PAM_TAG=${PAM_TAG}" -e PKCS11_LIB=/work/lib/libcosmian_pkcs11.so "${CONTAINER}" "${RUN_SCRIPT}" "$@"; }

# ── PAM service: pam_pkcs11 only ─────────────────────────────────────────────
pam setup alice bob carol mallory dave erin frank
# dave's certificate is deliberately left out of the trust directory; mallory's is not mapped.
for user in alice bob mallory erin frank; do
  pam trust "${user}" "/work/pki/${user}/${PAM_TAG}.crt"
done
for user in alice bob dave erin frank; do
  pam map "${user}" "${user}"
done

# ── Success: certificate maps to the login, the KMS key signs the challenge ──
sign_ops() { { grep -c '\[Sign\]' "${KMS_LOG_FILE}" || true; }; }
signs_before="$(sign_ops)"
pam auth alice
signs_after="$(sign_ops)"
if [ "${signs_after}" -le "${signs_before}" ]; then
  echo "ERROR: no KMIP Sign operation reached the KMS during the PAM login" >&2
  exit 1
fi
echo "OK: alice authenticated; the KMS served $((signs_after - signs_before)) KMIP Sign operation(s)."
pam auth bob
echo "OK: bob authenticated."

# ── Failures ─────────────────────────────────────────────────────────────────
# pamtester must have run and PAM must have refused: a missing binary is not a refusal.
expect_denied() { # <reason> <expected pam_pkcs11 message> <pam auth args...>
  local reason="$1" message="$2" output
  shift 2
  if output="$(pam auth "$@" 2>&1)"; then
    echo "ERROR: PAM login unexpectedly succeeded: ${reason}" >&2
    exit 1
  fi
  echo "${output}"
  if ! grep -q "performing operation - authenticate" <<<"${output}"; then
    echo "ERROR: pamtester did not run: ${output}" >&2
    exit 1
  fi
  if ! grep -q "${message}" <<<"${output}"; then
    echo "ERROR: PAM refused the login (${reason}) without the expected message '${message}'" >&2
    exit 1
  fi
  echo "OK: denied: ${reason}"
}
expect_denied "carol has no certificate in the KMS" "No matching certificate found" carol
expect_denied "mallory's trusted certificate is not mapped to any login" "No matching certificate found" mallory
expect_denied "dave's mapped certificate is not in the trust directory" "No matching certificate found" dave
expect_denied "alice's certificate is expired (clock moved 60 days ahead)" "Certificate has expired" alice "+60 days"

# Revocation in the KMS: the module stops serving the object or refuses to sign with it.
"$(get_ckms_bin)" certificates revoke --certificate-id "${CERT_ID[erin]}" "pam test"
expect_denied "erin's certificate is revoked in the KMS" "No matching certificate found" erin
"$(get_ckms_bin)" rsa keys revoke --key-id "${KEY_ID[frank]}" "pam test"
expect_denied "frank's private key is revoked in the KMS" "Signing failed" frank
pam auth alice
echo "OK: alice is still accepted after the revocations of other users."

# ── Negative control: without the KMS nobody can log in ─────────────────────
kms_stop
# shortcut: pam_pkcs11 (0.6.12 in bookworm, still on upstream master) ignores a failed
# get_certificate_list() and loops over an uninitialized count, so with the KMS stopped it refuses or
# dereferences NULL; accept only that crash, drop it when the image ships a fixed pam_pkcs11.
module_errors() { # no log file counts as 0
  local count
  count="$(in_container grep -c 'C_FindObjectsInit:' /root/.cosmian/cosmian-pkcs11.log 2>/dev/null || true)"
  echo "${count:-0}"
}
errors_before="$(module_errors)"
status=0
output="$(pam auth alice 2>&1)" || status=$?
echo "${output}"
if [ "${status}" -eq 0 ]; then
  echo "ERROR: PAM login unexpectedly succeeded: the KMS is stopped" >&2
  exit 1
fi
if ! grep -q "performing operation - authenticate" <<<"${output}"; then
  echo "ERROR: pamtester did not run: ${output}" >&2
  exit 1
fi
# gdb reports "Program received signal" or, once the module has started threads, "Thread N ... received signal".
crash_frame="$(awk '/received signal SIGSEGV/ { crashed = 1 } crashed && /^#0 / { print; exit }' <<<"${output}")"
if ! grep -q "received signal" <<<"${output}" && grep -q "No matching certificate found" <<<"${output}"; then
  echo "OK: denied: the KMS is stopped"
elif [ "${status}" -eq 139 ] && grep -Eq 'in pam_sm_authenticate \(\) from .*/pam_pkcs11\.so' <<<"${crash_frame}"; then
  echo "OK: denied: the KMS is stopped (pam_pkcs11 crashed on its NULL certificate list, upstream bug)"
else
  echo "ERROR: with the KMS stopped, PAM neither refused with 'No matching certificate found' nor hit the known pam_pkcs11 crash (exit ${status})" >&2
  exit 1
fi
if [ "$(module_errors)" -le "${errors_before}" ]; then
  echo "ERROR: libcosmian_pkcs11 logged no C_FindObjectsInit error with the KMS stopped" >&2
  exit 1
fi

echo "========================================="
echo "pam_pkcs11 PKCS#11 integration test passed!"
echo "========================================="
