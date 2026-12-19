#!/usr/bin/env bash
# Release and commit signing with keys held by the KMS (issue #1386)
#
# Proves that git commits and tags, an apt repository and an RPM package are signed by keys that
# never leave the KMS, and that each signature verifies with public material only:
#
#   gpg / rpmsign / git / apt tooling --> gpg-agent --> gnupg-pkcs11-scd --> libcosmian_pkcs11 --KMIP--> KMS (host)
#   git (gpg.format=ssh) --> ssh-keygen -Y sign --> ssh-agent --> ssh-pkcs11-helper --> libcosmian_pkcs11 --> KMS
#
#   1. A KMS (test_data fixtures) creates two RSA-2048 key pairs with self-signed certificates (the
#      "release" key and an "other" key, each under its own KMS tag) and two ECDSA P-256 SSH keys.
#      No private key is written to disk.
#   2. A Linux container (Dockerfile next to this script: gnupg-pkcs11-scd, GnuPG, git, OpenSSH, apt
#      and rpm tooling, a Rust toolchain) builds libcosmian_pkcs11.so and signs through the stack above.
#   3. Success: a git commit and tag (GnuPG and SSH), an apt repository (InRelease and Release.gpg)
#      and an RPM (rpmsign) are signed and verify; the KMS log shows a KMIP `Sign` for each.
#   4. Failures, each of which must be refused: a tampered commit, tag, repository file and RPM,
#      verification with another key, signing with a private key revoked in the KMS, and finally
#      signing with the KMS stopped.
#
# Constraints of the current provider stack:
#   - gpg-agent and ssh-agent start the module in a process of their own and never fork() after loading it:
#     libcosmian_pkcs11 does not survive fork() (#1583).
#   - Only RSA PKCS#1 v1.5 and ECDSA signatures are used; RSA-PSS is not advertised (#1584).
#   - The module lists the certificates tagged gnupg-card (or $COSMIAN_PKCS11_GNUPG_KEY_TAG) and the
#     keys tagged ssh-auth.
#
# Needs Docker; runs non-fips only.
#
# Usage:
#   mise run test:pkcs11:release-signing --variant non-fips
#   bash .mise/scripts/test/pkcs11/test_release_signing.sh --variant non-fips
set -euo pipefail
set -x

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
source "${SCRIPT_DIR}/../../../lib/pkcs11_tls.sh"

init_build_env "$@"
setup_test_logging

if [ "${VARIANT}" != "non-fips" ]; then
  echo "Note: release signing tests force the non-fips variant (the PKCS#11 library is built non-fips)."
fi
VARIANT="non-fips"
# shellcheck disable=SC2034  # read by kms_build_server/kms_build_cli (.mise/lib/kms_build.sh)
FEATURES_FLAG=(--features non-fips)

echo "========================================="
echo "Running release and commit signing PKCS#11 integration test"
echo "========================================="

require_cmd docker "docker is required: GnuPG, gnupg-pkcs11-scd, git, apt and rpm run in a Linux container."
require_cmd openssl
require_cmd python3

# The KMS runs on the host; only ckms (provisioning) is needed here, the PKCS#11 library is built for
# Linux in the container.
kms_build_server
kms_build_cli

REPO_ROOT="$(get_repo_root)"
CKMS_BIN="$(get_ckms_bin)"
WORK_DIR="$(mktemp -d /tmp/kms-release-signing-XXXXXX)"
PKI_DIR="${WORK_DIR}/pki"
CONTAINER="kms-release-signing-$$"
IMAGE="kms-release-signing-test"
# Named volume: cargo registry, rustup toolchain and the Linux build, kept between runs and shared
# with test_strongswan.sh (same toolchain, same library).
CACHE_VOLUME="kms-strongswan-cache"
RUN_SCRIPT=/src/.mise/scripts/test/pkcs11/release_signing/release_signing_run.sh
in_container() { docker exec "${CONTAINER}" "$@"; }
cleanup() {
  docker exec "${CONTAINER}" chown -R "$(id -u):$(id -g)" /work 2>/dev/null || true
  docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
  kms_stop || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT INT TERM

# ── KMS and the keys ─────────────────────────────────────────────────────────
# From the container the host KMS is reached through host.docker.internal: Docker Desktop forwards it
# to the host's loopback, on Linux the KMS must listen on the docker bridge, so on all interfaces.
if [ "$(uname)" = "Linux" ]; then PKCS11_TLS_KMS_HOST=0.0.0.0; fi
export PKCS11_TLS_KMS_HOST
pkcs11_tls_start_kms "${WORK_DIR}"
export PKCS11_TLS_CERT_EKU="codeSigning"
declare -A KEY_ID
# The KMS tag of an OpenPGP identity selects its certificate in gnupg-pkcs11-scd.
for signer in release other; do
  PKCS11_TLS_CERT_CN="${signer}" PKCS11_TLS_CERT_SAN="email:${signer}@release.test" pkcs11_tls_provision_key_cert "${signer}" "${PKI_DIR}/${signer}"
  KEY_ID[${signer}]="${PKCS11_TLS_KEY_ID}"
done
# SSH keys: every public key tagged ssh-auth is loaded by ssh-agent; keys 1 and 2 are the signer and the other key.
"${CKMS_BIN}" ec keys create --curve nist-p256 --tag ssh-auth
"${CKMS_BIN}" ec keys create --curve nist-p256 --tag ssh-auth

# No private key material is on disk: signing needs the KMS, verification only public certificates.
if grep -rq "PRIVATE KEY" "${PKI_DIR}"; then
  echo "ERROR: a private key was written to ${PKI_DIR}" >&2
  exit 1
fi

# The container reaches the KMS through host.docker.internal.
cp "${KMS_CKMS_CONF}" "${WORK_DIR}/ckms-release.toml"
_pkcs11_tls_set_toml_value "${WORK_DIR}/ckms-release.toml" server_url "\"http://host.docker.internal:${KMS_PORT}\""

# ── Linux environment and libcosmian_pkcs11.so ───────────────────────────────
docker build -q -t "${IMAGE}" "${SCRIPT_DIR}/release_signing" >/dev/null
docker volume create "${CACHE_VOLUME}" >/dev/null
docker run -d --name "${CONTAINER}" -w /src --add-host host.docker.internal:host-gateway \
  -v "${REPO_ROOT}:/src:ro" -v "${CACHE_VOLUME}:/cache" -v "${WORK_DIR}:/work" -e CARGO_TARGET_DIR=/cache/target \
  "${IMAGE}" sleep infinity >/dev/null
# The first run compiles OpenSSL and the workspace (tens of minutes); the volume makes later runs incremental.
in_container bash /src/.mise/scripts/test/pkcs11/strongswan/build_pkcs11_lib.sh /work/lib

rs() { docker exec -e WORK_DIR=/work -e PKCS11_LIB=/work/lib/libcosmian_pkcs11.so "${CONTAINER}" bash "${RUN_SCRIPT}" "$@"; }

# ── Signers: OpenPGP identities over KMS certificates, SSH keys in ssh-agent ──
rs setup-gpg release release
rs setup-gpg other other
rs setup-ssh

sign_ops() { { grep -c '\[Sign\]' "${KMS_LOG_FILE}" || true; }; }
# Runs a signing step and requires at least one KMIP Sign from it.
expect_signed() { # <what> <rs args...>
  local what="$1" before after
  shift
  before="$(sign_ops)"
  rs "$@"
  after="$(sign_ops)"
  if [ "${after}" -le "${before}" ]; then
    echo "ERROR: no KMIP Sign operation reached the KMS: ${what}" >&2
    exit 1
  fi
  echo "OK: ${what}; the KMS served $((after - before)) KMIP Sign operation(s)."
}
# The tool must have run and refused for the expected reason: a missing script or container is not a refusal.
expect_denied() { # <reason> <expected message (egrep)> <rs args...>
  local reason="$1" message="$2" output
  shift 2
  if output="$(rs "$@" 2>&1)"; then
    echo "ERROR: unexpectedly accepted: ${reason}" >&2
    exit 1
  fi
  echo "${output}"
  if ! grep -qE "${message}" <<<"${output}"; then
    echo "ERROR: refused (${reason}) without the expected message '${message}'" >&2
    exit 1
  fi
  echo "OK: denied: ${reason}"
}

# ── git: commits and tags, GnuPG and SSH ─────────────────────────────────────
expect_signed "git commit and tag signed with the GnuPG release key" git-sign gpg release
rs git-verify gpg release release
echo "OK: git verifies the GnuPG-signed commit and tag."
expect_denied "tampered GnuPG-signed commit and tag" "BAD signature" git-verify gpg release release tampered
expect_denied "GnuPG-signed commit checked against another key" "No public key" git-verify gpg release other

expect_signed "git commit and tag signed with SSH key 1" git-sign ssh 1
rs git-verify ssh 1 1
echo "OK: git verifies the SSH-signed commit and tag."
expect_denied "tampered SSH-signed commit and tag" "incorrect signature" git-verify ssh 1 1 tampered
expect_denied "SSH-signed commit checked against another key" "No principal matched" git-verify ssh 1 2

# ── apt: Release signed as InRelease and Release.gpg ─────────────────────────
expect_signed "apt repository signed with the release key" apt-sign release
rs apt-verify release release
echo "OK: apt accepts the signed repository."
expect_denied "tampered InRelease and Release" "BADSIG|not signed|invalid" apt-verify release release tampered
expect_denied "apt repository checked against another key" "NO_PUBKEY|not signed|public key is not available" apt-verify release other

# ── rpm: package signed by rpmsign ───────────────────────────────────────────
expect_signed "RPM signed with the release key" rpm-sign release
rs rpm-verify release release
echo "OK: rpm accepts the signed package."
expect_denied "tampered RPM payload" "digest: BAD" rpm-verify release release tampered
expect_denied "RPM checked against another key" "NOKEY" rpm-verify release other

# ── Revocation: a revoked private key cannot sign any more ───────────────────
expect_signed "the other key signs while it is valid" apt-sign other
"${CKMS_BIN}" rsa keys revoke --key-id "${KEY_ID[other]}" "release signing test"
expect_denied "the other key is revoked in the KMS" "signing failed" apt-sign other
expect_denied "the other key is revoked in the KMS (RPM)" "signing failed" rpm-sign other
expect_signed "the release key still signs after the revocation of the other key" apt-sign release

# ── Negative control: without the KMS nothing can be signed ──────────────────
kms_stop
expect_denied "KMS stopped: git commit (GnuPG)" "failed to sign the data" git-sign gpg release
expect_denied "KMS stopped: git commit (SSH)" "Couldn.t sign message" git-sign ssh 1
expect_denied "KMS stopped: apt repository" "signing failed" apt-sign release
expect_denied "KMS stopped: RPM" "signing failed" rpm-sign release

echo "========================================="
echo "Release and commit signing PKCS#11 integration test passed!"
echo "========================================="
