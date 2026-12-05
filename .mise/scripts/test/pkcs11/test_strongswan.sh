#!/usr/bin/env bash
# strongSwan IKEv2 + Cosmian KMS PKCS#11 integration test (issue #849)
#
# Proves that two strongSwan peers establish an IKEv2 security association authenticated by
# certificates whose private keys exist only in the KMS:
#
#   charon (left ns)  --IKEv2, RSA signature-->  charon (right ns)
#      \--pkcs11 plugin--> libcosmian_pkcs11 --KMIP Sign--> KMS (host)   (and the same on the right)
#
#   1. A KMS (test_data fixtures) creates two RSA-2048 key pairs and a self-signed certificate for each.
#   2. A Linux container (Dockerfile next to this script: strongSwan with its pkcs11 plugin, iproute2,
#      socat, a Rust toolchain) builds libcosmian_pkcs11.so and runs strongswan/strongswan_peers.sh:
#      two charon-systemd daemons, one per network namespace. Each `swanctl.conf` secret is a
#      `token` section (CKA_ID of the KMS key) and its certificate is a public file: no private key
#      is on disk.
#   3. The left peer initiates; the IKE SA and its CHILD_SA must be ESTABLISHED/INSTALLED, the KMS
#      log must show the KMIP `Sign` operation(s) that served the IKE_AUTH exchanges, and pings
#      from left to right must cross the ESP tunnel.
#   4. With the KMS stopped, a new IKE SA cannot be established: the peers cannot sign without it.
#
# Constraints of the current provider stack, reflected in the configuration of strongswan_peers.sh:
#   - RSA PKCS#1 v1.5 signatures only (#1584): libcosmian_pkcs11 does not advertise RSA-PSS.
#   - libcosmian_pkcs11 does not survive fork() (#1583): charon-systemd never forks (the plain
#     `charon` binary daemonizes), and the namespaces' KMS traffic goes through a socat relay that
#     does not load the library.
#
# Needs Docker (network namespaces are Linux-only and need privileges); runs non-fips only.
#
# Usage:
#   mise run test:pkcs11:strongswan --variant non-fips
#   bash .mise/scripts/test/pkcs11/test_strongswan.sh --variant non-fips
set -euo pipefail
set -x

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
source "${SCRIPT_DIR}/../../../lib/pkcs11_tls.sh"

init_build_env "$@"
setup_test_logging

if [ "${VARIANT}" != "non-fips" ]; then
  echo "Note: strongSwan PKCS#11 tests force the non-fips variant (the PKCS#11 library is built non-fips)."
fi
VARIANT="non-fips"
# shellcheck disable=SC2034  # read by kms_build_server/kms_build_cli (.mise/lib/kms_build.sh)
FEATURES_FLAG=(--features non-fips)

echo "========================================="
echo "Running strongSwan IKEv2 PKCS#11 integration test"
echo "========================================="

require_cmd docker "docker is required: strongSwan runs in a Linux container with network namespaces."
require_cmd openssl
require_cmd python3

# The KMS runs on the host; only ckms (provisioning) is needed here, the PKCS#11 library is built for
# Linux in the container.
kms_build_server
kms_build_cli

REPO_ROOT="$(get_repo_root)"
WORK_DIR="$(mktemp -d /tmp/kms-strongswan-pkcs11-XXXXXX)"
PKI_DIR="${WORK_DIR}/pki"
CONTAINER="kms-strongswan-$$"
IMAGE="kms-strongswan-test"
# Named volume: cargo registry, rustup toolchain and the Linux build, kept between runs.
CACHE_VOLUME="kms-strongswan-cache"
in_container() { docker exec "${CONTAINER}" "$@"; }
cleanup() {
  docker exec "${CONTAINER}" chown -R "$(id -u):$(id -g)" /work 2>/dev/null || true
  docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
  kms_stop || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT INT TERM

# ── KMS, two key pairs and two certificates ──────────────────────────────────
# From the container the host KMS is reached through host.docker.internal: Docker Desktop forwards it
# to the host's loopback, on Linux the KMS must listen on the docker bridge, so on all interfaces.
if [ "$(uname)" = "Linux" ]; then PKCS11_TLS_KMS_HOST=0.0.0.0; fi
export PKCS11_TLS_KMS_HOST
pkcs11_tls_start_kms "${WORK_DIR}"
export PKCS11_TLS_CERT_EKU="serverAuth,clientAuth"
PKCS11_TLS_CERT_CN=left.strongswan.test PKCS11_TLS_CERT_SAN="DNS:left.strongswan.test,IP:10.99.0.2" \
  pkcs11_tls_provision_key_cert left "${PKI_DIR}"
LEFT_KEY_ID="${PKCS11_TLS_KEY_ID}"
PKCS11_TLS_CERT_CN=right.strongswan.test PKCS11_TLS_CERT_SAN="DNS:right.strongswan.test,IP:10.99.0.3" \
  pkcs11_tls_provision_key_cert right "${PKI_DIR}"
RIGHT_KEY_ID="${PKCS11_TLS_KEY_ID}"
echo "KMS private key ids (PKCS#11 CKA_ID): left=${LEFT_KEY_ID} right=${RIGHT_KEY_ID}"

# No private key material is on disk: the peers hold only certificates.
if grep -rq "PRIVATE KEY" "${PKI_DIR}"; then
  echo "ERROR: a private key was written to ${PKI_DIR}" >&2
  exit 1
fi

# The peers reach the KMS through the bridge address of the container (see strongswan_peers.sh).
cp "${KMS_CKMS_CONF}" "${WORK_DIR}/ckms-peers.toml"
_pkcs11_tls_set_toml_value "${WORK_DIR}/ckms-peers.toml" server_url "\"http://10.99.0.1:${KMS_PORT}\""

# ── Linux environment and libcosmian_pkcs11.so ───────────────────────────────
docker build -q -t "${IMAGE}" "${SCRIPT_DIR}/strongswan" >/dev/null
docker volume create "${CACHE_VOLUME}" >/dev/null
docker run -d --name "${CONTAINER}" --privileged -w /src --add-host host.docker.internal:host-gateway \
  -v "${REPO_ROOT}:/src:ro" -v "${CACHE_VOLUME}:/cache" -v "${WORK_DIR}:/work" -e CARGO_TARGET_DIR=/cache/target \
  "${IMAGE}" sleep infinity >/dev/null
# The first run compiles OpenSSL and the workspace (tens of minutes); the volume makes later runs incremental.
in_container bash /src/.mise/scripts/test/pkcs11/strongswan/build_pkcs11_lib.sh /work/lib

# ── Two peers in two network namespaces ──────────────────────────────────────
peers_env=(-e WORK_DIR=/work -e PKCS11_LIB=/work/lib/libcosmian_pkcs11.so -e "KMS_RELAY=host.docker.internal:${KMS_PORT}"
  -e "KMS_PORT=${KMS_PORT}" -e "LEFT_KEY_ID=${LEFT_KEY_ID}" -e "RIGHT_KEY_ID=${RIGHT_KEY_ID}")
peers() { docker exec "${peers_env[@]}" "${CONTAINER}" /src/.mise/scripts/test/pkcs11/strongswan/strongswan_peers.sh "$@"; }
dump_logs() {
  in_container bash -c 'tail -n 60 /run/strongswan-test/*/charon.log /run/strongswan-test/*/charon.stdout' >&2 || true
}
peers setup || {
  dump_logs
  exit 1
}

# One process per peer: charon-systemd must not have forked (#1583).
for pid in $(peers pids); do
  if [ -n "$(in_container pgrep -P "${pid}" || true)" ]; then
    echo "ERROR: a charon process forked a child; libcosmian_pkcs11 requires a single process (#1583)" >&2
    exit 1
  fi
done

# ── IKEv2 SA authenticated with KMS-held keys ────────────────────────────────
sign_ops() { { grep -c '\[Sign\]' "${KMS_LOG_FILE}" || true; }; }
signs_before="$(sign_ops)"

peers up || {
  dump_logs
  exit 1
}
sas="$(peers list)"
echo "${sas}"
echo "${sas}" | grep -q "ESTABLISHED" || {
  echo "ERROR: no ESTABLISHED IKE SA" >&2
  exit 1
}
echo "${sas}" | grep -q "INSTALLED" || {
  echo "ERROR: no INSTALLED CHILD_SA" >&2
  exit 1
}
echo "${sas}" | grep -q "right.strongswan.test" || {
  echo "ERROR: peer not authenticated as right.strongswan.test" >&2
  exit 1
}

signs_after="$(sign_ops)"
if [ "${signs_after}" -le "${signs_before}" ]; then
  echo "ERROR: no KMIP Sign operation reached the KMS during IKE_AUTH" >&2
  exit 1
fi
echo "OK: IKEv2 SA established with KMS-held keys; the KMS served $((signs_after - signs_before)) KMIP Sign operation(s)."

# The CHILD_SA carries traffic: pings from left to right go through the ESP tunnel.
peers ping
peers list | grep -Eq '^ *out .* [1-9][0-9]* bytes' || {
  echo "ERROR: no ESP traffic counted on the CHILD_SA" >&2
  exit 1
}
echo "OK: ICMP traffic crossed the ESP tunnel."

# ── Negative control: without the KMS the peers cannot authenticate ──────────
peers down
kms_stop
if failure="$(peers up 2>&1)"; then
  echo "ERROR: an IKE SA was established with the KMS stopped" >&2
  exit 1
fi
echo "${failure}" | tail -n 5
echo "OK: with the KMS stopped, no IKE SA can be established."

echo "========================================="
echo "strongSwan IKEv2 PKCS#11 integration test passed!"
echo "========================================="
