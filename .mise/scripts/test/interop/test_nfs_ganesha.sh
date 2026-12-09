#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# test_nfs_ganesha.sh — NFS-Ganesha kmip_fscrypt plugin ↔ Cosmian KMS
#
# NFS-Ganesha's kmip_fscrypt plugin fetches a symmetric key from a KMIP server (KMIP Get over
# mutual TLS) and binds it, as fscrypt master key, to the root directory of a CephFS export. The
# test runs a real single-node Ceph cluster and a real Ganesha (built from source, see
# .mise/scripts/docker/nfs_ganesha/Dockerfile) in one container, against a KMS on the host:
#
#   1. fresh directory + KMS key K1    → "keyset success": the plugin Got K1 and the export root became encrypted
#   2. Ganesha restart with K1         → "keyset success": the same key unlocks the encrypted root
#   3. Ganesha restart with key K2     → "existing policy mismatch": the export is refused
#   4. Ganesha restart with unknown id → key not found in the KMS: the export is refused
#   5. Ganesha restart with no key     → no KMIP request; V15.13 reports "no encryption support" and still attaches
#      the export (the check is a no-op on CephFS), so a key must always be configured
#   The KMS log must show the KMIP Get of K1 and K2 by the plugin's client certificate.
#
# Keys are *imported* rather than generated: a KMS-generated key carries a "Random Number
# Generator" attribute that libkmip (used by Ganesha) fails to decode (it expects a text string,
# KMIP 1.4 defines a structure), so Get on such a key fails inside the plugin.
#
# Prerequisites: Docker (the image is built on first use; layers are cached).
# Optional environment variables: KMS_KMIP_PORT, KMS_HTTP_PORT, NFS_GANESHA_CONTAINER.
# ──────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=.mise/scripts/common.sh
source "${MISE_CONFIG_ROOT:-.}/.mise/scripts/common.sh"
# shellcheck source=.mise/lib/kms_server.sh
source "${MISE_CONFIG_ROOT:-.}/.mise/lib/kms_server.sh"
# shellcheck source=.mise/lib/kms_build.sh
source "${MISE_CONFIG_ROOT:-.}/.mise/lib/kms_build.sh"
REPO_ROOT=$(get_repo_root "$SCRIPT_DIR")

init_build_env "$@"
setup_test_logging

: "${NFS_GANESHA_CONTAINER:=kms-nfs-ganesha-test}"
: "${KMS_KMIP_PORT:=$(kms_pick_free_port)}"
: "${KMS_HTTP_PORT:=$(kms_pick_free_port)}"
IMAGE=cosmian-kms-nfs-ganesha-test
# The KMS runs on the host; the container reaches it through host.docker.internal and verifies the
# server certificate against its CN.
KMS_HOST_FROM_CONTAINER=host.docker.internal
KMS_SERVER_NAME=kmserver.acme.com

CERT_DIR="${REPO_ROOT}/test_data/certificates/client_server"
CA_CERT="${CERT_DIR}/ca/ca.crt"
CLIENT_CERT="${CERT_DIR}/owner/owner.client.acme.com.crt"
CLIENT_KEY="${CERT_DIR}/owner/owner.client.acme.com.key"

WORK_DIR="$(mktemp -d -t kms-nfs-ganesha-XXXXXX)"
KMS_LOG="${WORK_DIR}/kms.log"

require_cmd docker "Docker is required to run NFS-Ganesha and Ceph."
require_cmd openssl "openssl is required to generate the test keys."

# shellcheck disable=SC2317,SC2329
cleanup() {
  set +e
  echo "--- Cleanup ---"
  docker rm -f "${NFS_GANESHA_CONTAINER}" >/dev/null 2>&1
  kms_stop
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT INT TERM

# From rule://test-configs section 3: fails when the key is absent from the fixture.
set_toml_value() { # <file> <key> <already-quoted-value>
  grep -qE "^$2 *= " "$1" || print_error "key '$2' missing in $1"
  sed -E "s|^($2 *= *).*|\1$3|" "$1" >"$1.tmp" && mv "$1.tmp" "$1"
}

fail() {
  echo "ERROR: $*" >&2
  echo "--- KMS log (tail) ---" >&2
  tail -n 40 "${KMS_LOG}" >&2 || true
  exit 1
}

# expect <label> <output> <regex>: the scenario output must match the regex.
expect() {
  if grep -Eq "$3" <<<"$2"; then
    echo "  PASS: $1"
  else
    echo "$2" >&2
    fail "$1 (expected /$3/)"
  fi
}

# ── Step 1: image ─────────────────────────────────────────────────────────────
echo "==> Building the NFS-Ganesha + Ceph test image (cached after the first run)…"
docker build -t "${IMAGE}" "${REPO_ROOT}/.mise/scripts/docker/nfs_ganesha"

# ── Step 2: KMS with an mTLS KMIP socket ──────────────────────────────────────
# Complete fixtures from test_data; only scalar values (ports, paths) change. The fixture's relative
# certificate paths are resolved from the repository root. The KMIP socket binds 0.0.0.0 (fixture
# default): the container reaches the host through the Docker gateway, not loopback.
cd "${REPO_ROOT}"
KMS_CONFIG_FILE="${WORK_DIR}/kms.toml"
KMS_URL="https://127.0.0.1:${KMS_HTTP_PORT}"
mkdir -p "${WORK_DIR}/kms-data" "${WORK_DIR}/workspace" "${WORK_DIR}/tmp"
cp "${REPO_ROOT}/test_data/configs/server/tls/mtls_kmip_socket.toml" "${KMS_CONFIG_FILE}"
set_toml_value "${KMS_CONFIG_FILE}" port "${KMS_HTTP_PORT}"
set_toml_value "${KMS_CONFIG_FILE}" socket_server_port "${KMS_KMIP_PORT}"
set_toml_value "${KMS_CONFIG_FILE}" sqlite_path "\"${WORK_DIR}/kms-data\""
set_toml_value "${KMS_CONFIG_FILE}" root_data_path "\"${WORK_DIR}/workspace\""
set_toml_value "${KMS_CONFIG_FILE}" tmp_path "\"${WORK_DIR}/tmp\""

echo "==> Building and starting the KMS (${VARIANT_NAME})…"
kms_build_server "${FEATURES_FLAG[@]}"
kms_build_cli "${FEATURES_FLAG[@]}"
CKMS_BIN="$(get_ckms_bin)"
# Not kms_start_from_bin: its readiness probe sends no client certificate, which an mTLS server refuses.
RUST_LOG="cosmian_kms_server=info,cosmian_kmip=warn" "$(get_kms_bin)" --config "${KMS_CONFIG_FILE}" >"${KMS_LOG}" 2>&1 &
# shellcheck disable=SC2034 # KMS_PID is read by kms_stop
KMS_PID=$!
_wait_for_port 127.0.0.1 "${KMS_HTTP_PORT}" 60 || fail "KMS did not become ready"

import_key() {
  local uid=$1 file="${WORK_DIR}/$1.bin"
  openssl rand -out "${file}" 32
  "${CKMS_BIN}" -c test_data/configs/client/cert_owner.toml --url "${KMS_URL}" \
    sym keys import -f aes "${file}" "${uid}" >"${WORK_DIR}/import.log" 2>&1 ||
    {
      cat "${WORK_DIR}/import.log" >&2
      fail "could not import ${uid}"
    }
}
KEY_1="nfs-ganesha-fscrypt-key-1"
KEY_2="nfs-ganesha-fscrypt-key-2"
import_key "${KEY_1}"
import_key "${KEY_2}"

# ── Step 3: Ceph + Ganesha container ──────────────────────────────────────────
echo "==> Starting the container and bootstrapping Ceph (CephFS)…"
docker rm -f "${NFS_GANESHA_CONTAINER}" >/dev/null 2>&1 || true
docker run -d --name "${NFS_GANESHA_CONTAINER}" --add-host host.docker.internal:host-gateway "${IMAGE}" >/dev/null
docker exec "${NFS_GANESHA_CONTAINER}" mkdir -p /kmip
docker cp "${CA_CERT}" "${NFS_GANESHA_CONTAINER}:/kmip/ca.crt"
docker cp "${CLIENT_CERT}" "${NFS_GANESHA_CONTAINER}:/kmip/client.crt"
docker cp "${CLIENT_KEY}" "${NFS_GANESHA_CONTAINER}:/kmip/client.key"
if ! docker exec "${NFS_GANESHA_CONTAINER}" ceph_cluster.sh >"${WORK_DIR}/ceph.log" 2>&1; then
  cat "${WORK_DIR}/ceph.log" >&2
  fail "Ceph bootstrap failed"
fi

scenario() {
  docker exec "${NFS_GANESHA_CONTAINER}" ganesha_scenario.sh \
    "${KMS_HOST_FROM_CONTAINER}" "${KMS_KMIP_PORT}" "${KMS_SERVER_NAME}" "$@"
}

# ── Step 4: scenarios ─────────────────────────────────────────────────────────
echo
echo "==> 1. Fresh directory, key ${KEY_1}: the plugin fetches it and encrypts the export root…"
OUT=$(scenario "${KEY_1}")
expect "keyset succeeded" "${OUT}" "keyset success: kmip_key_id = ${KEY_1}, export = 1"

echo "==> 2. Restart with the same key: the encrypted root is unlocked…"
OUT=$(scenario "${KEY_1}")
expect "same key accepted" "${OUT}" "keyset success: kmip_key_id = ${KEY_1}, export = 1"

echo "==> 3. Restart with a different key ${KEY_2}: the export must be refused…"
OUT=$(scenario "${KEY_2}")
expect "policy mismatch reported" "${OUT}" "keyset failed: kmip_key_id = ${KEY_2}.*existing policy mismatch"
expect "export refused" "${OUT}" "Root callbacks failed, ExportId=1"

echo "==> 4. Restart with a key id unknown to the KMS: the export must be refused…"
OUT=$(scenario "no-such-key")
expect "unknown key reported" "${OUT}" "result is not success"
expect "export refused" "${OUT}" "Root callbacks failed, ExportId=1"

echo "==> 5. Restart with no key on the encrypted root: no KMIP request, documented caveat…"
OUT=$(scenario)
expect "no key fetched, not verified by Ganesha" "${OUT}" "no kmip key; no encryption support passes muster"

# ── Step 5: the KMS served the plugin ─────────────────────────────────────────
echo
echo "==> KMS side: KMIP Get requests from the plugin's client certificate…"
for key in "${KEY_1}" "${KEY_2}"; do
  grep -q "kmip_binary:get.*uid=\"${key}\" user=\"owner.client@acme.com\"" "${KMS_LOG}" ||
    fail "no KMIP Get of ${key} in the KMS log"
  echo "  PASS: Get ${key} served over the KMIP socket"
done

echo
echo "==> PASS: NFS-Ganesha kmip_fscrypt fetched fscrypt keys from the KMS and enforced them on CephFS."
