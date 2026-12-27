#!/usr/bin/env bash
# Build the `cosmian-kms` wheel (crate/clients/python), install it in a throwaway virtualenv and run
# its pytest suite against a locally launched Cosmian KMS of the given variant (the tests start the server
# themselves; KMS_VARIANT tells them which).
#
# Usage: bash test_python_client.sh [--variant fips|non-fips] [--link static|dynamic]
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
source "${SCRIPT_DIR}/../../common.sh"
REPO_ROOT=$(get_repo_root "$SCRIPT_DIR")

init_build_env "$@"
setup_test_logging

# The locked test tooling (pytest 9, iniconfig) needs Python >= 3.10; the wheel itself is abi3 (>= 3.9).
PYTHON=""
for candidate in python3 python3.13 python3.12 python3.11 python3.10; do
  if command -v "$candidate" >/dev/null 2>&1 &&
    "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    PYTHON=$(command -v "$candidate")
    break
  fi
done
[ -n "$PYTHON" ] || {
  print_error "Python >= 3.10 is required (set WITH_PYTHON=1 for nix-shell)."
  exit 1
}

WORK_DIR=$(mktemp -d /tmp/python-client-XXXXXX)
trap 'rm -rf "${WORK_DIR}"' EXIT

print_status "Building the KMS server (${VARIANT})…"
(cd "${REPO_ROOT}" && cargo build --bin cosmian_kms "${FEATURES_FLAG[@]+"${FEATURES_FLAG[@]}"}")

print_status "Installing maturin and pytest (hash-locked)…"
"${PYTHON}" -m venv "${WORK_DIR}/venv"
run_isolated "${WORK_DIR}/venv/bin/pip" install --quiet --require-hashes \
  -r "${SCRIPT_DIR}/requirements-python-client.txt"

print_status "Building the wheel…"
"${WORK_DIR}/venv/bin/maturin" build \
  --manifest-path "${REPO_ROOT}/crate/clients/python/Cargo.toml" --out "${WORK_DIR}/wheels"
"${WORK_DIR}/venv/bin/pip" install --quiet --no-index --find-links "${WORK_DIR}/wheels" cosmian-kms

# Python's own OpenSSL (hashlib) and the wheel's share the pytest process: under the Nix FIPS OPENSSL_CONF both
# load the same FIPS provider module and the wheel's OpenSSL is left with no ciphers. pytest runs without the Nix
# OpenSSL environment; only the server it starts, through this wrapper, keeps it.
KMS_WRAPPER="${WORK_DIR}/cosmian_kms"
{
  echo '#!/usr/bin/env bash'
  for var in LD_PRELOAD LD_LIBRARY_PATH OPENSSL_CONF OPENSSL_MODULES; do
    if [ -n "${!var:-}" ]; then printf 'export %s=%q\n' "$var" "${!var}"; fi
  done
  printf 'exec %q "$@"\n' "${CARGO_TARGET_DIR:-${REPO_ROOT}/target}/debug/cosmian_kms"
} >"${KMS_WRAPPER}"
chmod +x "${KMS_WRAPPER}"

print_status "Running the pytest suite…"
# Run from the tests directory so that the installed wheel, not the source package, is imported.
(cd "${REPO_ROOT}/crate/clients/python/tests" &&
  run_isolated env KMS_BIN="${KMS_WRAPPER}" KMS_VARIANT="${VARIANT}" \
    "${WORK_DIR}/venv/bin/python" -m pytest -v .)
