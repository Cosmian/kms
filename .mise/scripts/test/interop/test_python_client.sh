#!/usr/bin/env bash
# Build the `cosmian-kms` wheel (crate/clients/python), install it in a throwaway virtualenv and run
# its pytest suite against a locally launched non-FIPS Cosmian KMS (the tests start the server themselves).
#
# Usage: bash test_python_client.sh [--variant non-fips] [--link static|dynamic]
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

print_status "Building the KMS server (non-fips)…"
(cd "${REPO_ROOT}" && cargo build --bin cosmian_kms --features non-fips)

print_status "Installing maturin and pytest (hash-locked)…"
"${PYTHON}" -m venv "${WORK_DIR}/venv"
"${WORK_DIR}/venv/bin/pip" install --quiet --require-hashes \
  -r "${SCRIPT_DIR}/requirements-python-client.txt"

print_status "Building the wheel…"
"${WORK_DIR}/venv/bin/maturin" build \
  --manifest-path "${REPO_ROOT}/crate/clients/python/Cargo.toml" --out "${WORK_DIR}/wheels"
"${WORK_DIR}/venv/bin/pip" install --quiet --no-index --find-links "${WORK_DIR}/wheels" cosmian-kms

print_status "Running the pytest suite…"
# Run from the tests directory so that the installed wheel, not the source package, is imported.
(cd "${REPO_ROOT}/crate/clients/python/tests" &&
  KMS_BIN="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}/debug/cosmian_kms" \
    "${WORK_DIR}/venv/bin/python" -m pytest -v .)
