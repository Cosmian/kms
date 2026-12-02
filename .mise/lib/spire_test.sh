#!/usr/bin/env bash
# .mise/lib/spire_test.sh — Shared helpers for SPIRE integration test suites.
#
# Provides:
#   spire_listener_pids     — find PIDs listening on a TCP port via lsof
#   spire_port_listening    — test if a TCP port is currently listening
#   spire_wait_port_closed  — wait until a TCP port is no longer listening
#   spire_stop_port         — terminate any listener on a TCP port
#   spire_reset_state       — wipe SPIRE containers, volumes, temp DB and configs
#   spire_ensure_certs      — generate test TLS certificates if missing
#   spire_build_auth_verifier — build auth_verifier binary and return path
#   spire_write_api_token_conf — create the KMS API-token key, write a token ckms conf
#   spire_set_toml_value    — substitute the value of an existing key in a copied fixture
#
# Requires:
#   .mise/lib/common.sh (sourced automatically if needed)

# ── Guard against double-sourcing ─────────────────────────────────────────────
[ -n "${_MISE_SPIRE_TEST_SH_LOADED:-}" ] && return 0
_MISE_SPIRE_TEST_SH_LOADED=1

_SPIRE_TEST_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${_MISE_COMMON_SH_LOADED:-}" ]; then
  # shellcheck disable=SC1091
  source "${_SPIRE_TEST_LIB_DIR}/common.sh"
fi

# Find PIDs listening on a TCP port using lsof (cross-platform macOS + Linux).
spire_listener_pids() {
  local port="$1"
  lsof -ti tcp:"${port}" 2>/dev/null | sort -u || true
}

# Check if a TCP port is currently listening.
spire_port_listening() {
  local port="$1"
  lsof -i tcp:"${port}" -sTCP:LISTEN 2>/dev/null | grep -q . 2>/dev/null
}

# Wait until a TCP port is closed.
spire_wait_port_closed() {
  local port="$1" timeout_secs="${2:-10}" elapsed=0
  while spire_port_listening "${port}"; do
    if [[ "${elapsed}" -ge "${timeout_secs}" ]]; then
      return 1
    fi
    sleep 1
    elapsed=$((elapsed + 1))
  done
}

# Terminate any listener on a given port. Tries SIGTERM, then SIGKILL.
spire_stop_port() {
  local port="$1" label="${2:-listener}" pids pid
  pids="$(spire_listener_pids "${port}")"
  pids="$(echo "${pids}" | tr -d ' ' | grep -v '^$' || true)"
  [[ -z "${pids}" ]] && return 0

  local pid_list
  pid_list="$(echo "${pids}" | tr '\n' ',' | sed 's/,$//')"
  print_info "Stopping stale ${label} on port ${port}: ${pid_list}"
  while IFS= read -r pid; do
    [[ -n "${pid}" ]] && kill "${pid}" 2>/dev/null || true
  done <<<"${pids}"

  if spire_wait_port_closed "${port}" 10; then
    return 0
  fi

  print_info "Port ${port} still busy after SIGTERM; forcing down..."
  while IFS= read -r pid; do
    [[ -n "${pid}" ]] && kill -9 "${pid}" 2>/dev/null || true
  done <<<"${pids}"

  spire_wait_port_closed "${port}" 5 ||
    print_error "Port ${port} is still in use after stopping ${label}."
}

# Reset Docker containers, volumes, and temporary files created by SPIRE suites.
spire_reset_state() {
  local auth_db="${1:-/tmp/auth-verifier-spire.db}"
  local secrets_env="${2:-/tmp/spire-secrets.env}"

  spire_stop_port 8443 "auth-verifier"
  spire_stop_port 9998 "KMS"
  spire_stop_port 8088 "jwks-server"
  if ! docker ps >/dev/null 2>&1; then
    if [[ "$(uname -s)" == "Darwin" ]]; then
      open -a Docker 2>/dev/null || true
      for _ in $(seq 1 30); do
        docker ps >/dev/null 2>&1 && break
        sleep 1
      done
    fi
  fi

  docker compose --profile spire down --volumes --remove-orphans 2>/dev/null || true
  rm -f "${auth_db}" "${auth_db}-wal" "${auth_db}-shm" 2>/dev/null || true
  rm -f "${secrets_env}" /tmp/spire-join-token.txt 2>/dev/null || true
  rm -rf /tmp/spire-agent-config-* 2>/dev/null || true
  rm -f /tmp/spire-server-*.log 2>/dev/null || true
}

# Ensure TLS certificates exist in test_data/spire/certs.
spire_ensure_certs() {
  local test_data="$1"
  if [[ ! -f "${test_data}/certs/ca.crt" || ! -f "${test_data}/certs/jwt.key.pem" ]]; then
    print_info "Generating test TLS certificates..."
    bash "${test_data}/certs/generate-test-certs.sh"
  fi
}

# Build auth_verifier and echo the binary path.
#
# Callers invoke this inside `$(...)`, where `set -e` is not inherited, so every
# step reports failure explicitly: a failed build must never fall back to a stale
# `target/debug/auth_verifier`. `print_error` exits the command-substitution
# subshell with status 1, which the caller's `VAR="$(...)"` assignment propagates.
spire_build_auth_verifier() {
  local repo_root="$1"
  local manifest="${repo_root}/authentication/Cargo.toml"
  cargo build --manifest-path "${manifest}" --bin auth_verifier >&2 ||
    print_error "cargo build of auth_verifier failed (${manifest})"
  local target_dir bin
  target_dir="$(cd "${repo_root}/authentication" && cargo metadata --no-deps --format-version 1 |
    python3 -c "import sys,json; m=json.load(sys.stdin); print(m['target_directory'])")" ||
    print_error "cannot determine the cargo target directory of ${manifest}"
  [[ -n "${target_dir}" ]] || print_error "empty cargo target directory for ${manifest}"
  bin="${target_dir}/debug/auth_verifier"
  [[ -x "${bin}" ]] || print_error "auth-verifier binary not found after build: ${bin}"
  echo "${bin}"
}

# Key uid of the API token: must equal `api_token_id` in test_data/spire/config/kms.toml.
SPIRE_API_TOKEN_ID="spire-api-token"

# Create the API-token key (as the admin mTLS identity) and write a ckms conf that
# authenticates with it. The KMS maps a valid API token to `default_username`
# (AuthMethod::ApiToken), the only external path that may act as `default_username`;
# the PKI CA key must be owned by that identity (routes/spire/pki.rs). The server
# reads `api_token_id` per request, so the key may be created after the KMS started.
# Usage: spire_write_api_token_conf <kms_url> <admin_ckms_conf>
# Prints the path of the token conf (written next to the admin conf, removed with it).
# Like spire_build_auth_verifier, call it as `VAR="$(...)"`: failures exit the subshell.
spire_write_api_token_conf() {
  local url="$1" admin_conf="$2" repo_root token token_conf
  token="$(openssl rand -base64 32 | tr -d '\n')"
  "$(get_ckms_bin)" --conf-path "${admin_conf}" --accept-invalid-certs \
    sym keys create --bytes-b64 "${token}" "${SPIRE_API_TOKEN_ID}" >&2 ||
    print_error "cannot create the API-token key '${SPIRE_API_TOKEN_ID}'"
  repo_root="$(get_repo_root)"
  token_conf="$(dirname "${admin_conf}")/ckms-api-token.toml"
  cp "${repo_root}/test_data/configs/client/spire_api_token.toml" "${token_conf}" ||
    print_error "cannot copy the SPIRE API-token client config fixture"
  spire_set_toml_value "${token_conf}" server_url "\"${url}\""
  spire_set_toml_value "${token_conf}" access_token "\"${token}\""
  echo "${token_conf}"
}

# Substitute the value of a key that already exists in a copied config fixture
# (test-configs.instructions.md section 3); exits when the key is absent.
# Usage: spire_set_toml_value <file> <key> <already-quoted-value>
spire_set_toml_value() {
  local file="$1" key="$2" value="$3" temp_file
  temp_file="${file}.tmp"
  grep -qE "^${key} *= " "${file}" ||
    print_error "key '${key}' missing from config fixture ${file}"
  if ! sed -E "s|^(${key} *= *).*|\1${value}|" "${file}" >"${temp_file}"; then
    print_error "cannot update '${key}' in config ${file}"
  fi
  if ! mv "${temp_file}" "${file}"; then
    print_error "cannot replace config ${file}"
  fi
}
