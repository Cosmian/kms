#!/usr/bin/env bash
# .mise/lib/common.sh — Shared helpers for all MISE tasks.
#
# Source this from any task file:
#   source "${MISE_CONFIG_ROOT:-.}/.mise/lib/common.sh"
#
# Provides:
#   Colors & printing:  RED GREEN YELLOW BLUE NC, print_header/status/warning/error/success/info
#   Environment:        kms_init_env, get_repo_root, require_cmd, require_node_version, has_cmd, has_env_vars,
#                       docker_ready, ensure_macos_sdk_env, ensure_macos_frameworks_ldflags,
#                       setup_test_logging, run_isolated, run_pnpm, wait_for_command,
#                       wait_for_port, compute_sha256
#   Test helpers:       set_toml_value, assert_contains, json_field,
#                       build_test_deps, run_db_tests, check_and_test_db

# ── Guard against double-sourcing ─────────────────────────────────────────────
[ -n "${_MISE_COMMON_SH_LOADED:-}" ] && return 0
_MISE_COMMON_SH_LOADED=1

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
# shellcheck disable=SC2034  # CYAN is exported for use by sourcing scripts
CYAN='\033[0;36m'
NC='\033[0m'

print_header() {
  echo -e "${BLUE}================================${NC}"
  echo -e "${BLUE}  $*  ${NC}"
  echo -e "${BLUE}================================${NC}"
  echo
}

print_status() { echo -e "${GREEN}[INFO]${NC} $*"; }
print_warning() { echo -e "${YELLOW}[WARN]${NC} $*"; }
print_error() {
  echo -e "${RED}[ERROR]${NC} $*" >&2
  exit 1
}
print_success() { echo -e "${GREEN}[SUCCESS]${NC} $*"; }
print_info() { echo -e "${BLUE}[i]${NC} $*"; }

# ── Nixpkgs pin ───────────────────────────────────────────────────────────────
export PIN_URL="https://package.cosmian.com/nixpkgs/8b27c1239e5c421a2bbc2c65d52e4a6fbf2ff296.tar.gz"
export PINNED_NIXPKGS_URL="$PIN_URL"

# ── macOS SDK helpers ─────────────────────────────────────────────────────────

# Prepends $2 to the flag variable $1, first removing the prefix recorded by the previous
# call. A task re-exec'd inside the non-pure nix-shell inherits the host's flags: without
# this, the host SDK's `-isysroot` stays last and wins over Nix's, and Nix's ld64 then
# fails to link against the newer host `libSystem`.
_kms_set_flag_prefix() {
  local var="$1" record="_KMS_SDK_PREFIX_$1" prefix="$2"
  local current="${!var:-}" previous="${!record:-}"
  if [ -n "$previous" ]; then
    current="${current#"$previous"}"
    current="${current# }"
  fi
  if [ -n "$current" ]; then
    export "$var=${prefix} ${current}"
  else
    export "$var=${prefix}"
  fi
  export "$record=${prefix}"
}

ensure_macos_sdk_env() {
  if [ "$(uname -s)" != "Darwin" ]; then return 0; fi

  : "${DEVELOPER_DIR:=/Library/Developer/CommandLineTools}"
  export DEVELOPER_DIR
  if [ -d "${DEVELOPER_DIR}/usr/bin" ]; then
    case ":${PATH}:" in
      *":${DEVELOPER_DIR}/usr/bin:"*) : ;;
      *) export PATH="${DEVELOPER_DIR}/usr/bin:${PATH}" ;;
    esac
  fi

  if [ -n "${SDKROOT:-}" ] && [ -d "${SDKROOT}" ]; then
    :
  else
    if command -v xcrun >/dev/null 2>&1; then
      local sdk
      sdk="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
      if [ -n "$sdk" ] && [ -d "$sdk" ]; then
        export SDKROOT="$sdk"
      fi
    fi
    if [ -z "${SDKROOT:-}" ]; then
      local clt_sdk="/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
      if [ -d "$clt_sdk" ]; then
        export SDKROOT="$clt_sdk"
      fi
    fi
  fi

  if [ -n "${SDKROOT:-}" ] && [ -d "${SDKROOT}" ]; then
    unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH
    unset NIX_CFLAGS_COMPILE NIX_CFLAGS_LINK NIX_LDFLAGS

    local sysroot_flag="-isysroot ${SDKROOT}"
    local framework_dir="${SDKROOT}/System/Library/Frameworks"
    local framework_flags=""
    if [ -d "${framework_dir}" ]; then
      framework_flags="-F${framework_dir} -iframework ${framework_dir}"
    fi

    _kms_set_flag_prefix CFLAGS "${sysroot_flag} ${framework_flags}"
    _kms_set_flag_prefix CPPFLAGS "${sysroot_flag} ${framework_flags}"
    _kms_set_flag_prefix CXXFLAGS "${sysroot_flag} ${framework_flags}"
  fi
}

ensure_macos_frameworks_ldflags() {
  if [ "$(uname -s)" != "Darwin" ]; then return 0; fi
  if [ -z "${SDKROOT:-}" ] || [ ! -d "${SDKROOT}" ]; then
    ensure_macos_sdk_env || true
  fi
  if [ -z "${SDKROOT:-}" ] || [ ! -d "${SDKROOT}" ]; then return 0; fi

  local frameworks_dir="${SDKROOT}/System/Library/Frameworks"
  if [ ! -d "${frameworks_dir}" ]; then return 0; fi

  _kms_set_flag_prefix LDFLAGS "-F${frameworks_dir} -Wl,-F,${frameworks_dir}"
  _kms_set_flag_prefix RUSTFLAGS "-C link-arg=-F${frameworks_dir} -C link-arg=-Wl,-F,${frameworks_dir}"
}

# ── Core helpers ──────────────────────────────────────────────────────────────

# Initialize build/test configuration from MISE #USAGE variables.
# Usage: kms_init_env <variant> <link>
# Exports: VARIANT, VARIANT_NAME, FEATURES_FLAG[], LINK
kms_init_env() {
  local variant="${1:-fips}" link="${2:-static}"

  case "$variant" in
    fips | non-fips) : ;;
    *) print_error "--variant must be 'fips' or 'non-fips', got: $variant" ;;
  esac
  VARIANT="$variant"
  VARIANT_NAME=$([ "$VARIANT" = "non-fips" ] && echo "non-FIPS" || echo "FIPS")

  case "$link" in
    static | dynamic) : ;;
    *) print_error "--link must be 'static' or 'dynamic', got: $link" ;;
  esac
  LINK="$link"

  FEATURES_FLAG=()
  if [ "$VARIANT" = "non-fips" ]; then
    FEATURES_FLAG=(--features non-fips)
  fi

  ensure_macos_sdk_env
  ensure_macos_frameworks_ldflags
  _warn_system_kms_conf

  export VARIANT VARIANT_NAME LINK
}

# Validate the --variant/--link values parsed by packaging scripts that own their argument loop.
# Usage: require_variant_link <variant> <link>
require_variant_link() {
  case "$1" in
    fips | non-fips) : ;;
    *)
      echo "Error: --variant must be 'fips' or 'non-fips'" >&2
      exit 1
      ;;
  esac
  case "$2" in
    static | dynamic) : ;;
    *)
      echo "Error: --link must be 'static' or 'dynamic'" >&2
      exit 1
      ;;
  esac
}

require_cmd() {
  local cmd="$1"
  shift || true
  # shellcheck disable=SC2016  # $cmd intentionally not expanded inside default — see actual usage
  local msg="${*:-Required command '$cmd' not found. Please install it and retry.}"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    print_error "$msg"
  fi
}

# Non-fatal existence check — unlike require_cmd, never exits.
# Usage: has_cmd <cmd>
has_cmd() { command -v "$1" >/dev/null 2>&1; }

# Run a command, retrying on failure (transient network errors on CI runners: DNS, 5xx).
# Usage: [RETRY_ATTEMPTS=<n>] [RETRY_DELAY=<s>] retry <command> [args...]
# Defaults: 3 attempts, 10 s then 20 s backoff (attempt k waits k * RETRY_DELAY seconds).
retry() {
  local attempt=1 max="${RETRY_ATTEMPTS:-3}" delay="${RETRY_DELAY:-10}"
  until "$@"; do
    if [ "$attempt" -ge "$max" ]; then
      return 1
    fi
    print_warning "'$1' failed (attempt ${attempt}/${max}); retrying in $((attempt * delay))s"
    sleep $((attempt * delay))
    attempt=$((attempt + 1))
  done
}

# Exit unless `node` is at least <major>.<minor>. Fails fast with a clear message instead of
# letting a too-old Node.js break deep inside a tool (Vitest 5 calls Map.groupBy, absent from Node 20).
# Usage: require_node_version <major> <minor>
require_node_version() {
  local want_major="$1" want_minor="$2" version major minor
  require_cmd node "Node.js >= ${want_major}.${want_minor} is required."
  version="$(node --version)"
  IFS=. read -r major minor _ <<<"${version#v}"
  if ! [[ "${major}" =~ ^[0-9]+$ && "${minor}" =~ ^[0-9]+$ ]]; then
    print_error "Cannot parse the Node.js version '${version}'; Node.js >= ${want_major}.${want_minor} is required."
  fi
  if [ "${major}" -lt "${want_major}" ] || { [ "${major}" -eq "${want_major}" ] && [ "${minor}" -lt "${want_minor}" ]; }; then
    print_error "Node.js ${version} is too old: Node.js >= ${want_major}.${want_minor} is required."
  fi
}

# Put a Corepack pnpm shim first on PATH.
#
# Corepack runs the exact pnpm pinned in ui/package.json "packageManager" and
# refuses a download whose sha512 does not match; `npm install pnpm` checks nothing.
# The Node.js minimum matches "engines" in ui/package.json.
# Usage: ensure_pnpm
ensure_pnpm() {
  require_node_version 22 12
  require_cmd corepack "Corepack (bundled with Node.js 22) is required to run the hash-pinned pnpm."
  local shim_dir="${TMPDIR:-/tmp}/kms-corepack-shims"
  mkdir -p "${shim_dir}"
  export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
  # Skip the "latest pnpm" lookup: Corepack < 0.31 (Node 23.2 in nix-shell) cannot verify npm's rotated
  # signing key and fails on it. The pinned version is still checked against its sha512.
  export COREPACK_DEFAULT_TO_LATEST=0
  run_isolated corepack enable --install-directory "${shim_dir}" pnpm
  export PATH="${shim_dir}:${PATH}"
  (cd "$(get_repo_root "$(pwd)")/ui" && run_isolated pnpm --version >/dev/null)
}

# pnpm hashes package paths with MD4, which the Nix FIPS provider blocks.
run_pnpm() {
  env -u LD_PRELOAD -u OPENSSL_CONF -u OPENSSL_MODULES pnpm "$@"
}

# Returns success only if every named environment variable is set and non-empty.
# Usage: has_env_vars VAR_ONE VAR_TWO ...
has_env_vars() {
  local v
  for v in "$@"; do
    [ -z "${!v:-}" ] && return 1
  done
  return 0
}

# Returns success if Docker is installed and its daemon is reachable.
# Usage: docker_ready
docker_ready() {
  has_cmd docker && docker info >/dev/null 2>&1
}

# Prints the image reference of a service of the root docker-compose.yml, the single source of
# truth for test images (incl. the `images` profile catalog). Exits when it cannot be resolved.
# Usage: compose_image <service>
compose_image() {
  local root image
  # Anchored to this library (not the caller's cwd, which may be a temp dir or the test_data submodule).
  root="${MISE_CONFIG_ROOT:-$(get_repo_root "$(dirname "${BASH_SOURCE[0]}")")}"
  image="$(docker compose -f "${root}/docker-compose.yml" --profile '*' config --format json |
    jq -r --arg s "$1" '.services[$s].image // empty')"
  [ -n "${image}" ] || print_error "no image for service '$1' in ${root}/docker-compose.yml"
  printf '%s\n' "${image}"
}
# Call as `VAR="$(compose_image svc)"` (a plain assignment) so that a failure stops the caller under `set -e`;
# inside command arguments or heredocs the failure would be ignored and leave an empty image.

get_repo_root() {
  local hint="${1:-$(pwd)}"
  if command -v git >/dev/null 2>&1; then
    local root
    if root=$(git -C "$hint" rev-parse --show-toplevel 2>/dev/null); then
      echo "$root"
      return 0
    fi
  fi
  local dir="$hint"
  while [ "$dir" != "/" ]; do
    if [ -f "$dir/Cargo.toml" ] && [ -d "$dir/crate" ]; then
      echo "$dir"
      return 0
    fi
    dir="$(dirname "$dir")"
  done
  (cd "$hint/../.." >/dev/null 2>&1 && pwd)
}

setup_test_logging() {
  : "${RUST_LOG:=cosmian_kms_cli_actions=error,cosmian_kms_server=error,cosmian_kmip=error,test_kms_server=error}"
  export RUST_LOG
}

# Run a command with FIPS OpenSSL env vars stripped (for pnpm, Python, curl, etc.)
run_isolated() {
  env -u LD_PRELOAD -u LD_LIBRARY_PATH -u OPENSSL_CONF -u OPENSSL_MODULES "$@"
}

# Wait for a TCP port to become reachable.
# Usage: wait_for_port <host> <port> [timeout_sec]
wait_for_port() {
  local host="$1" port="$2" timeout="${3:-30}"
  local start now
  start=$(date +%s)
  while true; do
    # Bound each probe: a connect to a blackholed route (e.g. a VPN still coming up) blocks for minutes.
    if timeout 2 bash -c "</dev/tcp/$host/$port" 2>/dev/null; then
      return 0
    fi
    now=$(date +%s)
    [ $((now - start)) -ge "$timeout" ] && return 1
    sleep 1
  done
}

# Retry a command until it succeeds or the timeout expires.
# Usage: [WAIT_INTERVAL=<s>] wait_for_command <timeout_sec> <command> [args...]
# Polls once per second unless WAIT_INTERVAL says otherwise.
wait_for_command() {
  local timeout="$1" interval="${WAIT_INTERVAL:-1}"
  shift
  local start now
  start=$(date +%s)
  while ! "$@"; do
    now=$(date +%s)
    [ $((now - start)) -ge "${timeout}" ] && return 1
    sleep "${interval}"
  done
}

# Compute SHA-256 of a file (cross-platform)
compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  else
    shasum -a 256 "$file" | awk '{print $1}'
  fi
}

# ── Test helpers ──────────────────────────────────────────────────────────────

# Replace an existing scalar key in a copied TOML fixture; aborts when the key is absent.
# Usage: set_toml_value <file> <key> <already-quoted-value>
set_toml_value() {
  local file="$1" key="$2" value="$3"
  grep -qE "^${key} *= " "${file}" || print_error "key '${key}' missing in ${file}"
  sed -E "s|^(${key} *= *).*|\1${value}|" "${file}" >"${file}.tmp" && mv "${file}.tmp" "${file}"
}

# Assert that $1 matches extended case-insensitive regex $2; abort with $3 otherwise.
assert_contains() {
  if ! grep -Eqi "$2" <<<"$1"; then
    echo "----- unexpected output -----" >&2
    echo "$1" >&2
    echo "------------------------------" >&2
    print_error "FAIL: $3 (expected to match: $2)"
  fi
  print_success "PASS: $3"
}

# Print a field or expression from JSON input: json_field '<json>' '<python expr on d>'.
json_field() {
  printf '%s' "$1" | python3 -c "import sys, json; d = json.load(sys.stdin); print($2)"
}

build_test_deps() {
  if [ "${KMS_SKIP_BUILD:-}" = "1" ]; then
    echo "Skipping build (KMS_SKIP_BUILD=1)"
    return 0
  fi
  require_cmd cargo "Cargo is required to build test dependencies."
  cargo build -p ckms "${FEATURES_FLAG[@]}"
  if [ "${VARIANT:-fips}" = "non-fips" ]; then
    cargo build -p cosmian_pkcs11 "${FEATURES_FLAG[@]}"
  fi
}

# Only the packages whose lib tests start the shared test server (dev-dependency on
# `test_kms_server`) read KMS_TEST_DB / KMS_HSM_KEK (crate/test_kms_server/src/test_server.rs).
# Re-derive the list with: grep -rl --include=Cargo.toml test_kms_server crate
KMS_SHARED_SERVER_TEST_PACKAGES=(-p test_kms_server -p ckms -p cosmian_kms_cli_actions -p cosmian_pkcs11 -p cosmian_kms_k8s_plugin -p cosmian_cng)

_run_workspace_tests() {
  local db="$1"
  require_cmd cargo
  case "$db" in
    sqlite | postgresql | mysql | redis) ;;
    *)
      echo "Unknown DB '$db'. Accepted: sqlite, postgresql, mysql, redis" >&2
      return 1
      ;;
  esac
  export KMS_TEST_DB="$db"
  case "$db" in
    postgresql)
      : "${KMS_POSTGRES_URL:=postgresql://kms:kms@127.0.0.1:${KMS_SLOT_POSTGRES_PORT:-5432}/kms}"
      export KMS_POSTGRES_URL
      ;;
    mysql)
      : "${KMS_MYSQL_URL:=mysql://kms:kms@127.0.0.1:${KMS_SLOT_MYSQL_PORT:-3306}/kms}"
      export KMS_MYSQL_URL
      ;;
    redis)
      : "${REDIS_HOST:=127.0.0.1}"
      : "${REDIS_PORT:=${KMS_SLOT_REDIS_PORT:-6379}}"
      export REDIS_HOST REDIS_PORT
      ;;
  esac
  if [ "$db" = "sqlite" ]; then
    # sqlite runs the whole workspace once per variant (DB-agnostic tests included).
    cargo test --workspace --lib --all-targets "${FEATURES_FLAG[@]}" --bench benches --no-run
    cargo test --workspace --lib --bins --tests "${FEATURES_FLAG[@]}" -- --nocapture
  else
    cargo test -p cosmian_kms_server_database --lib "${FEATURES_FLAG[@]}" \
      -- --ignored --nocapture "test_db_${db}" test_certificate_validate
    cargo test --lib "${KMS_SHARED_SERVER_TEST_PACKAGES[@]}" "${FEATURES_FLAG[@]}" -- --nocapture
  fi
}

run_db_tests() {
  local db="$1"
  build_test_deps
  _run_workspace_tests "$db"
}

# Export KMS_TEST_DB and matching connection URL env vars for a given DB backend.
# Usage: setup_db_env <db>
#   db: sqlite | postgresql | mysql | percona | maria | redis
# Percona and MariaDB use KMS_TEST_DB=mysql with different default ports.
# This function is idempotent — existing env vars are not overwritten (uses :=).
setup_db_env() {
  local db="$1"
  case "$db" in
    sqlite)
      export KMS_TEST_DB="sqlite"
      ;;
    postgresql)
      export KMS_TEST_DB="postgresql"
      : "${KMS_POSTGRES_URL:=postgresql://kms:kms@127.0.0.1:${KMS_SLOT_POSTGRES_PORT:-5432}/kms}"
      export KMS_POSTGRES_URL
      ;;
    mysql)
      export KMS_TEST_DB="mysql"
      : "${KMS_MYSQL_URL:=mysql://kms:kms@127.0.0.1:${KMS_SLOT_MYSQL_PORT:-3306}/kms}"
      export KMS_MYSQL_URL
      ;;
    percona)
      export KMS_TEST_DB="mysql"
      : "${KMS_MYSQL_URL:=mysql://kms:kms@127.0.0.1:${KMS_SLOT_PERCONA_PORT:-3307}/kms}"
      export KMS_MYSQL_URL
      ;;
    maria)
      export KMS_TEST_DB="mysql"
      : "${KMS_MYSQL_URL:=mysql://kms:kms@127.0.0.1:${KMS_SLOT_MARIADB_PORT:-3308}/kms}"
      export KMS_MYSQL_URL
      ;;
    redis)
      export KMS_TEST_DB="redis"
      : "${REDIS_HOST:=127.0.0.1}"
      : "${REDIS_PORT:=${KMS_SLOT_REDIS_PORT:-6379}}"
      export REDIS_HOST REDIS_PORT
      ;;
    *)
      echo "setup_db_env: unknown db '$db'. Accepted: sqlite, postgresql, mysql, percona, maria, redis" >&2
      return 1
      ;;
  esac
}

# Wait for a TCP port to accept connections.
# Usage: _wait_for_port <host> <port> [<timeout_secs>]
_wait_for_port() {
  local host="$1" port="$2" timeout="${3:-30}"
  local _i
  echo "Waiting for $host:$port (timeout ${timeout}s)..."
  for _i in $(seq 1 "$timeout"); do
    if (echo >/dev/tcp/"$host"/"$port") 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

check_and_test_db() {
  local pretty="$1" dbkey="$2" host_var="$3" port_var="$4"
  local host="${!host_var:-127.0.0.1}" port="${!port_var:-}"
  case "$dbkey" in
    postgresql) : "${port:=${KMS_SLOT_POSTGRES_PORT:-5432}}" ;;
    mysql) : "${port:=${KMS_SLOT_MYSQL_PORT:-3306}}" ;;
    redis) : "${port:=${KMS_SLOT_REDIS_PORT:-6379}}" ;;
  esac

  echo "Checking $pretty at $host:$port..."
  if _wait_for_port "$host" "$port" 30; then
    echo "$pretty is reachable. Running tests..."
  else
    echo "Error: $pretty at $host:$port not reachable after timeout; failing test run." >&2
    return 1
  fi

  run_db_tests "$dbkey"
}

# ── Internal helpers ──────────────────────────────────────────────────────────

_warn_system_kms_conf() {
  local default_conf="/etc/cosmian/kms.toml"
  local disabled_conf="${default_conf}.off"
  if [ -f "$default_conf" ]; then
    echo "WARNING: ${default_conf} exists on this system." >&2
    echo "         The KMS server would load this file and ignore CLI args" >&2
    echo "         when started without an explicit --config flag." >&2
    echo "         Renaming it to ${disabled_conf} for this test run." >&2
    if mv "$default_conf" "$disabled_conf" 2>/dev/null ||
      { command -v sudo >/dev/null 2>&1 && sudo -n mv "$default_conf" "$disabled_conf" 2>/dev/null; }; then
      echo "         Moved ${default_conf} -> ${disabled_conf}" >&2
    else
      echo "         ERROR: could not rename ${default_conf}; the server may ignore CLI args." >&2
    fi
  fi
}

# Wait for a running KMS server to accept HTTP requests.
# Usage: kms_wait_ready <probe_url> <kms_pid> <log_file> [<timeout_secs>] [<curl_args...>]
kms_wait_ready() {
  local probe_url="$1" kms_pid="$2" log_file="$3" timeout="${4:-60}"
  shift 3
  if [ $# -gt 0 ]; then shift; fi
  require_cmd curl "curl is required for kms_wait_ready"
  local _i ready=0
  for _i in $(seq 1 "$timeout"); do
    if kill -0 "$kms_pid" 2>/dev/null &&
      run_isolated curl -sS --max-time 2 -o /dev/null -w "%{http_code}" "$@" \
        -X POST -H "Content-Type: application/json" -d '{}' "$probe_url" 2>/dev/null |
      grep -Eq '^[1-5][0-9]{2}$'; then
      ready=1
    fi
    if ! kill -0 "$kms_pid" 2>/dev/null; then
      echo "ERROR: KMS server process exited early; log:" >&2
      tail -n 200 "$log_file" >&2 2>/dev/null || true
      exit 1
    fi
    if [ "$ready" -eq 1 ]; then
      return 0
    fi
    sleep 1
  done
  echo "ERROR: KMS server did not start in ${timeout}s; log:" >&2
  tail -n 200 "$log_file" >&2 2>/dev/null || true
  exit 1
}

# Scan pkcs11-tool output for unexpected CKR_ATTRIBUTE_* warnings.
pkcs11_check_warnings() {
  local pkcs11_output="$1" exclude="${2:-}"
  local warnings
  if [ -n "$exclude" ]; then
    warnings=$(echo "$pkcs11_output" | grep "failed: rv = CKR_ATTRIBUTE_" | grep -v "$exclude" || true)
  else
    warnings=$(echo "$pkcs11_output" | grep "failed: rv = CKR_ATTRIBUTE_" || true)
  fi
  if [ -n "$warnings" ]; then
    echo "FAIL: pkcs11-tool reported unexpected attribute warnings:" >&2
    echo "$warnings" >&2
    return 1
  fi
  return 0
}

# Exit status of a test task that cannot run on this machine; run_test_leaves counts it as SKIP.
skip_test() {
  print_warning "SKIP: $*"
  exit 77
}

# Prints the first python3 >= 3.12 on PATH. The hash-pinned requirements-*.txt are pip-compiled for 3.12,
# but the first python3 can be older (macOS Command Line Tools ships 3.9), so never use bare python3 -m venv.
# Usage: "$(pick_python312)" -m venv "${VENV_DIR}"
pick_python312() {
  local cand
  for cand in python3 python3.12 python3.13 python3.14; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
      echo "$cand"
      return 0
    fi
  done
  print_error "Python >= 3.12 is required (found: $(python3 --version 2>&1))"
}

# Runs the test scripts $2... (paths relative to directory $1) one after the other under VARIANT/LINK,
# never stopping on a failure, then prints a PASS/SKIP/FAIL summary. Returns 1 if any script failed.
# Leaves named <group>:<leaf> in the space-separated TEST_SKIP_LEAVES count as SKIP without running.
# Usage: run_test_leaves "$(dirname "$0")" <leaf>...
run_test_leaves() {
  local dir="$1" leaf rc
  local -a pass=() skip=() fail=()
  shift
  for leaf in "$@"; do
    print_header "test ${leaf} (${VARIANT})"
    if [[ " ${TEST_SKIP_LEAVES:-} " == *" $(basename "$dir"):${leaf} "* ]]; then
      print_warning "SKIP: listed in TEST_SKIP_LEAVES"
      skip+=("$leaf")
      continue
    fi
    if usage_variant="$VARIANT" usage_link="$LINK" bash "${dir}/${leaf}"; then rc=0; else rc=$?; fi
    case "$rc" in
      0) pass+=("$leaf") ;;
      77) skip+=("$leaf") ;;
      *) fail+=("$leaf") ;;
    esac
  done
  echo ""
  echo "============================================"
  for leaf in ${pass[@]+"${pass[@]}"}; do echo "  [PASS] ${leaf}"; done
  for leaf in ${skip[@]+"${skip[@]}"}; do echo "  [SKIP] ${leaf}"; done
  for leaf in ${fail[@]+"${fail[@]}"}; do echo "  [FAIL] ${leaf}"; done
  printf '  PASS: %d  SKIP: %d  FAIL: %d\n' "${#pass[@]}" "${#skip[@]}" "${#fail[@]}"
  [ "${#fail[@]}" -eq 0 ]
}
