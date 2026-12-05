#!/usr/bin/env bash
# .mise/lib/bench_helpers.sh — Benchmark helpers for KMS benchmark tasks.
#
# Source this from a task file:
#   source "${MISE_CONFIG_ROOT:-.}/.mise/lib/bench_helpers.sh"
#
# Provides:
#   bench_build_ckms [release|debug]
#   bench_build_binaries [release|debug]
#   bench_download_server <version> <out_dir>
#   bench_start_server <port> <tmp_dir> [http_workers]
#   bench_stop_server
#   bench_wait_ready_tls <url> <accept_invalid_certs> <ca_cert> <client_cert> <client_key> [<timeout_secs>]
#   bench_write_ckms_tls_conf <out_path> <server_url> <accept_invalid_certs> <ca_cert_path> <client_pem_cert> <client_pem_key> <client_pkcs12> <client_pkcs12_password>
#   bench_register_cleanup
#   bench_prepare_hsm <hsm_model>
#   bench_write_md <out_path> <kms_port> <criterion_md_path> [page_title]
# Globals set:
#   CARGO_TARGET_DIR, KMS_BIN, CKMS_BIN, KMS_PID, TMP_DIR
#   BENCH_DEB_BINARY, BENCH_DEB_OSSL_MODS  (after bench_download_server)
#   OPENSSL_MODULES_DIR                    (set by caller for deb-based server)
#   BENCH_HSM_SLOT, BENCH_HSM_PASSWORD      (after bench_prepare_hsm)

# ── Guard ─────────────────────────────────────────────────────────────────────
[ -n "${_MISE_BENCH_HELPERS_SH_LOADED:-}" ] && return 0
_MISE_BENCH_HELPERS_SH_LOADED=1

# ── Require common.sh ─────────────────────────────────────────────────────────
if [ -z "${_MISE_COMMON_SH_LOADED:-}" ]; then
  source "${MISE_CONFIG_ROOT:-.}/.mise/lib/common.sh"
fi

# ── State ─────────────────────────────────────────────────────────────────────
KMS_BIN=""
CKMS_BIN=""
KMS_PID=""
TMP_DIR=""
BENCH_DEB_BINARY=""
BENCH_DEB_OSSL_MODS=""
OPENSSL_MODULES_DIR=""
BENCH_HSM_PASSWORD="${BENCH_HSM_PASSWORD:-}"
BENCH_VPN_PID_FILES=()

# Build only the ckms CLI (no server). KMS_SKIP_BUILD=1 reuses the existing binary
# (e.g. built on another machine and copied into target/<mode>/).
# Usage: bench_build_ckms [release|debug]
# Sets: CARGO_TARGET_DIR, CKMS_BIN
bench_build_ckms() {
  local build_mode="${1:-debug}"
  local cargo_args=()
  [ "${build_mode}" = "release" ] && cargo_args=(--release)

  local repo_root
  # shellcheck disable=SC2119
  repo_root="$(get_repo_root)"

  if [ "${KMS_SKIP_BUILD:-}" = "1" ]; then
    echo "Skipping build (KMS_SKIP_BUILD=1)"
  else
    echo "Building ckms CLI (${build_mode})..."
    cargo build -p ckms \
      "${cargo_args[@]}" \
      ${FEATURES_FLAG[@]+"${FEATURES_FLAG[@]}"}
  fi

  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${repo_root}/target}"
  CKMS_BIN="${CARGO_TARGET_DIR}/${build_mode}/ckms"
  [ -x "${CKMS_BIN}" ] || {
    echo "ERROR: ${CKMS_BIN} not found" >&2
    return 1
  }
  export CARGO_TARGET_DIR CKMS_BIN
}

# Build KMS server and ckms CLI. KMS_SKIP_BUILD=1 reuses the existing binaries
# (e.g. built on another machine and copied into target/<mode>/).
# Usage: bench_build_binaries [release|debug]
# Sets: CARGO_TARGET_DIR, KMS_BIN, CKMS_BIN
bench_build_binaries() {
  local build_mode="${1:-debug}"
  local cargo_args=()
  [ "${build_mode}" = "release" ] && cargo_args=(--release)

  local repo_root
  # shellcheck disable=SC2119
  repo_root="$(get_repo_root)"

  if [ "${KMS_SKIP_BUILD:-}" = "1" ]; then
    echo "Skipping build (KMS_SKIP_BUILD=1)"
  else
    echo "Building cosmian_kms server and ckms CLI (${build_mode})..."
    # Two sequential builds: fat-LTO release links use ~9 GB each and OOM-kill rustc when run in parallel.
    cargo build -p cosmian_kms_server \
      "${cargo_args[@]}" \
      ${FEATURES_FLAG[@]+"${FEATURES_FLAG[@]}"}
    cargo build -p ckms \
      "${cargo_args[@]}" \
      ${FEATURES_FLAG[@]+"${FEATURES_FLAG[@]}"}
  fi

  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${repo_root}/target}"
  KMS_BIN="${CARGO_TARGET_DIR}/${build_mode}/cosmian_kms"
  CKMS_BIN="${CARGO_TARGET_DIR}/${build_mode}/ckms"
  for bin in "${KMS_BIN}" "${CKMS_BIN}"; do
    [ -x "${bin}" ] || {
      echo "ERROR: ${bin} not found" >&2
      return 1
    }
  done
  export CARGO_TARGET_DIR KMS_BIN CKMS_BIN
}

# Download a KMS server .deb from package.cosmian.com and extract the binary.
# Usage: bench_download_server <version> <out_dir>
# Sets: BENCH_DEB_BINARY, BENCH_DEB_OSSL_MODS
bench_download_server() {
  local version="$1" out_dir="$2"

  local arch
  case "$(uname -m)" in
    x86_64) arch="amd64" ;;
    aarch64 | arm64) arch="arm64" ;;
    *)
      echo "ERROR: unsupported architecture $(uname -m)"
      return 1
      ;;
  esac

  for cmd in curl dpkg-deb; do
    command -v "${cmd}" >/dev/null 2>&1 ||
      {
        echo "ERROR: ${cmd} not found in PATH"
        return 1
      }
  done

  local deb="cosmian-kms-server-non-fips-static-openssl_${version}_${arch}.deb"
  local url="https://package.cosmian.com/kms/${version}/deb/${arch}/non-fips/static/${deb}"

  mkdir -p "${out_dir}"
  echo "Downloading KMS ${version} from package.cosmian.com..."
  curl -fsSL -o "${out_dir}/${deb}" "${url}" ||
    {
      echo "ERROR: download failed — ${url}"
      return 1
    }

  echo "Extracting ${deb}..."
  dpkg-deb -x "${out_dir}/${deb}" "${out_dir}/extract"

  BENCH_DEB_BINARY="${out_dir}/extract/usr/sbin/cosmian_kms"
  BENCH_DEB_OSSL_MODS="${out_dir}/extract/usr/local/cosmian/lib/ossl-modules"

  [ -f "${BENCH_DEB_BINARY}" ] ||
    {
      echo "ERROR: binary not found at ${BENCH_DEB_BINARY}"
      return 1
    }
  chmod +x "${BENCH_DEB_BINARY}"
  export BENCH_DEB_BINARY BENCH_DEB_OSSL_MODS
  echo "Server binary: ${BENCH_DEB_BINARY}"
}

# Warn when CPU frequency scaling / turbo may distort load-sweep scaling curves,
# or when other processes are already competing for CPU on this host.
# On power-limited CPUs (laptops, Intel "T" SKUs, thermally constrained hosts) a
# heavy concurrency level draws more power and throttles to a LOWER clock than a
# light level, which exaggerates sublinear scaling independently of the server.
# No warmup/cooldown value can compensate for load-dependent DVFS; pin the clock.
#
# The load-average check exists because of a concrete, reproduced false alarm: on
# a shared (non-dedicated) development host, the exact same single-operation
# criterion benchmark (`mise bench:pkcs11 --criterion`) measured 400-700us in
# two back-to-back runs and ~70ms (a ~100x outlier) in a third — not a code
# regression, just unrelated processes (IDE background indexing, etc.) briefly
# saturating the CPU during that one run. A load-average warning up front makes
# that kind of run-to-run noise legible instead of being mistaken for a real
# bottleneck.
bench_warn_cpu_scaling() {
  local gov="" turbo="" f0="" fmax=""
  gov=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || true)
  [ -r /sys/devices/system/cpu/intel_pstate/no_turbo ] &&
    turbo=$(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || true)
  f0=$(cat /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq 2>/dev/null || true)
  fmax=$(cat /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq 2>/dev/null || true)
  local wide_range=0
  if [ -n "$f0" ] && [ -n "$fmax" ] && [ "$f0" -gt 0 ] 2>/dev/null; then
    [ $((fmax * 100 / f0)) -ge 200 ] && wide_range=1
  fi
  if { [ -n "$gov" ] && [ "$gov" != "performance" ]; } || [ "${turbo:-1}" = "0" ] || [ "$wide_range" = 1 ]; then
    echo "-------------------------------------------------------------------------------"
    echo "WARNING: dynamic CPU frequency scaling is active"
    echo "         (governor='${gov:-unknown}', turbo=$([ "${turbo:-0}" = 1 ] && echo disabled || echo enabled))."
    echo "         Scaling curves may be DISTORTED: heavier concurrency levels draw more"
    echo "         power and can throttle to a lower clock than light levels, exaggerating"
    echo "         apparent sublinear scaling. For reproducible scaling curves, pin the clock:"
    echo "           sudo cpupower frequency-set -g performance"
    echo "           echo 1 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo"
    echo "         and, ideally, run the client on a SEPARATE host so it does not compete"
    echo "         with the server for CPU (co-location caps throughput on shared cores)."
    echo "-------------------------------------------------------------------------------"
  fi

  local load1="" ncpu=""
  load1=$(awk '{print $1}' /proc/loadavg 2>/dev/null || true)
  ncpu=$(nproc 2>/dev/null || true)
  if [ -n "$load1" ] && [ -n "$ncpu" ] && [ "$ncpu" -gt 0 ] 2>/dev/null; then
    # A flat, low absolute threshold (not scaled by core count): the false alarm
    # this reproduced happened on a 32-core host at load average ~3-4, nowhere
    # near saturating total capacity — a handful of bursty background processes
    # (IDE indexing, etc.) is enough to occasionally delay a single
    # latency-sensitive benchmark thread regardless of how many cores are idle.
    if awk -v l="$load1" 'BEGIN { exit !(l > 2.0) }'; then
      echo "-------------------------------------------------------------------------------"
      echo "WARNING: elevated system load (1-min load average ${load1} on ${ncpu} cores)"
      echo "         Other processes are already competing for CPU on this host — expect"
      echo "         noisy, possibly wildly inflated latency samples (seen in practice: the"
      echo "         exact same single-operation criterion benchmark measuring <1ms in one"
      echo "         run and ~100x that in the next, purely from unrelated background load,"
      echo "         not a code regression). Close other CPU-heavy work (IDE background"
      echo "         indexing/compilation, browsers, media/torrent clients, ...) or re-run"
      echo "         on a quieter host/window before trusting an outlier result."
      echo "-------------------------------------------------------------------------------"
    fi
  fi
}

# Start a temporary SQLite KMS server for benchmarks.
# Usage: bench_start_server <port> <tmp_dir> [http_workers]
# Sets: KMS_PID
bench_start_server() {
  local port="$1" tmp_dir="$2" http_workers="${3:-}"
  local sqlite_path="${tmp_dir}/kms-data"
  local kms_conf="${tmp_dir}/kms.toml"
  local kms_log="${tmp_dir}/kms.log"

  mkdir -p "$sqlite_path"

  cat >"${kms_conf}" <<EOF
[db]
database_type = "sqlite"
sqlite_path = "${sqlite_path}"

[http]
# Benchmark servers are unauthenticated by design: development-only opt-in (a config file
# ignores env variables, so it lives here).
insecure_allow_unauthenticated = true
hostname = "0.0.0.0"
port = ${port}
EOF

  if [ -n "${http_workers}" ]; then
    printf 'http_workers = %s\n' "${http_workers}" >>"${kms_conf}"
  fi

  # Optional CPU pinning (BENCH_SERVER_CPUS, e.g. "0-7") isolates the server from
  # the client so a capacity sweep is not distorted by co-location on shared cores.
  local pin=()
  [ -n "${BENCH_SERVER_CPUS:-}" ] && pin=(taskset -c "${BENCH_SERVER_CPUS}")
  echo "Starting KMS server on port ${port}...${BENCH_SERVER_CPUS:+ (cpus ${BENCH_SERVER_CPUS})}"
  if [ -n "${OPENSSL_MODULES_DIR:-}" ]; then
    OPENSSL_MODULES="${OPENSSL_MODULES_DIR}" ${pin[@]+"${pin[@]}"} "${KMS_BIN}" --config "${kms_conf}" >"${kms_log}" 2>&1 &
  else
    ${pin[@]+"${pin[@]}"} "${KMS_BIN}" --config "${kms_conf}" >"${kms_log}" 2>&1 &
  fi
  KMS_PID=$!
  export KMS_PID

  kms_wait_ready "http://127.0.0.1:${port}/kmip/2_1" "${KMS_PID}" "${kms_log}" 60
}

# Stop the benchmark server started by bench_start_server. Used between capacity
# sweep iterations so each worker count runs against a fresh, uncontended server.
bench_stop_server() {
  [ -n "${KMS_PID:-}" ] || return 0
  kill "${KMS_PID}" 2>/dev/null || true
  wait "${KMS_PID}" 2>/dev/null || true
  KMS_PID=""
}

# From rule://test-configs section 3: fails when the key is absent from the fixture.
set_toml_value() { # <file> <key> <already-quoted-value>
  grep -qE "^$2 *= " "$1" || print_error "key '$2' missing in $1"
  sed -E "s|^($2 *= *).*|\1$3|" "$1" >"$1.tmp" && mv "$1.tmp" "$1"
}

# Wait for a KMS server to accept HTTP requests, using curl flags appropriate for
# optional TLS server/client verification. Exits 1 (like kms_wait_ready) on timeout.
# Usage: bench_wait_ready_tls <url> <accept_invalid_certs> <ca_cert> <client_cert> <client_key> [<timeout_secs>]
bench_wait_ready_tls() {
  local url="$1" accept_invalid_certs="$2" ca_cert="$3" client_cert="$4" client_key="$5" timeout="${6:-15}"
  require_cmd curl "curl is required for bench_wait_ready_tls"
  local curl_args=(-sS --max-time 2 -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" -d '{}')
  [ "${accept_invalid_certs}" = "true" ] && curl_args+=(--insecure)
  [ -n "${ca_cert}" ] && curl_args+=(--cacert "${ca_cert}")
  [ -n "${client_cert}" ] && curl_args+=(--cert "${client_cert}")
  [ -n "${client_key}" ] && curl_args+=(--key "${client_key}")
  echo "Waiting for KMS server at ${url} to be ready..."
  local _i
  for _i in $(seq 1 "${timeout}"); do
    if env -u LD_PRELOAD -u LD_LIBRARY_PATH curl "${curl_args[@]}" "${url}" 2>/dev/null | grep -Eq '^[0-9]{3}$'; then
      return 0
    fi
    sleep 1
  done
  echo "ERROR: KMS server at ${url} did not respond within ${timeout}s" >&2
  exit 1
}

# Write a temporary ckms.toml [http_config] section pointing at server_url, with
# optional TLS client settings. `ca_cert_path`, when non-empty, is read and inlined
# as `verified_cert` (HttpClientConfig::verified_cert expects PEM content, not a
# path — see crate/clients/client/src/http_client/client.rs:58-59).
# Usage: bench_write_ckms_tls_conf <out_path> <server_url> <accept_invalid_certs> \
#          <ca_cert_path> <client_pem_cert> <client_pem_key> <client_pkcs12> <client_pkcs12_password>
bench_write_ckms_tls_conf() {
  local out_path="$1" server_url="$2" accept_invalid_certs="$3" ca_cert_path="$4"
  local client_pem_cert="$5" client_pem_key="$6" client_pkcs12="$7" client_pkcs12_password="$8"
  cat >"${out_path}" <<EOF
[http_config]
server_url = "${server_url}"
$([ "${accept_invalid_certs}" = "true" ] && echo 'accept_invalid_certs = true')
$([ -n "${client_pem_cert}" ] && echo "tls_client_pem_cert_path = \"${client_pem_cert}\"")
$([ -n "${client_pem_key}" ] && echo "tls_client_pem_key_path = \"${client_pem_key}\"")
$([ -n "${client_pkcs12}" ] && echo "tls_client_pkcs12_path = \"${client_pkcs12}\"")
$([ -n "${client_pkcs12_password}" ] && echo "tls_client_pkcs12_password = \"${client_pkcs12_password}\"")
EOF
  if [ -n "${ca_cert_path}" ]; then
    {
      echo 'verified_cert = """'
      cat "${ca_cert_path}"
      echo '"""'
    } >>"${out_path}"
  fi
}

# Internal cleanup handler.
_bench_cleanup() {
  [ -n "${KMS_PID:-}" ] && {
    kill "${KMS_PID}" 2>/dev/null || true
    wait "${KMS_PID}" 2>/dev/null || true
  }
  # bnt runs as root, detached from this process group: kill it by name.
  [ -n "${BENCH_C2P_SIMULATOR:-}" ] && { sudo killall -9 bnt 2>/dev/null || true; }
  local pid_file
  for pid_file in ${BENCH_VPN_PID_FILES[@]+"${BENCH_VPN_PID_FILES[@]}"}; do
    [ -f "${pid_file}" ] || continue
    sudo kill -- "$(sudo cat "${pid_file}")" 2>/dev/null || true
    sudo rm -f "${pid_file}"
  done
  # Private per-run directory holding the Crypt2Pay VPN pid and configuration files.
  [ -n "${BENCH_VPN_DIR:-}" ] && rm -rf -- "${BENCH_VPN_DIR:?}"
  rm -rf "${TMP_DIR:-}"
}

# Register EXIT trap for benchmark cleanup.
bench_register_cleanup() {
  trap '_bench_cleanup' EXIT
}

# Resolves per-`--hsm-model` PKCS#11 library env vars, slot id, and password
# shared by both bench_start_server_hsm (KEK-wrap) and
# bench_start_server_hsm_resident (HSM-resident keys) — factored out so the
# two server-startup paths can never diverge on how a given --hsm-model is
# wired up, and so neither benchmark mode is restricted to a subset of HSMs.
#
# Usage: _bench_resolve_hsm_model_env <hsm_model> <tmp_dir> [custom_slot] [custom_password] [token_label]
# Sets:  HSM_SLOT_ID (exported), _BENCH_HSM_PASSWORD, _BENCH_HSM_ENV_VARS (array)
_bench_resolve_hsm_model_env() {
  local hsm_model="$1" tmp_dir="$2" custom_slot="${3:-}" custom_password="${4:-}"
  local token_label="${5:-bench}"
  _BENCH_HSM_ENV_VARS=()

  if [ "${hsm_model}" = "kryoptic" ]; then
    source "${MISE_CONFIG_ROOT:-$(get_repo_root)}/.mise/lib/kryoptic.sh"
    kryoptic_build_cdylib
    kryoptic_setup "${tmp_dir}/kryoptic"
    python3 -c "
import ctypes, os, sys
lib_path = sys.argv[1]
conf_path = sys.argv[2]
os.environ['KRYOPTIC_CONF'] = conf_path
lib = ctypes.CDLL(lib_path)
CK_ULONG = ctypes.c_ulong
CK_RV = CK_ULONG
CK_SLOT_ID = CK_ULONG
CK_SESSION_HANDLE = CK_ULONG
FUNC_TYPES = [
    ('version', ctypes.c_char * 8),
    ('C_Initialize', ctypes.CFUNCTYPE(CK_RV, ctypes.c_void_p)),
    ('C_Finalize', ctypes.CFUNCTYPE(CK_RV, ctypes.c_void_p)),
    ('C_GetInfo', ctypes.c_void_p),
    ('C_GetFunctionList', ctypes.c_void_p),
    ('C_GetSlotList', ctypes.c_void_p),
    ('C_GetSlotInfo', ctypes.c_void_p),
    ('C_GetTokenInfo', ctypes.c_void_p),
    ('C_GetMechanismList', ctypes.c_void_p),
    ('C_GetMechanismInfo', ctypes.c_void_p),
    ('C_InitToken', ctypes.CFUNCTYPE(CK_RV, CK_SLOT_ID, ctypes.c_char_p, CK_ULONG, ctypes.c_char_p)),
    ('C_InitPIN', ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, ctypes.c_char_p, CK_ULONG)),
    ('C_SetPIN', ctypes.c_void_p),
    ('C_OpenSession', ctypes.CFUNCTYPE(CK_RV, CK_SLOT_ID, CK_ULONG, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(CK_SESSION_HANDLE))),
    ('C_CloseSession', ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE)),
    ('C_CloseAllSessions', ctypes.c_void_p),
    ('C_GetSessionInfo', ctypes.c_void_p),
    ('C_GetOperationState', ctypes.c_void_p),
    ('C_SetOperationState', ctypes.c_void_p),
    ('C_Login', ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_ULONG, ctypes.c_char_p, CK_ULONG)),
    ('C_Logout', ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE)),
]
class CK_FUNCTION_LIST(ctypes.Structure):
    _fields_ = FUNC_TYPES
p_fn_list = ctypes.POINTER(CK_FUNCTION_LIST)()
lib.C_GetFunctionList.argtypes = [ctypes.POINTER(ctypes.POINTER(CK_FUNCTION_LIST))]
lib.C_GetFunctionList.restype = CK_RV
assert lib.C_GetFunctionList(ctypes.byref(p_fn_list)) == 0
fns = p_fn_list.contents
class CK_C_INITIALIZE_ARGS(ctypes.Structure):
    _fields_ = [('CreateMutex', ctypes.c_void_p), ('DestroyMutex', ctypes.c_void_p), ('LockMutex', ctypes.c_void_p), ('UnlockMutex', ctypes.c_void_p), ('flags', CK_ULONG), ('pReserved', ctypes.c_void_p)]
init_args = CK_C_INITIALIZE_ARGS(0, 0, 0, 0, 2, None)
assert fns.C_Initialize(ctypes.byref(init_args)) == 0
so_pin = b'87654321'
label = b'Cosmian Kryoptic Token          '
assert fns.C_InitToken(1, so_pin, len(so_pin), label) == 0
session = CK_SESSION_HANDLE(0)
assert fns.C_OpenSession(1, 6, None, None, ctypes.byref(session)) == 0
assert fns.C_Login(session, 0, so_pin, len(so_pin)) == 0
user_pin = b'12345678'
assert fns.C_InitPIN(session, user_pin, len(user_pin)) == 0
assert fns.C_Logout(session) == 0
assert fns.C_CloseSession(session) == 0
assert fns.C_Finalize(None) == 0
" "${KRYOPTIC_PKCS11_LIB}" "${KRYOPTIC_CONF}"

    HSM_SLOT_ID="${KRYOPTIC_HSM_SLOT_ID}"
    export HSM_SLOT_ID
    _BENCH_HSM_ENV_VARS+=(
      "KRYOPTIC_PKCS11_LIB=${KRYOPTIC_PKCS11_LIB}"
      "KRYOPTIC_CONF=${KRYOPTIC_CONF}"
    )
    _BENCH_HSM_PASSWORD="${HSM_USER_PASSWORD}"
  elif [ "${hsm_model}" = "proteccio" ]; then
    HSM_SLOT_ID="${custom_slot:-${PROTECCIO_SLOT:-5}}"
    export HSM_SLOT_ID
    _BENCH_HSM_PASSWORD="${custom_password:-${PROTECCIO_PASSWORD:-}}"
    _BENCH_HSM_ENV_VARS+=(
      "PROTECCIO_PKCS11_LIB=${PROTECCIO_PKCS11_LIB:-/lib/libnethsm.so}"
    )
  elif [ "${hsm_model}" = "crypt2pay" ] || [ "${hsm_model}" = "crypt2pay-simulator" ]; then
    HSM_SLOT_ID="${custom_slot:-${CRYPT2PAY_SLOT_ID:-1}}"
    export HSM_SLOT_ID
    _BENCH_HSM_PASSWORD="${custom_password:-${CRYPT2PAY_PASSWORD:-}}"
    _BENCH_HSM_ENV_VARS+=(
      "CRYPT2PAY_PKCS11_LIB=${CRYPT2PAY_PKCS11_LIB:-/lib/libpkcs11c2p.so}"
      "C2P_CONF=${C2P_CONF:-/etc/c2p/c2p.xml}"
    )
  elif [ "${hsm_model}" = "softhsm2" ]; then
    require_cmd softhsm2-util \
      "SoftHSM2 (softhsm2-util) is required for HSM benchmarks. Install: brew install softhsm (macOS) or apt install softhsm2 (Linux)"
    softhsm2_setup "${tmp_dir}/softhsm2/tokens" "${tmp_dir}/softhsm2/softhsm2.conf"
    local init_out
    init_out=$(softhsm2_init_token "${token_label}" "${HSM_USER_PASSWORD}" "${HSM_USER_PASSWORD}" 2>&1 | tee /dev/stderr)
    HSM_SLOT_ID=$(softhsm2_get_slot_id "$init_out" "${token_label}")
    export HSM_SLOT_ID
    SOFTHSM2_HSM_SLOT_ID="${HSM_SLOT_ID}"
    export SOFTHSM2_HSM_SLOT_ID
    local lib_path_var lib_path
    lib_path_var=$(softhsm2_lib_path_var)
    lib_path=$(softhsm2_lib_search_path)
    _BENCH_HSM_ENV_VARS+=(
      "${lib_path_var}=${lib_path}"
      "SOFTHSM2_PKCS11_LIB=${SOFTHSM2_PKCS11_LIB_PATH}"
      "SOFTHSM2_CONF=${SOFTHSM2_CONF}"
    )
    _BENCH_HSM_PASSWORD="${HSM_USER_PASSWORD}"
  else
    HSM_SLOT_ID="${custom_slot:-1}"
    export HSM_SLOT_ID
    # An empty PIN is a failed login on a real HSM and counts toward partition lockout.
    if [ -z "${custom_password}" ]; then
      echo "ERROR: no HSM password for ${hsm_model}: set BENCH_HSM_PASSWORD or ~/.cosmian/${hsm_model}.sh" >&2
      return 1
    fi
    _BENCH_HSM_PASSWORD="${custom_password}"
  fi
}

# Start a KMS server backed by a `<hsm_model>` token with a key_encryption_key.
#
# Sets up the chosen HSM model's token/slot (the same per-model dispatch as
# bench_start_server_hsm_resident, via _bench_resolve_hsm_model_env), writes a
# kms.toml with the HSM instance and key_encryption_key pointing at that
# token, starts the server, then creates the KEK via ckms so the server is
# immediately usable. Works with any --hsm-model — SoftHSM2 is only the
# default, not the only supported option: KEK-wrap and delegated crypto
# operations support every HSM model symmetrically.
#
# Prerequisites:
#   - bench_prepare_hsm <hsm_model> must already have run (library install,
#     simulator/VPN setup) for non-SoftHSM2/non-Kryoptic models.
#   - bench_build_binaries (or bench_build_ckms) must have run, so KMS_BIN and
#     CKMS_BIN are set.
#
# Usage: bench_start_server_hsm <port> <tmp_dir> [http_workers] [hsm_model] [hsm_slot] [hsm_password]
# Sets:  KMS_PID, HSM_KEK_UID, HSM_SLOT_ID
bench_start_server_hsm() {
  local port="$1" tmp_dir="$2" http_workers="${3:-}"
  local hsm_model="${4:-softhsm2}"
  local custom_slot="${5:-}"
  local custom_password="${6:-}"
  local sqlite_path="${tmp_dir}/kms-data"
  local kms_conf="${tmp_dir}/kms.toml"
  local kms_log="${tmp_dir}/kms.log"

  _bench_resolve_hsm_model_env "${hsm_model}" "${tmp_dir}" "${custom_slot}" "${custom_password}" "bench_kek"

  HSM_KEK_UID="hsm::${HSM_SLOT_ID}::bench_kek"
  export HSM_KEK_UID

  mkdir -p "$sqlite_path"

  # The FIPS server never sends an AES-GCM IV to an HSM, so SoftHSM2 and Kryoptic (which do not
  # generate it) wrap with AES key wrap with padding (NIST SP 800-38F) instead of the default.
  local kek_wrapping=""
  if [ "${BENCH_VARIANT:-non-fips}" = "fips" ]; then
    case "${hsm_model}" in
      softhsm2 | kryoptic) kek_wrapping='key_encryption_key_wrapping_algorithm = "aes-key-wrap-padding"' ;;
    esac
  fi

  # Write kms.toml with HSM + key_encryption_key.
  # The server will not start wrapping until the KEK is created (see below).
  cat >"${kms_conf}" <<EOF
key_encryption_key = "${HSM_KEK_UID}"
${kek_wrapping}

hsm_model    = "${hsm_model}"
hsm_admin    = ["admin"]
hsm_slot     = [${HSM_SLOT_ID}]
hsm_password = ["${_BENCH_HSM_PASSWORD}"]

[db]
database_type = "sqlite"
sqlite_path   = "${sqlite_path}"

[http]
insecure_allow_unauthenticated = true
hostname = "0.0.0.0"
port     = ${port}
EOF

  if [ -n "${http_workers}" ]; then
    printf 'http_workers = %s\n' "${http_workers}" >>"${kms_conf}"
  fi

  echo "Starting KMS server (HSM-backed [${hsm_model}]) on port ${port}..."

  env \
    ${_BENCH_HSM_ENV_VARS[@]+"${_BENCH_HSM_ENV_VARS[@]}"} \
    "${KMS_BIN}" --config "${kms_conf}" \
    >"${kms_log}" 2>&1 &
  KMS_PID=$!
  export KMS_PID

  kms_wait_ready "http://127.0.0.1:${port}/kmip/2_1" "${KMS_PID}" "${kms_log}" 60

  # Create the KEK on the HSM now that the server is running.
  # The server's kek_bootstrap logic allows creating an object whose UID equals
  # key_encryption_key even when it does not yet exist.
  echo "Creating KEK on HSM (UID: ${HSM_KEK_UID})..."
  env \
    ${_BENCH_HSM_ENV_VARS[@]+"${_BENCH_HSM_ENV_VARS[@]}"} \
    "${CKMS_BIN}" \
    --url "http://127.0.0.1:${port}" \
    sym keys create \
    --algorithm aes \
    --number-of-bits 256 \
    --sensitive=true \
    "${HSM_KEK_UID}"
  echo "KEK created: ${HSM_KEK_UID}"
}

# Prepare the host once for HSM-resident benchmarks on <hsm_model>, reusing the
# same .github/reusable_scripts/prepare_*.sh scripts as the `test:hsm:<model>`
# tasks (library install, simulator start, VPN tunnel). Call it after
# bench_register_cleanup so any VPN it opens is torn down on exit.
#
# Credentials come from the environment (CI secrets) or, locally, from an
# optional ~/.cosmian/<hsm_model>.sh (e.g. PROTECCIO_PASSWORD, CRYPT2PAY_SLOT_ID).
#
# Usage: bench_prepare_hsm <hsm_model>
# Sets:  BENCH_HSM_SLOT (unless already set), BENCH_HSM_PASSWORD
bench_prepare_hsm() {
  local hsm_model="$1"
  local scripts_dir
  # shellcheck disable=SC2119
  scripts_dir="${MISE_CONFIG_ROOT:-$(get_repo_root)}/.github/reusable_scripts"
  BENCH_HSM_SLOT="${BENCH_HSM_SLOT:-}"
  BENCH_HSM_PASSWORD="${BENCH_HSM_PASSWORD:-}"
  if [ -f "${HOME}/.cosmian/${hsm_model}.sh" ]; then
    # shellcheck source=/dev/null
    source "${HOME}/.cosmian/${hsm_model}.sh"
  fi

  case "${hsm_model}" in
    softhsm2)
      source "${MISE_CONFIG_ROOT:-$(get_repo_root)}/.mise/lib/softhsm2.sh"
      ;;
    kryoptic)
      # Built and initialised per server by bench_start_server_hsm_resident.
      ;;
    proteccio)
      bash "${scripts_dir}/prepare_proteccio.sh"
      # Disable the shipped per-call PKCS#11 trace for throughput benchmarks.
      # Patch both files because the tarball installs both names; correctness-test
      # preparation remains unchanged so its trace is available for diagnosis.
      sudo sed -i 's/^LoggingLevel=.*/LoggingLevel=0/' \
        /etc/proteccio/proteccio.rc /etc/proteccio/proteccio.ini
      ;;
    crypt2pay)
      if [ -n "${CRYPT2PAY_SIMULATOR:-}" ]; then
        # Local simulator: never use the real HSM's VPN/PIN from ~/.cosmian/crypt2pay.sh.
        unset OVPN_CONF CRYPT2PAY_HOST CRYPT2PAY_PORT
        export CRYPT2PAY_PASSWORD=""
        BENCH_HSM_SLOT=1
        BENCH_C2P_SIMULATOR=1
        local sim_dir
        sim_dir="$(mktemp -d)"
        (cd "${sim_dir}" && bash "${scripts_dir}/prepare_crypt2pay_simulator.sh")
        rm -rf "${sim_dir}"
      else
        # The pid file is root-owned and 0600; the private directory avoids a stale shared /tmp conf.
        BENCH_VPN_DIR="$(mktemp -d)"
        export CRYPT2PAY_OPENVPN_PID_FILE="${BENCH_VPN_DIR}/openvpn.pid"
        export CRYPT2PAY_OPENVPN_CONF_FILE="${BENCH_VPN_DIR}/openvpn.conf"
        BENCH_VPN_PID_FILES+=("${CRYPT2PAY_OPENVPN_PID_FILE}")
        bash "${scripts_dir}/prepare_crypt2pay.sh"
      fi
      ;;
    utimaco)
      # Starts the simulator and exports UTIMACO_PKCS11_LIB + CS_PKCS11_R3_CFG;
      # the token is initialised on slot 0 with user PIN 12345678.
      # shellcheck source=/dev/null
      source "${scripts_dir}/prepare_utimaco.sh"
      BENCH_HSM_SLOT="${BENCH_HSM_SLOT:-0}"
      BENCH_HSM_PASSWORD="12345678"
      ;;
    crypt2pay-simulator)
      BENCH_VPN_PID_FILES+=("${CRYPT2PAY_SIM_PID_FILE:-/tmp/crypt2pay-sim.pid}")
      bash "${scripts_dir}/prepare_crypt2pay_simulator.sh"
      ;;
    aws_cloudhsm)
      # Exports AWS_CLOUDHSM_PKCS11_LIB, HSM_USER_PASSWORD and (optionally) HSM_SLOT_ID.
      # shellcheck source=/dev/null
      source "${scripts_dir}/prepare_aws_cloudhsm.sh"
      BENCH_HSM_SLOT="${BENCH_HSM_SLOT:-${HSM_SLOT_ID:-}}"
      BENCH_HSM_PASSWORD="${HSM_USER_PASSWORD}"
      ;;
    *)
      # smartcardhsm / other: the caller provides the library env and --hsm-slot.
      ;;
  esac
  export BENCH_HSM_SLOT BENCH_HSM_PASSWORD
}

# Start a KMS server with an HSM backend registered for HSM-*resident* key
# benchmarking (`ckms bench --hsm`): unlike bench_start_server_hsm, this does
# NOT set key_encryption_key — no KEK is created, no software key is ever
# wrapped. The HSM is only used to route `hsm::softhsm2::<slot>::<uuid>`
# unique identifiers to the CryptoOracle, so both key generation and
# Encrypt/Sign for those keys execute directly on the HSM (PKCS#11).
#
# Requires:
#   - softhsm2.sh must already be sourced by the caller.
#   - bench_build_binaries (or bench_build_ckms) must have run, so KMS_BIN and
#     CKMS_BIN are set.
#
# Usage: bench_start_server_hsm_resident <port> <tmp_dir> [http_workers] [hsm_model] [hsm_slot] [hsm_password]
# Sets:  KMS_PID, HSM_SLOT_ID
bench_start_server_hsm_resident() {
  local port="$1" tmp_dir="$2" http_workers="${3:-}"
  local hsm_model="${4:-softhsm2}"
  local custom_slot="${5:-}"
  local custom_password="${6:-}"
  local sqlite_path="${tmp_dir}/kms-data"
  local kms_conf="${tmp_dir}/kms.toml"
  local kms_log="${tmp_dir}/kms.log"
  mkdir -p "$sqlite_path"

  _bench_resolve_hsm_model_env "${hsm_model}" "${tmp_dir}" "${custom_slot}" "${custom_password}" "bench_resident"
  local hsm_password="${_BENCH_HSM_PASSWORD}"

  cat >"${kms_conf}" <<EOF
default_username = "admin"

hsm_model    = "${hsm_model}"
hsm_admin    = ["admin"]
hsm_slot     = [${HSM_SLOT_ID}]
hsm_password = ["${hsm_password}"]

[db]
database_type = "sqlite"
sqlite_path   = "${sqlite_path}"

[http]
insecure_allow_unauthenticated = true
hostname = "0.0.0.0"
port     = ${port}
EOF

  if [ -n "${http_workers}" ]; then
    printf 'http_workers = %s\n' "${http_workers}" >>"${kms_conf}"
  fi

  echo "Starting KMS server (HSM-resident [${hsm_model}], no KEK) on port ${port}..."

  env \
    ${_BENCH_HSM_ENV_VARS[@]+"${_BENCH_HSM_ENV_VARS[@]}"} \
    "${KMS_BIN}" --config "${kms_conf}" \
    >"${kms_log}" 2>&1 &
  KMS_PID=$!
  export KMS_PID

  kms_wait_ready "http://127.0.0.1:${port}/kmip/2_1" "${KMS_PID}" "${kms_log}" 60
}

# Write a markdown benchmark report.
# Usage: bench_write_md <out_path> <kms_port> <criterion_md_path> [page_title]
bench_write_md() {
  local out_path="$1" kms_port="$2" criterion_md="$3" page_title="${4:-Benchmarks}"
  local bench_date kms_version lscpu_output bench_md

  bench_date="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  kms_version="$(curl -sf "http://127.0.0.1:${kms_port}/version" 2>/dev/null || echo "unknown")"
  lscpu_output="$(lscpu 2>/dev/null || echo "lscpu not available")"

  if [ -f "${criterion_md}" ]; then
    bench_md="$(cat "${criterion_md}")"
  else
    bench_md="No markdown report generated."
  fi

  mkdir -p "$(dirname "${out_path}")"
  cat >"${out_path}" <<MDEOF
# ${page_title}

> Generated on ${bench_date}
>
> KMS server version: ${kms_version}

## Machine Info

\`\`\`
${lscpu_output}
\`\`\`

${bench_md}
MDEOF
  echo "Written: ${out_path}"
}

# Snapshot machine and benchmark configuration into an env.json file.
# Usage: bench_collect_env <out_file> [hsm_backend] [command_used]
# Reads globals: BUILD_MODE, BENCH_VARIANT, BENCH_HTTP_WORKERS, BENCH_MODE,
#                BENCH_PROTOCOL, BENCH_TIME, BENCH_CONCURRENCY,
#                BENCH_WARMUP, BENCH_COOLDOWN, BENCH_COMMAND_USED, BENCH_HSM_BACKEND
bench_collect_env() {
  local out_file="$1"
  local hsm_backend="${2:-${BENCH_HSM_BACKEND:-}}"
  local command_used="${3:-${BENCH_COMMAND_USED:-}}"

  # Pass all bench globals as prefixed env vars so the Python snippet can read
  # them safely through os.environ (avoids bash quoting/expansion issues inside
  # the single-quoted heredoc).
  _BENCH_BUILD_MODE="${BUILD_MODE:-release}" \
    _BENCH_VARIANT="${BENCH_VARIANT:-non-fips}" \
    _BENCH_HTTP_WORKERS="${BENCH_HTTP_WORKERS:-}" \
    _BENCH_MODE="${BENCH_MODE:-all}" \
    _BENCH_PROTOCOL="${BENCH_PROTOCOL:-all}" \
    _BENCH_TIME="${BENCH_TIME:-20}" \
    _BENCH_CONCURRENCY="${BENCH_CONCURRENCY:-1,2,4,8,16}" \
    _BENCH_WARMUP="${BENCH_WARMUP:-5}" \
    _BENCH_COOLDOWN="${BENCH_COOLDOWN:-2}" \
    _BENCH_HSM_BACKEND="${hsm_backend}" \
    _BENCH_COMMAND_USED="${command_used}" \
    python3 - >"${out_file}" <<'PYEOF'
import json, os, re, subprocess
from datetime import datetime, timezone

def _read(path):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return ""

# ── CPU ──────────────────────────────────────────────────────────────────────
cpuinfo = _read("/proc/cpuinfo")
m = re.search(r"model name\s*:\s*(.+)", cpuinfo)
cpu_model = m.group(1).strip() if m else "unknown"
cpu_logical = len(re.findall(r"^processor\s*:", cpuinfo, re.MULTILINE))
# Count unique (physical_id, core_id) pairs to get physical core count.
phys = re.findall(r"^physical id\s*:\s*(\S+)", cpuinfo, re.MULTILINE)
core = re.findall(r"^core id\s*:\s*(\S+)", cpuinfo, re.MULTILINE)
cpu_physical = len(set(zip(phys, core))) if phys and core else cpu_logical
m = re.search(r"cpu MHz\s*:\s*([\d.]+)", cpuinfo)
cpu_mhz = round(float(m.group(1))) if m else None

# ── Memory ───────────────────────────────────────────────────────────────────
m = re.search(r"MemTotal:\s*(\d+)", _read("/proc/meminfo"))
mem_gb = round(int(m.group(1)) / 1024 / 1024, 1) if m else None

# ── OS / kernel ───────────────────────────────────────────────────────────────
os_name = "unknown"
for ln in _read("/etc/os-release").splitlines():
    if ln.startswith("PRETTY_NAME="):
        os_name = ln.split("=", 1)[1].strip('"\'')
        break
try:
    kernel = subprocess.check_output(["uname", "-r"], text=True).strip()
except Exception:
    kernel = "unknown"

# ── lscpu (best-effort) ───────────────────────────────────────────────────────
try:
    lscpu = subprocess.check_output(["lscpu"], text=True).strip()
except Exception:
    lscpu = ""

# ── Benchmark globals ────────────────────────────────────────────────────────
g = os.environ.get

def _int(key, default):
    try:
        return int(g(key, ""))
    except (ValueError, TypeError):
        return default

http_workers_raw = g("_BENCH_HTTP_WORKERS", "")
http_workers = _int("_BENCH_HTTP_WORKERS", None) if http_workers_raw else None

env = {
    "date": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    "build_mode":        g("_BENCH_BUILD_MODE", "release"),
    "variant":           g("_BENCH_VARIANT", "non-fips"),
    "http_workers":      http_workers,
    "hsm_backend":       g("_BENCH_HSM_BACKEND", None) or None,
    "command":           g("_BENCH_COMMAND_USED", None) or None,
    "bench_mode":        g("_BENCH_MODE", "all"),
    "bench_protocol":    g("_BENCH_PROTOCOL", "all"),
    "bench_time_s":      _int("_BENCH_TIME", 20),
    "bench_concurrency": g("_BENCH_CONCURRENCY", "1,2,4,8,16"),
    "bench_warmup_s":    _int("_BENCH_WARMUP", 5),
    "bench_cooldown_s":  _int("_BENCH_COOLDOWN", 2),
    "cpu_model":         cpu_model,
    "cpu_physical_cores": cpu_physical,
    "cpu_logical_cores": cpu_logical,
    "cpu_mhz":           cpu_mhz,
    "mem_gb":            mem_gb,
    "os":                os_name,
    "kernel":            kernel,
    "lscpu":             lscpu,
}
print(json.dumps(env, indent=2))
PYEOF
}

# Generate SVG charts and a markdown report from benchmark data.
# Call after running load tests and/or criterion benchmarks.
# Usage: bench_generate_report <kms_port> [docs_subdir] [is_hsm] [is_hsm_kek] [is_pkcs11]
#   docs_subdir defaults to "ckms_bench" (the shared software-bench baseline
#   used by bench/load). Pass a distinct name (e.g. "ckms_bench_hsm_delegated_proteccio" or
#   "ckms_bench_hsm_kek_softhsm2") to avoid clobbering that baseline with a different
#   benchmark's results — the docs dir is entirely replaced on each call.
#   is_hsm ("true"/"false", default "false"): when "true", passes --hsm to
#   plot_version_compare.py so the report's Protocols/Methodology sections
#   describe the HSM/CryptoOracle delegation model instead of the generic
#   software-bench text.
#   is_hsm_kek ("true"/"false", default "false"): when "true" (and is_hsm is
#   "false"), passes --kek to plot_version_compare.py so the report's
#   Protocols/Methodology sections keep the generic software-bench text but
#   are prefixed with a short note that the KEK (not the benchmarked keys)
#   is HSM-resident. Ignored if is_hsm is "true".
#   is_pkcs11 ("true"/"false", default "false"): when "true", passes
#   --pkcs11 to plot_version_compare.py so the report describes the real
#   dlopen()-based Cryptoki C API benchmark. May be combined with is_hsm=true
#   for PKCS#11 operations delegated to HSM-resident keys.
#   BENCH_DOCS_SUFFIX (env, optional): appended to docs_subdir, e.g. "_hr" or "2_ed25519".
#   BENCH_JOSE_CACHE_STATE (env, optional): "on"|"off"; renders the JOSE CEK cache report (bench:jose-cache).
# Reads:  $CRITERION_HOME/load_*.json  (load tests)
#         $CRITERION_HOME/criterion.json  (criterion benchmarks)
# Writes: $CRITERION_HOME/reports/<version>/  data files + report.md + SVGs
#         $CRITERION_HOME/reports/<version>/load/       load SVGs
#         $CRITERION_HOME/reports/<version>/criterion/  criterion SVGs
#         $CRITERION_HOME/reports/<version>/report.md   combined report
bench_generate_report() {
  local port="$1"
  # BENCH_DOCS_SUFFIX keeps a rerun on another device of the same model (e.g. Luna 2) from
  # replacing the first device's report: BENCH_DOCS_SUFFIX=2_ed25519 -> ..._luna2_ed25519.
  local docs_subdir="${2:-ckms_bench}${BENCH_DOCS_SUFFIX:-}"
  local is_hsm="${3:-false}"
  local is_hsm_kek="${4:-false}"
  local is_pkcs11="${5:-false}"
  local base_url_override="${6:-}"
  # Compute criterion home step-by-step to avoid deeply nested expansions.
  local crit_home
  if [ -n "${CRITERION_HOME:-}" ]; then
    crit_home="${CRITERION_HOME}"
  elif [ -n "${CARGO_TARGET_DIR:-}" ]; then
    crit_home="${CARGO_TARGET_DIR}/criterion"
  else
    # shellcheck disable=SC2119
    crit_home="$(get_repo_root)/target/criterion"
  fi

  local report_dir="${crit_home}/reports"
  # shellcheck disable=SC2119
  local plot_script="${MISE_CONFIG_ROOT:-$(get_repo_root)}/.mise/scripts/bench/plot_version_compare.py"

  # Derive version label from running server (only the numeric part, e.g. "5.24.0").
  local base_url="${base_url_override:-http://127.0.0.1:${port}}"
  local raw_version
  raw_version="$(curl -sf "${base_url}/version" 2>/dev/null || true)"
  # Strip JSON quotes then take only the first whitespace-delimited token.
  version="$(printf '%s' "${raw_version}" | tr -d '"' | awk '{print $1}')"
  [ -z "${version}" ] && version="current"

  echo "Collecting results for version '${version}'..."
  mkdir -p "${report_dir}/${version}"

  echo "Collecting environment data..."
  bench_collect_env "${report_dir}/${version}/env.json" "${BENCH_HSM_BACKEND:-}" "${BENCH_COMMAND_USED:-}"

  local found=0
  for f in "${crit_home}"/load_*.json; do
    [ -f "$f" ] && cp "$f" "${report_dir}/${version}/" && found=1
  done
  if [ -f "${crit_home}/criterion.json" ]; then
    cp "${crit_home}/criterion.json" "${report_dir}/${version}/"
    found=1
  fi

  if [ "${found}" -eq 0 ]; then
    echo "WARNING: no benchmark data files found in ${crit_home}"
    return 0
  fi

  echo "Generating report..."
  local plot_args=("${report_dir}" "${version}")
  if [ "${is_hsm}" = "true" ]; then
    plot_args+=("--hsm")
  elif [ "${is_hsm_kek}" = "true" ]; then
    plot_args+=("--kek")
  fi
  if [ "${is_pkcs11}" = "true" ]; then
    plot_args+=("--pkcs11")
  fi
  if [ -n "${BENCH_JOSE_CACHE_STATE:-}" ]; then
    plot_args+=("--jose-cache" "${BENCH_JOSE_CACHE_STATE}")
  fi
  if [ -n "${BENCH_HSM_BACKEND:-}" ]; then
    plot_args+=("--hsm-backend" "${BENCH_HSM_BACKEND}")
  fi
  if [ -n "${BENCH_COMMAND_USED:-}" ]; then
    plot_args+=("--command" "${BENCH_COMMAND_USED}")
  fi
  python3 "${plot_script}" "${plot_args[@]}" || {
    echo "WARNING: report generation failed — raw data is in ${report_dir}/${version}/"
    return 0
  }

  echo ""
  echo "Report      : ${report_dir}/${version}/report.md"
  echo "Load charts : ${report_dir}/${version}/load/"
  echo "Crit charts : ${report_dir}/${version}/criterion/"

  # Mirror the freshly generated report into the documentation tree so the
  # checked-in docs always reflect the latest run (committed by the CI job or
  # the developer's local run). Sanity runs (2 s/level, debug build) only
  # smoke-test the pipeline: never let them overwrite the published reports.
  if [ "${BENCH_SANITY:-}" = "true" ]; then
    echo "Sanity run: leaving documentation/docs/benchmarks/${docs_subdir} untouched."
    return 0
  fi
  local docs_bench_dir
  # shellcheck disable=SC2119
  docs_bench_dir="$(get_repo_root)/documentation/docs/benchmarks/${docs_subdir}"
  echo "Updating docs: ${docs_bench_dir}..."
  rm -rf "${docs_bench_dir:?}"
  mkdir -p "${docs_bench_dir}"
  cp -r "${report_dir}/${version}/." "${docs_bench_dir}/"
  echo "Docs updated."
}
