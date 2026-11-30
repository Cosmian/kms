#!/usr/bin/env bash
# .mise/lib/ckms.sh — Shared ckms CLI invocation helpers.
#
# Reads CKMS_BIN (defaults to get_ckms_bin) and KMS_CKMS_CONF (set by kms_write_ckms_conf).
#
# Provides:
#   ckms <args...>          — run ckms with --conf-path "${KMS_CKMS_CONF}"
#   ckms_run <args...>      — alias of ckms
#   ckms_json <args...>     — run ckms with COSMIAN_KMS_CLI_FORMAT=json
#   ckms_run_fail <args...> — run ckms and abort if it unexpectedly succeeds
#   extract_uid             — read ckms JSON from stdin and print unique_identifier

[ -n "${_MISE_CKMS_SH_LOADED:-}" ] && return 0
_MISE_CKMS_SH_LOADED=1

_CKMS_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${_MISE_COMMON_SH_LOADED:-}" ]; then
  # shellcheck source=.mise/lib/common.sh
  source "${_CKMS_LIB_DIR}/common.sh"
fi
if [ -z "${_MISE_KMS_BUILD_SH_LOADED:-}" ]; then
  # shellcheck source=.mise/lib/kms_build.sh
  source "${_CKMS_LIB_DIR}/kms_build.sh"
fi

ckms() {
  "${CKMS_BIN:-$(get_ckms_bin)}" --conf-path "${KMS_CKMS_CONF:?}" "$@"
}

ckms_run() {
  ckms "$@"
}

ckms_json() {
  COSMIAN_KMS_CLI_FORMAT=json ckms "$@"
}

ckms_run_fail() {
  local bin="${CKMS_BIN:-$(get_ckms_bin)}"
  : "${KMS_CKMS_CONF:?}"
  [ -x "${bin}" ] || print_error "ckms binary not found: ${bin}"
  if "${bin}" --conf-path "${KMS_CKMS_CONF}" "$@" 2>/dev/null; then
    print_error "expected ckms command to fail: $*"
  fi
}

extract_uid() {
  grep -o '"unique_identifier": *"[^"]*"' | head -1 | sed 's/"unique_identifier": *"//;s/"$//'
}
