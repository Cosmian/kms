#!/usr/bin/env bash
# .mise/lib/openssl.sh — Read the OpenSSL versions pinned in crate/crypto/openssl_versions.json,
# the single source of truth shared with crate/crypto/build.rs, the Nix build and the CI.
#
# Source this from a script:
#   source "${MISE_CONFIG_ROOT:-.}/.mise/lib/openssl.sh"
#
# Provides (`which` is `main` for the linked library, `fips` for the CMVP-validated provider):
#   openssl_version <which>   e.g. 3.6.5
#   openssl_sha256 <which>
#   openssl_url <which>       download URL of the source tarball on the Cosmian mirror
#   openssl_non_fips_prefix   sets OPENSSL_NON_FIPS_PREFIX to this workspace's non-FIPS
#                             OpenSSL install prefix (built by crate/crypto/build.rs if absent)

# ── Guard ─────────────────────────────────────────────────────────────────────
[ -n "${_MISE_OPENSSL_SH_LOADED:-}" ] && return 0
_MISE_OPENSSL_SH_LOADED=1
_MISE_OPENSSL_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

_OPENSSL_VERSIONS_JSON="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/crate/crypto/openssl_versions.json"

# _openssl_field <which> <version|sha256>
_openssl_field() {
  local which="$1" field="$2"
  case "$which" in main | fips) ;; *)
    echo "openssl_${field}: expected 'main' or 'fips', got '${which}'" >&2
    return 2
    ;;
  esac
  if command -v jq >/dev/null 2>&1; then
    jq -er --arg w "$which" --arg f "$field" '.[$w][$f]' "$_OPENSSL_VERSIONS_JSON"
  else
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]][sys.argv[3]])' \
      "$_OPENSSL_VERSIONS_JSON" "$which" "$field"
  fi
}

openssl_version() { _openssl_field "$1" version; }
openssl_sha256() { _openssl_field "$1" sha256; }
openssl_url() {
  local version
  version="$(openssl_version "$1")" || return
  echo "https://package.cosmian.com/openssl/openssl-${version}.tar.gz"
}

# Sets OPENSSL_NON_FIPS_PREFIX to the static non-FIPS OpenSSL that crate/crypto/build.rs installs
# into this workspace's target dir, building it first if needed. Third-party Rust/C tools link it
# (OPENSSL_DIR / pkg-config) instead of the runner's system OpenSSL, which is 3.0 on Ubuntu CI.
# The non-FIPS prefix only: the FIPS prefix's openssl.cnf activates fips.so.
openssl_non_fips_prefix() {
  # common.sh is loaded here only: the packaging scripts that source this file must not get it.
  if [ -z "${_MISE_COMMON_SH_LOADED:-}" ]; then
    # shellcheck source=.mise/lib/common.sh
    source "${_MISE_OPENSSL_LIB_DIR}/common.sh"
  fi
  require_cmd cargo

  local repo_root target_dir
  repo_root="$(get_repo_root "${MISE_CONFIG_ROOT:-.}")"
  # build.rs puts the prefix in the host target dir; inside nix-shell CARGO_TARGET_DIR is that
  # dir plus a per-variant suffix (shell.nix) and build.rs skips its own OpenSSL build.
  target_dir="${CARGO_TARGET_DIR:-${repo_root}/target}"
  target_dir="${target_dir%/nix-fips}"
  target_dir="${target_dir%/nix-non-fips}"

  print_status "Building this workspace's non-FIPS OpenSSL $(openssl_version main) (cargo build \
-p cosmian_kms_crypto --features non-fips), if not already built"
  (cd "$repo_root" && cargo build -p cosmian_kms_crypto --features non-fips)

  # Mirrors crate/crypto/build.rs's prefix naming: `openssl-<version>-<os>-<arch>`
  # for FIPS, `openssl-non-fips-<version>-<os>-<arch>` for non-FIPS. The version is globbed so
  # this does not track the pinned OpenSSL version; os/arch are this host's (CARGO_CFG_TARGET_*),
  # because the target dir can also hold prefixes of other platforms (Docker builds on macOS).
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  [ "$os" = darwin ] && os=macos
  arch="$(uname -m)"
  [ "$arch" = arm64 ] && arch=aarch64
  # The newest prefix holding an openssl.pc (a stale prefix of an older OpenSSL may have none).
  _openssl_find_prefix() {
    local c
    OPENSSL_NON_FIPS_PREFIX=""
    for c in "${target_dir}"/openssl-non-fips-*-"${os}"-"${arch}"; do
      [ -f "${c}/lib/pkgconfig/openssl.pc" ] && OPENSSL_NON_FIPS_PREFIX="$c"
    done
    return 0
  }
  _openssl_find_prefix
  if [ -z "$OPENSSL_NON_FIPS_PREFIX" ]; then
    # Inside nix-shell build.rs reuses the Nix OpenSSL and builds no prefix: build it here,
    # outside the Nix OpenSSL override, into the host target dir.
    print_status "No usable OpenSSL prefix under ${target_dir}: building one (OPENSSL_DIR unset)"
    (cd "$repo_root" && env -u OPENSSL_DIR CARGO_TARGET_DIR="$target_dir" \
      cargo build -p cosmian_kms_crypto --features non-fips)
    _openssl_find_prefix
  fi
  if [ -z "$OPENSSL_NON_FIPS_PREFIX" ]; then
    print_error "No openssl.pc found under ${target_dir}/openssl-non-fips-*-${os}-${arch}/lib/pkgconfig; \
this workspace's OpenSSL build layout may have changed (see crate/crypto/build.rs)"
  fi
}
