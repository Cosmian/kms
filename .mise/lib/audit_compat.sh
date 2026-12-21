#!/usr/bin/env bash
# Shared helpers for the OpenSearch/Splunk audit JSONL compatibility mise tasks
# (test:obs:audit-opensearch, test:obs:audit-splunk). Keeps the container
# lifecycle and Python setup boilerplate in one place instead of duplicated per backend.

[ -n "${_MISE_AUDIT_COMPAT_SH_LOADED:-}" ] && return 0
_MISE_AUDIT_COMPAT_SH_LOADED=1

_AUDIT_COMPAT_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${_MISE_COMMON_SH_LOADED:-}" ]; then
  # shellcheck source=.mise/lib/common.sh
  source "${_AUDIT_COMPAT_LIB_DIR}/common.sh"
fi

# require_cmd docker/python3/curl, common to both backends.
# Usage: audit_compat_require_common_cmds "OpenSearch"
audit_compat_require_common_cmds() {
  require_cmd docker "Docker is required to run the ephemeral $1 container."
  require_cmd python3
  require_cmd curl
}

# Runs docker compose against the root docker-compose.yml with an isolated project name and profile.
# Usage: audit_compat_compose "${REPO_ROOT}" "${COMPOSE_PROJECT}" "<profile>" <compose-args...>
audit_compat_compose() {
  local repo_root="$1" project="$2" profile="$3"
  shift 3
  COMPOSE_PROJECT_NAME="${project}" docker compose -f "${repo_root}/docker-compose.yml" --profile "${profile}" "$@"
}

# Registers an EXIT trap that prints compose logs on failure and tears down the project.
# Usage: audit_compat_compose_cleanup_trap "${REPO_ROOT}" "${COMPOSE_PROJECT}" "<profile>"
audit_compat_compose_cleanup_trap() {
  _AUDIT_COMPAT_CLEANUP_ROOT="$1"
  _AUDIT_COMPAT_CLEANUP_PROJECT="$2"
  _AUDIT_COMPAT_CLEANUP_PROFILE="$3"
  _audit_compat_cleanup() {
    local rc=$?
    if [ "${rc}" -ne 0 ]; then
      print_warning "Dumping compose logs for ${_AUDIT_COMPAT_CLEANUP_PROJECT}" >&2
      audit_compat_compose "${_AUDIT_COMPAT_CLEANUP_ROOT}" "${_AUDIT_COMPAT_CLEANUP_PROJECT}" "${_AUDIT_COMPAT_CLEANUP_PROFILE}" logs --tail=50 >&2 || true
    fi
    print_status "Stopping compose stack ${_AUDIT_COMPAT_CLEANUP_PROJECT}"
    audit_compat_compose "${_AUDIT_COMPAT_CLEANUP_ROOT}" "${_AUDIT_COMPAT_CLEANUP_PROJECT}" "${_AUDIT_COMPAT_CLEANUP_PROFILE}" down -v --remove-orphans >/dev/null 2>&1 || true
    exit "${rc}"
  }
  trap _audit_compat_cleanup EXIT
}

# Installs the shared Python requirements into an isolated, reusable venv under
# target/ (never the system python3, see review feedback on PR #1131), and
# prints the venv's python3 executable path on stdout.
# Usage: PYTHON_BIN=$(audit_compat_python "${REPO_ROOT}")
audit_compat_python() {
  local repo_root="$1"
  local venv_dir="${repo_root}/target/audit-compat-venv"
  local ok='import sys; sys.exit(sys.version_info < (3, 12))'
  local py
  py="$(pick_python312)"
  # A venv left by an older python3 is unusable: recreate it.
  if [ -x "${venv_dir}/bin/python3" ] && ! "${venv_dir}/bin/python3" -c "$ok"; then
    rm -rf "${venv_dir}"
  fi
  if [ ! -x "${venv_dir}/bin/python3" ]; then
    "$py" -m venv "${venv_dir}" >&2
  fi
  "${venv_dir}/bin/python3" -m pip install --quiet --require-hashes -r "${repo_root}/.mise/scripts/test/obs/requirements-audit-compat.txt" >&2
  echo "${venv_dir}/bin/python3"
}
