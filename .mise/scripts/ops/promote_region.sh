#!/usr/bin/env bash
# Promote a follower region to leader after the leader region is lost (runbook: high_availability_mode.md).
#
#   promote_region.sh --region-id ID --config kms.toml --database-url URL [--old-leader-url URL]
#                     [--claim-ttl-minutes N] [--timeout SECS] [--force] [--restart-cmd CMD]
#
# Steps, in order; any failure stops the promotion and leaves the follower untouched:
#   1. Fence:   refuse to promote while the old leader still answers on --old-leader-url /health, or when it
#               is unreachable for a reason other than a refused connection (possible partition) unless --force.
#               Without --old-leader-url, nothing proves the old leader is down: --force is required.
#   2. Claim:   wait for the replicated `region_leader` claim of the old leader to expire (the server refuses to
#               start as a second leader while the claim is fresh), or delete it with --force once the operator
#               has fenced the old leader by other means (stop, network isolation, power off). An absent claim
#               row counts as released: it is absent too when the claim never replicated to this region.
#   3. Config:  set `region_role = "leader"` and `region_id = ID` in the TOML configuration file
#               (the previous file is kept as <config>.bak) and flush it to disk with `sync`, so that a power
#               cut right after the promotion cannot bring back the previous role.
#   4. Restart: run --restart-cmd, which restarts the KMS with the updated file.
#
# The `parameters` table is read and written by the SQL client `psql "$DATABASE_URL" -X -A -t -q` that receives the
# statement on stdin. KMS_PROMOTE_SQL_CMD replaces it, for example `mysql -N -B ...` for Galera or
# `docker exec -i pgedge2 psql -U kms -d kms -X -A -t -q`.
# Prints `PROMOTE_REGION_OK region=<id> elapsed=<n>s` on success.
set -euo pipefail

MISE_CONFIG_ROOT="${MISE_CONFIG_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
# shellcheck source=.mise/lib/common.sh
source "${MISE_CONFIG_ROOT}/.mise/lib/common.sh"

REGION_ID=""
CONFIG=""
DATABASE_URL=""
OLD_LEADER_URL=""
CLAIM_TTL_MINUTES=5
TIMEOUT=0
FORCE=0
RESTART_CMD=""

usage() { sed -n '2,23p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
die() {
  echo "promote_region: $*" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --region-id)
      REGION_ID="${2:?--region-id needs a value}"
      shift 2
      ;;
    --config)
      CONFIG="${2:?--config needs a value}"
      shift 2
      ;;
    --database-url)
      DATABASE_URL="${2:?--database-url needs a value}"
      shift 2
      ;;
    --old-leader-url)
      OLD_LEADER_URL="${2:?--old-leader-url needs a value}"
      shift 2
      ;;
    --claim-ttl-minutes)
      CLAIM_TTL_MINUTES="${2:?--claim-ttl-minutes needs a value}"
      shift 2
      ;;
    --timeout)
      TIMEOUT="${2:?--timeout needs a value}"
      shift 2
      ;;
    --restart-cmd)
      RESTART_CMD="${2:?--restart-cmd needs a value}"
      shift 2
      ;;
    --force)
      FORCE=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "unknown argument: $1"
      ;;
  esac
done

[[ "${REGION_ID}" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "--region-id must be 1-64 characters from [A-Za-z0-9._-]"
[ -n "${CONFIG}" ] || die "--config is required"
[ -f "${CONFIG}" ] || die "configuration file not found: ${CONFIG}"
[[ "${CLAIM_TTL_MINUTES}" =~ ^[0-9]{1,4}$ ]] && [ "$((10#${CLAIM_TTL_MINUTES}))" -ge 1 ] && [ "$((10#${CLAIM_TTL_MINUTES}))" -le 1440 ] ||
  die "--claim-ttl-minutes must be an integer from 1 to 1440, like region_leader_claim_ttl_minutes"
CLAIM_TTL_MINUTES=$((10#${CLAIM_TTL_MINUTES}))
[[ "${TIMEOUT}" =~ ^[0-9]{1,9}$ ]] || die "--timeout must be a non-negative integer"
if [ -z "${KMS_PROMOTE_SQL_CMD:-}" ]; then
  [ -n "${DATABASE_URL}" ] || die "--database-url is required (or set KMS_PROMOTE_SQL_CMD)"
  command -v psql >/dev/null 2>&1 || die "psql not found (or set KMS_PROMOTE_SQL_CMD)"
fi
# Claims expire after the TTL; allow one extra minute for the replication lag of the last refresh.
[ "${TIMEOUT}" -gt 0 ] || TIMEOUT=$((CLAIM_TTL_MINUTES * 60 + 60))

run_sql() {
  if [ -n "${KMS_PROMOTE_SQL_CMD:-}" ]; then
    # Word splitting of the operator-provided command is intended.
    # shellcheck disable=SC2086
    printf '%s\n' "$1" | ${KMS_PROMOTE_SQL_CMD}
  else
    printf '%s\n' "$1" | psql "${DATABASE_URL}" -X -A -t -q
  fi
}

# Prints the stored claim, or nothing when the row is absent.
read_claim() { run_sql "SELECT value FROM parameters WHERE name = 'region_leader';" | tr -d '[:space:]'; }

# Succeeds when the claim row is absent, ours, or older than the TTL.
claim_released() {
  local claim holder ts now
  claim="$(read_claim)" || return 1
  [ -n "${claim}" ] || return 0
  holder="${claim%,*}"
  ts="${claim##*,}"
  [[ "${ts}" =~ ^[0-9]+$ ]] && [ "${holder}" != "${claim}" ] || die "malformed region_leader claim '${claim}'; inspect it, then use --force"
  [ "${holder}" != "${REGION_ID}" ] || return 0
  now="$(date +%s)"
  [ $((now - ts)) -ge $((CLAIM_TTL_MINUTES * 60)) ]
}

start="$(date +%s)"

echo "[1/4] Fencing: checking that the old leader is down"
if [ -n "${OLD_LEADER_URL}" ]; then
  curl_rc=0
  code="$(curl -sk --max-time 5 -o /dev/null -w '%{http_code}' -- "${OLD_LEADER_URL%/}/health")" || curl_rc=$?
  [ "${code}" = "000" ] || die "old leader still answers on ${OLD_LEADER_URL} (HTTP ${code}); fence it first"
  # Only a refused connection (curl exit 7) proves the old leader is down: a timeout may be a partition.
  if [ "${curl_rc}" -ne 7 ] && [ "${FORCE}" != "1" ]; then
    die "cannot prove the old leader is down (curl exit ${curl_rc}); fence it and re-run with --force"
  fi
elif [ "${FORCE}" = "1" ]; then
  echo "  --old-leader-url not given: --force, the operator has fenced the old leader"
else
  die "--old-leader-url is required to prove the old leader is down; once it is fenced by other means, use --force"
fi

echo "[2/4] Claim: waiting for the old leader's claim to expire (timeout ${TIMEOUT}s)"
if [ "${FORCE}" = "1" ]; then
  run_sql "DELETE FROM parameters WHERE name = 'region_leader';" >/dev/null
  echo "  --force: claim deleted"
else
  WAIT_INTERVAL=2 wait_for_command "${TIMEOUT}" claim_released || die "the old leader's claim did not expire within ${TIMEOUT}s; fence the old leader and re-run with --force"
fi

echo "[3/4] Config: ${CONFIG} -> region_role = \"leader\", region_id = \"${REGION_ID}\""
tmp="$(mktemp "${CONFIG}.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
printf 'region_role = "leader"\nregion_id = "%s"\n' "${REGION_ID}" >"${tmp}"
# TOML top-level keys must precede the first table, hence the prepend; drop any previous (commented or not) value.
# grep exits 1 when nothing is left to print, and 2 on a read error, which must not truncate the file.
grep_rc=0
grep -Ev '^[[:space:]]*#?[[:space:]]*(region_role|region_id)[[:space:]]*=' "${CONFIG}" >>"${tmp}" || grep_rc=$?
[ "${grep_rc}" -le 1 ] || die "cannot read ${CONFIG}"
cp -p "${CONFIG}" "${CONFIG}.bak"
mode="$(stat -c '%a' "${CONFIG}" 2>/dev/null || stat -f '%Lp' "${CONFIG}")"
chmod "${mode}" "${tmp}"
mv "${tmp}" "${CONFIG}"
sync
echo "  previous configuration saved to ${CONFIG}.bak; new role flushed to disk"

echo "[4/4] Restart"
if [ -n "${RESTART_CMD}" ]; then
  bash -c "${RESTART_CMD}" || die "restart command failed"
else
  echo "  no --restart-cmd: restart the KMS with the updated configuration now"
fi

echo "PROMOTE_REGION_OK region=${REGION_ID} elapsed=$(($(date +%s) - start))s"
