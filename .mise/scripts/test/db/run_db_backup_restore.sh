#!/usr/bin/env bash
# Backup, disaster, restore and verify the database of one backend, with timings.
#
#   run_db_backup_restore.sh --backend sqlite|postgresql|pgbackrest|mysql|galera --kms BIN --ckms BIN
#                            [--variant fips|non-fips] [--artifacts-dir DIR]
#
# Flow: start the database and a host KMS, fill it with `populate_db.sh populate`, take the backup while the KMS runs,
# write two marker objects after it, destroy the database, then restore it in every scenario of the backend and
# check it with `populate_db.sh verify` plus a `ckms locate` of the markers:
#   sqlite      online backup (Python sqlite3 backup API)                              -> markers lost
#   postgresql  pg_basebackup + continuous WAL archiving: base only, PITR to a time,
#               PITR to the end of the archive                                          -> see check_markers
#   pgbackrest  pgBackRest full backup + WAL archive (archive-push): base only, PITR to a time, PITR to the end,
#               and `pgbackrest verify` on a corrupted repository
#   galera      2-node Percona XtraDB Cluster, XtraBackup backup + prepare: loss of one node (SST), then loss of the
#               whole cluster (copy-back on one node, bootstrap, SST of the second node)
#   mysql       mysqldump --single-transaction + streamed binary logs: dump only, PITR to a position, PITR to the end
# The measured durations are written to DIR/backup-restore-<backend>.tsv and printed as a table.
set -euo pipefail

# shellcheck source=.mise/lib/common.sh
source "${MISE_CONFIG_ROOT}/.mise/lib/common.sh"
# shellcheck source=.mise/lib/kms_server.sh
source "${MISE_CONFIG_ROOT}/.mise/lib/kms_server.sh"
REPO_ROOT="$(get_repo_root "${MISE_CONFIG_ROOT}")"
# Client configs hold repo-root-relative certificate paths.
cd "${REPO_ROOT}"

# Test-only password of the ephemeral database containers (loopback only).
readonly DB_PASSWORD="kms-backup-restore"
readonly TAG_AFTER_BACKUP="bkr-after-backup" TAG_AFTER_TARGET="bkr-after-target"
readonly CERT_DIR="${REPO_ROOT}/test_data/certificates/client_server"
readonly OWNER_CONF="${REPO_ROOT}/test_configs/client/cert_owner.toml"

BACKEND="" KMS_BIN="" CKMS_BIN="" VARIANT="fips" ARTIFACTS_DIR="${REPO_ROOT}/target/db-backup-restore"
KMS_PID="" KMS_PORT="" KMS_RUNS=0 DB="kms-bkr-db-$$" DB_PORT="" DB_IMAGE="" BINLOG_IMAGE="" BUILT_IMAGE=""
WAL_VOLUME="kms-bkr-pgwal-$$" BACKUP_VOLUME="kms-bkr-pgbackup-$$" BINLOG_VOLUME="kms-bkr-binlog-$$"
BINLOG_FILE="" BINLOG_START_POS=""
WORK_DIR="$(mktemp -d -t kms-db-backup-restore-XXXXXX)"
VOLUMES=()
REPORT=""
BACKUP_SECONDS=0 DISASTER_AT=0 BACKUP_DONE_AT=0
# Copy then rename: a server killed mid-copy must not leave a truncated segment under its final name.
PG_ARCHIVE_COMMAND='test ! -f /wal/%f && cp %p /wal/%f.tmp && mv /wal/%f.tmp /wal/%f'
# The data directory of the PostgreSQL image under test (the pgEdge image of the Spock backend differs).
PG_DATA_DIR=/var/lib/postgresql/data

# Remove the server, the containers, the volumes and the working directory on exit.
cleanup() {
  local status="$?" volume
  [ -z "${KMS_PID}" ] || kill "${KMS_PID}" 2>/dev/null || true
  docker rm --force --volumes "${DB}" "${DB}-binlog" "${DB}-b" >/dev/null 2>&1 || true
  docker network rm "${DB}-net" >/dev/null 2>&1 || true
  for volume in ${VOLUMES[@]+"${VOLUMES[@]}"}; do docker volume rm --force "${volume}" >/dev/null 2>&1 || true; done
  if [ "${status}" != 0 ] && [ -d "${WORK_DIR}" ]; then
    mkdir -p "${ARTIFACTS_DIR}/${BACKEND}-failure" && cp -a "${WORK_DIR}/." "${ARTIFACTS_DIR}/${BACKEND}-failure/" 2>/dev/null || true
  fi
  [ -z "${BUILT_IMAGE}" ] || docker rmi --force "${BUILT_IMAGE}" >/dev/null 2>&1 || true
  rm -rf -- "${WORK_DIR:?}"
  exit "${status}"
}
trap cleanup EXIT

while [ "$#" -gt 0 ]; do
  case "$1" in
    --backend) BACKEND="$2" ;;
    --kms) KMS_BIN="$2" ;;
    --ckms) CKMS_BIN="$2" ;;
    --variant) VARIANT="$2" ;;
    --artifacts-dir) ARTIFACTS_DIR="$2" ;;
    *) print_error "Unknown argument: $1" ;;
  esac
  shift 2
done
case "${BACKEND}" in sqlite | postgresql | pgbackrest | mysql | galera | spock) ;; *) print_error "--backend must be sqlite, postgresql, pgbackrest, mysql, galera or spock" ;; esac
[ -x "${KMS_BIN}" ] || print_error "--kms is not an executable file: ${KMS_BIN}"
[ -x "${CKMS_BIN}" ] || print_error "--ckms is not an executable file: ${CKMS_BIN}"
[ ! -e /etc/cosmian/kms.toml ] || print_error "/etc/cosmian/kms.toml would override the server CLI flags; move it away."
require_cmd jq
require_cmd curl
require_cmd python3
if [ "${BACKEND}" != sqlite ]; then
  docker_ready || print_error "Docker must be running for the ${BACKEND} backup/restore test."
  case "${BACKEND}" in
    postgresql | pgbackrest) DB_IMAGE="$(compose_image postgres)" ;;
    galera) DB_IMAGE="$(compose_image galera-1)" ;;
    spock)
      DB_IMAGE="$(compose_image pgedge-1)"
      PG_DATA_DIR=/var/lib/pgsql/16/data
      ;;
    *)
      DB_IMAGE="$(compose_image mysql)"
      # The mysql image has no mysqlbinlog: the Percona XtraDB Cluster image of the Galera profile ships it.
      BINLOG_IMAGE="$(compose_image percona)"
      ;;
  esac
fi
mkdir -p "${ARTIFACTS_DIR}"
ARTIFACTS_DIR="$(cd "${ARTIFACTS_DIR}" && pwd)"
REPORT="${ARTIFACTS_DIR}/backup-restore-${BACKEND}.tsv"
printf 'scenario\tbackup_s\trto_s\trpo_s\tnote\n' >"${REPORT}"

# ── KMS server and ckms ─────────────────────────────────────────────────────────

# Probe the mTLS KMIP endpoint: an empty request is answered 422 once the server is up.
probe_kms() {
  local code
  code="$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' --cacert "${CERT_DIR}/ca/ca.crt" \
    --cert "${CERT_DIR}/owner/owner.client.acme.com.crt" --key "${CERT_DIR}/owner/owner.client.acme.com.key" \
    --resolve "kmserver.acme.com:${KMS_PORT}:127.0.0.1" -X POST -H 'Content-Type: application/json' -d '{}' \
    "https://kmserver.acme.com:${KMS_PORT}/kmip/2_1" 2>/dev/null || true)"
  [ "${code}" = 422 ]
}

# Print the KMS database flags for a database name (a directory for sqlite).
kms_db_args() {
  case "${BACKEND}" in
    sqlite) echo "--database-type sqlite --sqlite-path $1" ;;
    postgresql | pgbackrest | spock) echo "--database-type postgresql --database-url postgresql://kms:${DB_PASSWORD}@127.0.0.1:${DB_PORT}/$1" ;;
    mysql | galera) echo "--database-type mysql --database-url mysql://kms:${DB_PASSWORD}@127.0.0.1:${DB_PORT}/$1" ;;
  esac
}

# Start the host KMS on the database $1 and wait until it answers.
kms_up() {
  local run_dir="${WORK_DIR}/kms-$((++KMS_RUNS))" attempt
  local -a db_args
  read -r -a db_args <<<"$(kms_db_args "$1")"
  mkdir -p "${run_dir}/workspace" "${run_dir}/tmp"
  for attempt in 1 2 3; do
    KMS_PORT="$(kms_pick_free_port)"
    env -u COSMIAN_KMS_CONF "${KMS_BIN}" "${db_args[@]}" --hostname 127.0.0.1 --port "${KMS_PORT}" \
      --root-data-path "${run_dir}/workspace" --tmp-path "${run_dir}/tmp" \
      --tls-cert-file "${CERT_DIR}/server/kmserver.acme.com.crt" --tls-key-file "${CERT_DIR}/server/kmserver.acme.com.key" \
      --clients-ca-cert-file "${CERT_DIR}/ca/ca.crt" >"${run_dir}/kms.log" 2>&1 &
    KMS_PID=$!
    wait_for_command 120 kms_ready_or_dead || true
    ! probe_kms || return 0
    grep -q 'Address already in use' "${run_dir}/kms.log" || break
    print_warning "KMS port ${KMS_PORT} was taken, retrying (${attempt}/3)"
  done
  tail -n 30 "${run_dir}/kms.log" >&2
  print_error "the KMS did not start on database $1"
}

# Stops the wait for the KMS as soon as its process exited.
kms_ready_or_dead() { probe_kms || ! kill -0 "${KMS_PID}" 2>/dev/null; }

kms_down() {
  [ -z "${KMS_PID}" ] || {
    kill "${KMS_PID}" 2>/dev/null || true
    wait "${KMS_PID}" 2>/dev/null || true
  }
  KMS_PID=""
}

kms_url() { echo "https://127.0.0.1:${KMS_PORT}"; }

# ckms as the owner of the objects.
ckms_owner() {
  COSMIAN_KMS_CLI_FORMAT=json "${CKMS_BIN}" -c "${OWNER_CONF}" --url "$(kms_url)" "$@" </dev/null
}

populate() {
  bash "${REPO_ROOT}/.mise/scripts/test/db/populate_db.sh" populate --ckms "${CKMS_BIN}" --url "$(kms_url)" \
    --state-dir "${WORK_DIR}/state" --variant "${VARIANT}"
}

# Replay the objects recorded by populate; succeeds only when every one is back.
verify() {
  bash "${REPO_ROOT}/.mise/scripts/test/db/populate_db.sh" verify --ckms "${CKMS_BIN}" --url "$(kms_url)" \
    --state-dir "${WORK_DIR}/state" --variant "${VARIANT}"
}

# Create the marker object tagged $1 (a write that a backup taken earlier cannot contain).
create_marker() {
  ckms_owner sym keys create --number-of-bits 256 --tag "$1" "$1" >/dev/null
}

# Number of objects tagged $1; the locate itself must succeed.
count_marker() {
  ckms_owner locate --tag "$1" | jq -r '(.unique_identifiers // []) | length'
}

# check_markers <after-backup: present|absent> <after-target: present|absent|any>
check_markers() {
  local tag expected count
  for tag in "${TAG_AFTER_BACKUP}:$1" "${TAG_AFTER_TARGET}:$2"; do
    expected="${tag#*:}"
    [ "${expected}" != any ] || continue
    count="$(count_marker "${tag%%:*}")"
    case "${expected}" in
      present) [ "${count}" = 1 ] || print_error "marker ${tag%%:*} should be restored (found ${count})" ;;
      absent) [ "${count}" = 0 ] || print_error "marker ${tag%%:*} must not be restored (found ${count})" ;;
    esac
  done
}

# A database that lost its data must fail the verification: guards the verification itself.
verify_fails_on_empty_database() {
  kms_up "$1"
  if verify >"${WORK_DIR}/empty-verify.log" 2>&1; then
    kms_down
    print_error "populate_db.sh verify passed on an empty database: the verification has no teeth"
  fi
  kms_down
  print_status "verification correctly fails on an empty database"
}

# The documented integrity check $2 must accept the intact backup and the check $3 must reject the corrupted one; $1 names
# the check. Accepting the intact backup first means a check that always fails cannot satisfy the test.
detect_corruption() {
  local name="$1" intact_check="$2" corrupt_check="$3"
  "${intact_check}" >"${WORK_DIR}/intact-check.log" 2>&1 || {
    cat "${WORK_DIR}/intact-check.log" >&2
    print_error "${name} rejects the intact backup"
  }
  if "${corrupt_check}" >"${WORK_DIR}/corrupt-check.log" 2>&1; then
    print_error "${name} accepted a corrupted backup: the corruption is not detected"
  fi
  print_status "${name}: intact backup accepted, corrupted backup rejected ($(tail -n1 "${WORK_DIR}/corrupt-check.log" | cut -c1-100))"
}

# ── Report ──────────────────────────────────────────────────────────────────────

now() { date +%s; }

# record <scenario> <rto_s> <rpo_s> <note>
record() {
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "${BACKUP_SECONDS}" "$2" "$3" "$4" >>"${REPORT}"
  print_success "${BACKEND} ${1}: RTO ${2}$([ "$2" = n/a ] || echo s), RPO ${3}$([ "$3" = n/a ] || echo s) (${4})"
}

# Restore scenario epilogue: verify the objects, check the markers, stop the KMS and record the timings.
finish_scenario() {
  local scenario="$1" started="$2" rpo="$3" note="$4" after_backup="$5" after_target="$6" db_name="${7:-kms}"
  kms_up "${db_name}"
  verify
  check_markers "${after_backup}" "${after_target}"
  record "${scenario}" "$(($(now) - started))" "${rpo}" "${note}"
  kms_down
}

# ── SQLite ──────────────────────────────────────────────────────────────────────

# Online backup of the database file through the SQLite backup API, with the KMS running.
backup_sqlite() {
  python3 - "$1/kms.db" "$2/kms.db" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1])
dst = sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
assert dst.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
dst.close()
src.close()
PY
}

# The documented check of the SQLite backup: the file is a database that passes integrity_check.
sqlite_backup_ok() {
  [ "$(
    python3 - "$1" <<'PY'
import sqlite3, sys
print(sqlite3.connect(sys.argv[1]).execute("PRAGMA integrity_check").fetchone()[0])
PY
  )" = ok ]
}

sqlite_intact_backup() { sqlite_backup_ok "${WORK_DIR}/backup/kms.db"; }
sqlite_corrupt_backup() { sqlite_backup_ok "${WORK_DIR}/corrupt/kms.db"; }

# A copy of the backup with a page-aligned block in the middle overwritten and the tail cut off.
corrupt_sqlite_backup() {
  cp "$1/kms.db" "$2/kms.db"
  python3 - "$2/kms.db" <<'PY'
import os, sys
path = sys.argv[1]
size = os.path.getsize(path)
with open(path, "r+b") as f:
    f.seek((size // 2) // 4096 * 4096)
    f.write(os.urandom(4096))
    f.truncate(size - size // 4)
PY
}

run_sqlite() {
  local live="${WORK_DIR}/live" backup="${WORK_DIR}/backup" started
  mkdir -p "${live}" "${backup}" "${WORK_DIR}/empty"
  kms_up "${live}"
  populate
  started="$(now)"
  backup_sqlite "${live}" "${backup}"
  BACKUP_SECONDS=$(($(now) - started))
  BACKUP_DONE_AT="$(now)"
  create_marker "${TAG_AFTER_BACKUP}"
  kms_down
  verify_fails_on_empty_database "${WORK_DIR}/empty"
  mkdir -p "${WORK_DIR}/corrupt"
  corrupt_sqlite_backup "${backup}" "${WORK_DIR}/corrupt"
  detect_corruption "SQLite integrity_check" sqlite_intact_backup sqlite_corrupt_backup
  record corrupt-backup n/a n/a "a corrupted backup is rejected by integrity_check before any restore"
  rm -rf -- "${live:?}"
  [ -s "${backup}/kms.db" ] || print_error "no backup to restore"
  DISASTER_AT="$(now)"
  mkdir -p "${live}"
  cp "${backup}/kms.db" "${live}/kms.db"
  finish_scenario "online-backup" "${DISASTER_AT}" "$((DISASTER_AT - BACKUP_DONE_AT))" \
    "data written after the backup is lost" absent any "${live}"
}

# ── PostgreSQL ──────────────────────────────────────────────────────────────────

pg_sql() { docker exec --user postgres "${DB}" psql --username kms --dbname kms --no-align --tuples-only --quiet -c "$1"; }

# Start the primary (archive=1) or a restored server on the data volume $1.
start_pg() {
  local data_volume="$1" archive="$2"
  local -a archive_args=()
  [ "${archive}" = 0 ] || archive_args=(-c wal_level=replica -c archive_mode=on -c archive_timeout=5
    -c "archive_command=${PG_ARCHIVE_COMMAND}")
  docker rm --force --volumes "${DB}" >/dev/null 2>&1 || true
  docker run --detach --name "${DB}" --publish 127.0.0.1::5432 --env POSTGRES_USER=kms \
    --env POSTGRES_PASSWORD="${DB_PASSWORD}" --env POSTGRES_DB=kms --env PGDATA=/var/lib/postgresql/data \
    --volume "${data_volume}:/var/lib/postgresql/data" --volume "${WAL_VOLUME}:/wal" --volume "${BACKUP_VOLUME}:/backup" \
    "${DB_IMAGE}" "${archive_args[@]}" >/dev/null
  wait_for_command 120 docker exec "${DB}" pg_isready --quiet --host 127.0.0.1 --username kms --dbname kms ||
    {
      docker logs "${DB}" >&2
      print_error "PostgreSQL did not start"
    }
  DB_PORT="$(docker port "${DB}" 5432/tcp | head -n1)"
  DB_PORT="${DB_PORT##*:}"
}

pg_not_in_recovery() { [ "$(pg_sql 'SELECT pg_is_in_recovery()' 2>/dev/null)" = f ]; }

# Restore the base backup into a fresh data volume with the recovery settings $2 (empty: no archive recovery).
restore_pg_base() {
  local data_volume="$1" recovery_conf="$2"
  VOLUMES+=("${data_volume}")
  docker run --rm --user root --env RECOVERY_CONF="${recovery_conf}" --env DATA_DIR="${PG_DATA_DIR}" \
    --volume "${data_volume}:${PG_DATA_DIR}" --volume "${BACKUP_VOLUME}:/backup:ro" --entrypoint bash "${DB_IMAGE}" -c '
      set -e
      cp -a /backup/base/. "${DATA_DIR}/"
      if [ -n "${RECOVERY_CONF}" ]; then
        touch "${DATA_DIR}/recovery.signal"
        printf "%s\n" "${RECOVERY_CONF}" >>"${DATA_DIR}/postgresql.auto.conf"
      fi
      chown -R postgres:postgres "${DATA_DIR}"
      chmod 700 "${DATA_DIR}"'
}

# restore_pg <scenario> <recovery conf> <after-backup> <after-target> <rpo> <note>
restore_pg() {
  local scenario="$1" recovery_conf="$2" started data_volume="kms-bkr-pgdata-$$-$1"
  started="$(now)"
  restore_pg_base "${data_volume}" "${recovery_conf}"
  start_pg "${data_volume}" 0
  wait_for_command 120 pg_not_in_recovery || print_error "PostgreSQL did not finish recovery"
  finish_scenario "${scenario}" "${started}" "$5" "$6" "$3" "$4"
  docker rm --force --volumes "${DB}" >/dev/null 2>&1 || true
}

run_postgresql() {
  local data_volume="kms-bkr-pgdata-$$" started target_time lsn archived_gap
  VOLUMES+=("${data_volume}" "${WAL_VOLUME}" "${BACKUP_VOLUME}")
  docker run --rm --user root --volume "${WAL_VOLUME}:/wal" --volume "${BACKUP_VOLUME}:/backup" \
    --entrypoint chown "${DB_IMAGE}" postgres:postgres /wal /backup
  start_pg "${data_volume}" 1
  kms_up kms
  populate
  started="$(now)"
  docker exec --user postgres "${DB}" pg_basebackup --username kms --pgdata /backup/base --wal-method stream \
    --checkpoint fast --no-sync
  BACKUP_SECONDS=$(($(now) - started))
  BACKUP_DONE_AT="$(now)"
  create_marker "${TAG_AFTER_BACKUP}"
  target_time="$(pg_sql 'SELECT clock_timestamp()')"
  create_marker "${TAG_AFTER_TARGET}"
  lsn="$(pg_sql 'SELECT pg_current_wal_lsn()')"
  # No forced WAL switch: archive_timeout bounds the loss window, which is what this measures.
  wait_for_command 120 pg_archived_up_to "${lsn}" || print_error "WAL not archived within 120 s"
  archived_gap="$(pg_sql "SELECT round(extract(epoch FROM last_archived_time - '${target_time}'::timestamptz))::int FROM pg_stat_archiver")"
  kms_down
  pg_sql 'CREATE DATABASE kms_empty' >/dev/null
  verify_fails_on_empty_database kms_empty
  docker exec "${DB}" test -s /backup/base/PG_VERSION || print_error "no base backup to restore"
  corrupt_pg_backup
  detect_corruption "pg_verifybackup" pg_verifybackup_base pg_verifybackup_corrupt
  record corrupt-backup n/a n/a "a corrupted base backup is rejected by pg_verifybackup before any restore"
  docker kill "${DB}" >/dev/null
  docker rm --force --volumes "${DB}" >/dev/null
  DISASTER_AT="$(now)"
  local restore_cmd="restore_command = 'cp /wal/%f %p'"
  restore_pg base "" absent absent "$((DISASTER_AT - BACKUP_DONE_AT))" "base backup only: writes after it are lost"
  restore_pg pitr-to-time "${restore_cmd}
recovery_target_time = '${target_time}'
recovery_target_action = 'promote'" present absent n/a "recovered up to the chosen time, the later write is excluded"
  restore_pg pitr-to-end "${restore_cmd}" present present "${archived_gap}" \
    "everything archived is replayed; loss window = archive lag (archive_timeout 5 s)"
}

# The documented check of the base backup: every file matches the backup manifest.
pg_verifybackup_base() { docker exec --user postgres "${DB}" pg_verifybackup /backup/base; }
pg_verifybackup_corrupt() { docker exec --user postgres "${DB}" pg_verifybackup /backup/base-corrupt; }

# Copy the base backup and overwrite one block of its largest relation file.
corrupt_pg_backup() {
  docker exec --user postgres "${DB}" bash -c '
    set -e
    cp -a /backup/base /backup/base-corrupt
    victim="$(find /backup/base-corrupt/base -type f -size +64k -printf "%s %p\n" | sort -rn | head -n1 | cut -d" " -f2)"
    [ -n "${victim}" ]
    dd if=/dev/urandom of="${victim}" bs=8192 seek=1 count=1 conv=notrunc status=none'
}

# True once the WAL segment holding LSN $1 is archived.
pg_archived_up_to() {
  [ "$(pg_sql "SELECT coalesce(last_archived_wal >= pg_walfile_name('$1'), false) FROM pg_stat_archiver" 2>/dev/null)" = t ]
}

# ── PostgreSQL with pgBackRest ──────────────────────────────────────────────────

# pgBackRest is not in the PostgreSQL image: derive an image from it with the package of its signed PGDG apt repository,
# the repository path (the backup volume) and the connection of the stanza "kms".
build_pgbackrest_image() {
  BUILT_IMAGE="kms-bkr-pgbackrest-$$"
  docker build --quiet --tag "${BUILT_IMAGE}" - >/dev/null <<DOCKERFILE || print_error "cannot build the pgBackRest image"
FROM ${DB_IMAGE}
RUN apt-get update && apt-get install --yes --no-install-recommends pgbackrest && rm -rf /var/lib/apt/lists/*
RUN printf '[global]\nrepo1-path=/backup/repo\nstart-fast=y\n[kms]\npg1-path=/var/lib/postgresql/data\npg1-user=kms\npg1-database=kms\n' > /etc/pgbackrest.conf
DOCKERFILE
  DB_IMAGE="${BUILT_IMAGE}"
}

# pgbackrest of the stanza "kms" in the running database container, as the postgres user.
pgbr() { docker exec --user postgres "${DB}" pgbackrest --stanza=kms "$@"; }

# The documented check of the repository: `pgbackrest verify` validates the checksums of the backup files and of the WAL.
# It exits 0 even when it finds an error: the verdict is its report, empty when the repository is valid.
pgbr_verify() {
  local report
  report="$(pgbr "$@" --output=text verify)" || return 1
  [ -z "${report}" ] || {
    printf '%s\n' "${report}"
    return 1
  }
}
pgbr_verify_repo() { pgbr_verify; }
pgbr_verify_corrupt() { pgbr_verify --repo1-path=/backup/repo-corrupt; }

# Copy the repository and overwrite 4096 bytes in the middle of the largest backed-up relation file.
corrupt_pgbackrest_repo() {
  docker exec --user postgres "${DB}" bash -c '
    set -e
    cp -a /backup/repo /backup/repo-corrupt
    victim="$(find /backup/repo-corrupt/backup -path "*/pg_data/base/*" -type f -printf "%s %p\n" | sort -rn | head -n1 | cut -d" " -f2)"
    [ -n "${victim}" ]
    size="$(stat -c %s "${victim}")"
    dd if=/dev/urandom of="${victim}" bs=1 seek="$((size / 2))" count=4096 conv=notrunc status=none'
}

# restore_pgbackrest <scenario> <after-backup> <after-target> <rpo> <note> [pgbackrest restore options...]
restore_pgbackrest() {
  local scenario="$1" after_backup="$2" after_target="$3" rpo="$4" note="$5" started data_volume="kms-bkr-pgdata-$$-$1"
  shift 5
  started="$(now)"
  VOLUMES+=("${data_volume}")
  docker run --rm --user root --volume "${data_volume}:/var/lib/postgresql/data" --entrypoint bash "${DB_IMAGE}" -c '
    chown postgres:postgres /var/lib/postgresql/data && chmod 700 /var/lib/postgresql/data'
  docker run --rm --user postgres --volume "${data_volume}:/var/lib/postgresql/data" --volume "${BACKUP_VOLUME}:/backup" \
    --entrypoint pgbackrest "${DB_IMAGE}" --stanza=kms restore "$@" >"${WORK_DIR}/restore-${scenario}.log" 2>&1 ||
    {
      cat "${WORK_DIR}/restore-${scenario}.log" >&2
      print_error "pgbackrest restore failed"
    }
  start_pg "${data_volume}" 0
  wait_for_command 120 pg_not_in_recovery || print_error "PostgreSQL did not finish recovery"
  finish_scenario "${scenario}" "${started}" "${rpo}" "${note}" "${after_backup}" "${after_target}"
  docker rm --force --volumes "${DB}" >/dev/null 2>&1 || true
}

run_pgbackrest() {
  local data_volume="kms-bkr-pgdata-$$" started target_time lsn archived_gap
  VOLUMES+=("${data_volume}" "${WAL_VOLUME}" "${BACKUP_VOLUME}")
  build_pgbackrest_image
  PG_ARCHIVE_COMMAND='pgbackrest --stanza=kms archive-push %p'
  docker run --rm --user root --volume "${BACKUP_VOLUME}:/backup" --entrypoint chown "${DB_IMAGE}" postgres:postgres /backup
  start_pg "${data_volume}" 1
  pgbr stanza-create >/dev/null
  pgbr check >/dev/null
  kms_up kms
  populate
  started="$(now)"
  pgbr --type=full backup >"${WORK_DIR}/backup.log" 2>&1 || {
    cat "${WORK_DIR}/backup.log" >&2
    print_error "pgbackrest backup failed"
  }
  BACKUP_SECONDS=$(($(now) - started))
  BACKUP_DONE_AT="$(now)"
  # pgBackRest records the stop time of the backup with a 1 second resolution and only restores to a target after it:
  # a target taken within that second fails with "unable to find backup set with stop time less than".
  sleep 2
  create_marker "${TAG_AFTER_BACKUP}"
  target_time="$(pg_sql 'SELECT clock_timestamp()')"
  create_marker "${TAG_AFTER_TARGET}"
  lsn="$(pg_sql 'SELECT pg_current_wal_lsn()')"
  wait_for_command 120 pg_archived_up_to "${lsn}" || print_error "WAL not archived within 120 s"
  archived_gap="$(pg_sql "SELECT round(extract(epoch FROM last_archived_time - '${target_time}'::timestamptz))::int FROM pg_stat_archiver")"
  kms_down
  pg_sql 'CREATE DATABASE kms_empty' >/dev/null
  verify_fails_on_empty_database kms_empty
  corrupt_pgbackrest_repo
  detect_corruption "pgbackrest verify" pgbr_verify_repo pgbr_verify_corrupt
  record corrupt-backup n/a n/a "a corrupted repository file is rejected by pgbackrest verify before any restore"
  docker kill "${DB}" >/dev/null
  docker rm --force --volumes "${DB}" >/dev/null
  DISASTER_AT="$(now)"
  restore_pgbackrest base absent absent "$((DISASTER_AT - BACKUP_DONE_AT))" "full backup only: writes after it are lost" \
    --type=immediate --target-action=promote
  restore_pgbackrest pitr-to-time present absent n/a "recovered up to the chosen time, the later write is excluded" \
    --type=time "--target=${target_time}" --target-action=promote
  restore_pgbackrest pitr-to-end present present "${archived_gap}" \
    "everything archived is replayed; loss window = archive lag (archive_timeout 5 s)"
}

# ── MySQL ───────────────────────────────────────────────────────────────────────

mysql_root() { docker exec --interactive --env MYSQL_PWD="${DB_PASSWORD}" "${DB}" mysql --user root --batch --skip-column-names "$@"; }

# Start a fresh MySQL container with the binary-log archive volume.
start_mysql() {
  docker rm --force --volumes "${DB}" >/dev/null 2>&1 || true
  docker run --detach --name "${DB}" --publish 127.0.0.1::3306 --env MYSQL_USER=kms --env MYSQL_PASSWORD="${DB_PASSWORD}" \
    --env MYSQL_ROOT_PASSWORD="${DB_PASSWORD}" --env MYSQL_DATABASE=kms \
    "${DB_IMAGE}" >/dev/null
  wait_for_command 180 docker exec --env MYSQL_PWD="${DB_PASSWORD}" "${DB}" mysqladmin ping --silent --host 127.0.0.1 --user root ||
    {
      docker logs "${DB}" >&2
      print_error "MySQL did not start"
    }
  DB_PORT="$(docker port "${DB}" 3306/tcp | head -n1)"
  DB_PORT="${DB_PORT##*:}"
}

# Current binary log position, as "file position".
mysql_binlog_position() { mysql_root -e 'SHOW MASTER STATUS' | awk '{print $1, $2}'; }

# Run a sh command $1 in a client container sharing the network of the database and mounting the binary-log archive.
binlog_client() {
  docker run --rm --interactive --user root --network "container:${DB}" --env MYSQL_PWD="${DB_PASSWORD}" \
    --volume "${BINLOG_VOLUME}:/binlog-archive" --entrypoint sh "${BINLOG_IMAGE}" -c "$1"
}

# True once the streamed copy of binary log $1 holds at least $2 bytes.
binlog_archived_up_to() {
  [ "$(binlog_client "stat -c %s /binlog-archive/$1 2>/dev/null || echo 0")" -ge "$2" ]
}

# restore_mysql <scenario> <stop-position or empty> <after-backup> <after-target> <rpo> <note>
restore_mysql() {
  local scenario="$1" stop="$2" started stop_arg=""
  started="$(now)"
  [ -z "${stop}" ] || stop_arg="--stop-position=${stop}"
  start_mysql
  mysql_root <"${WORK_DIR}/backup.sql"
  if [ "${stop}" != none ]; then
    binlog_client \
      "mysqlbinlog --start-position=${BINLOG_START_POS} ${stop_arg} /binlog-archive/${BINLOG_FILE} | mysql --host 127.0.0.1 --user root" ||
      print_error "binary log replay failed"
  fi
  finish_scenario "${scenario}" "${started}" "$5" "$6" "$3" "$4"
}

# The documented check of the dump: mysqldump ends a complete dump with a "Dump completed" comment.
mysql_dump_complete() { grep -q '^-- Dump completed' <<<"$(tail -n 3 "$1")"; }
mysql_intact_dump() { mysql_dump_complete "${WORK_DIR}/backup.sql"; }
mysql_corrupt_dump() { mysql_dump_complete "${WORK_DIR}/corrupt.sql"; }

# Loading a truncated dump must not give a database that passes the verification.
restore_mysql_corrupt() {
  local size
  size="$(wc -c <"${WORK_DIR}/backup.sql")"
  head -c "$((size / 2))" "${WORK_DIR}/backup.sql" >"${WORK_DIR}/corrupt.sql"
  detect_corruption "dump completion marker" mysql_intact_dump mysql_corrupt_dump
  start_mysql
  mysql_root <"${WORK_DIR}/corrupt.sql" || print_status "loading the truncated dump failed, as expected"
  kms_up kms
  if verify >"${WORK_DIR}/corrupt-verify.log" 2>&1; then
    kms_down
    print_error "a database loaded from a truncated dump passed the verification"
  fi
  kms_down
  record corrupt-backup n/a n/a "a truncated dump is rejected by the completion marker and fails the verification when loaded"
}

run_mysql() {
  local started position_1 position_2 start_line marker_at stream_lag
  VOLUMES+=("${BINLOG_VOLUME}")
  start_mysql
  kms_up kms
  populate
  started="$(now)"
  docker exec --env MYSQL_PWD="${DB_PASSWORD}" "${DB}" mysqldump --user root --databases kms --single-transaction \
    --source-data=2 --flush-logs --routines --triggers --no-tablespaces >"${WORK_DIR}/backup.sql"
  BACKUP_SECONDS=$(($(now) - started))
  BACKUP_DONE_AT="$(now)"
  # MySQL 8.0 writes MASTER_LOG_*, 8.2 and later SOURCE_LOG_*.
  start_line="$(grep -m1 -oE "(MASTER|SOURCE)_LOG_FILE='[^']+', (MASTER|SOURCE)_LOG_POS=[0-9]+" "${WORK_DIR}/backup.sql")" ||
    print_error "no binary log coordinates in the dump"
  BINLOG_FILE="$(sed -E "s/[A-Z]+_LOG_FILE='([^']+)'.*/\1/" <<<"${start_line}")"
  BINLOG_START_POS="${start_line##*=}"
  # Continuous binary log archiving: stream the log to the archive volume (the volume survives the disaster).
  docker run --detach --name "${DB}-binlog" --user root --network "container:${DB}" --env MYSQL_PWD="${DB_PASSWORD}" \
    --volume "${BINLOG_VOLUME}:/binlog-archive" --entrypoint mysqlbinlog "${BINLOG_IMAGE}" --read-from-remote-server \
    --host 127.0.0.1 --user root --raw --stop-never --result-file=/binlog-archive/ "${BINLOG_FILE}" >/dev/null
  create_marker "${TAG_AFTER_BACKUP}"
  position_1="$(mysql_binlog_position)"
  create_marker "${TAG_AFTER_TARGET}"
  position_2="$(mysql_binlog_position)"
  marker_at="$(now)"
  wait_for_command 60 binlog_archived_up_to "${BINLOG_FILE}" "${position_2##* }" || print_error "binary log not archived"
  stream_lag=$(($(now) - marker_at))
  kms_down
  mysql_root -e "CREATE DATABASE kms_empty; GRANT ALL ON kms_empty.* TO 'kms'@'%'"
  verify_fails_on_empty_database kms_empty
  [ -s "${WORK_DIR}/backup.sql" ] || print_error "no dump to restore"
  docker rm --force --volumes "${DB}" "${DB}-binlog" >/dev/null
  DISASTER_AT="$(now)"
  restore_mysql_corrupt
  restore_mysql dump-only none absent absent "$((DISASTER_AT - BACKUP_DONE_AT))" \
    "dump only: writes after it are lost"
  restore_mysql pitr-to-position "${position_1##* }" present absent n/a \
    "binary log replayed up to a chosen position, the later write is excluded"
  restore_mysql pitr-to-end "" present present "${stream_lag}" \
    "binary log streamed continuously and replayed to its last event; loss window = streaming lag (1 s resolution)"
}

# ── MySQL Galera (Percona XtraDB Cluster) ───────────────────────────────────────

# XtraBackup ships with the Percona XtraDB Cluster image (the SST needs it), outside the PATH.
readonly XTRABACKUP="/usr/bin/pxc_extra/pxb-8.0/bin/xtrabackup"
GALERA_B_PORT=""

galera_sql() { docker exec --env MYSQL_PWD="${DB_PASSWORD}" "$1" mysql --user root --host 127.0.0.1 --batch --skip-column-names -e "$2" 2>/dev/null; }

# Start node $1 on the data volume $2; with a donor $3 it joins the cluster (and gets its data by SST), without it
# bootstraps one. The backup volume is mounted on every node.
galera_node() {
  local name="$1" volume="$2" donor="${3:-}"
  local -a join=()
  [ -z "${donor}" ] || join=(--env "CLUSTER_JOIN=${donor}")
  docker run --detach --name "${name}" --network "${DB}-net" --publish 127.0.0.1::3306 --env MYSQL_USER=kms \
    --env MYSQL_PASSWORD="${DB_PASSWORD}" --env MYSQL_ROOT_PASSWORD="${DB_PASSWORD}" --env MYSQL_DATABASE=kms \
    --env CLUSTER_NAME=kms-bkr --env PXC_STRICT_MODE=ENFORCING ${join[@]+"${join[@]}"} \
    --volume "${volume}:/var/lib/mysql" --volume "${BACKUP_VOLUME}:/backup" \
    --volume "${GALERA_CERTS}:/cert:ro" --volume "${REPO_ROOT}/.mise/scripts/galera-ssl.cnf:/etc/percona-xtradb-cluster.conf.d/ssl.cnf:ro" \
    "${DB_IMAGE}" --wsrep-sync-wait=1 >/dev/null
}

galera_port() { docker port "$1" 3306/tcp | head -n1 | sed 's/.*://'; }

# True when node $1 is Synced and the cluster has $2 nodes.
galera_synced() {
  [ "$(galera_sql "$1" "SHOW STATUS LIKE 'wsrep_local_state_comment'" | awk '{print $2}')" = Synced ] &&
    [ "$(galera_sql "$1" "SHOW STATUS LIKE 'wsrep_cluster_size'" | awk '{print $2}')" = "$2" ]
}

# Wait until node $1 is Synced in a cluster of $2 nodes.
galera_wait() {
  wait_for_command 300 galera_synced "$1" "$2" ||
    {
      docker logs "$1" 2>&1 | tail -n 30 >&2
      print_error "Galera node $1 is not synced in a cluster of $2 node(s)"
    }
}

# The documented check of a prepared XtraBackup backup: innochecksum validates every page checksum of the tablespaces.
galera_backup_ok() {
  docker exec "${DB}" bash -c '
    set -e
    [ -s "$1/xtrabackup_checkpoints" ]
    find "$1" \( -name "*.ibd" -o -name ibdata1 \) -print0 | xargs -0 -n1 innochecksum' _ "$1"
}
galera_intact_backup() { galera_backup_ok /backup/base; }
galera_corrupt_backup() { galera_backup_ok /backup/base-corrupt; }

# Copy the backup and overwrite 4096 bytes in the middle page of its largest application tablespace.
corrupt_galera_backup() {
  docker exec "${DB}" bash -c '
    set -e
    cp -a /backup/base /backup/base-corrupt
    victim="$(find /backup/base-corrupt/kms -name "*.ibd" -printf "%s %p\n" | sort -rn | head -n1 | cut -d" " -f2)"
    [ -n "${victim}" ]
    size="$(stat -c %s "${victim}")"
    dd if=/dev/urandom of="${victim}" bs=4096 seek="$((size / 2 / 16384 * 4))" count=1 conv=notrunc status=none'
}

run_galera() {
  local volume_a="kms-bkr-galera-a-$$" volume_b="kms-bkr-galera-b-$$" started
  GALERA_CERTS="${REPO_ROOT}/target/galera-certs"
  # shellcheck source=.mise/lib/multi_region_guards.sh
  source "${REPO_ROOT}/.mise/lib/multi_region_guards.sh"
  _mr_galera_certs || print_error "cannot generate the Galera certificates"
  VOLUMES+=("${volume_a}" "${volume_b}" "${BACKUP_VOLUME}")
  docker network create "${DB}-net" >/dev/null
  docker run --rm --user root --volume "${BACKUP_VOLUME}:/backup" --entrypoint chown "${DB_IMAGE}" mysql:mysql /backup
  galera_node "${DB}" "${volume_a}"
  galera_wait "${DB}" 1
  galera_node "${DB}-b" "${volume_b}" "${DB}"
  galera_wait "${DB}" 2
  DB_PORT="$(galera_port "${DB}")"
  GALERA_B_PORT="$(galera_port "${DB}-b")"
  kms_up kms
  populate
  started="$(now)"
  docker exec "${DB}" bash -c "set -e
    ${XTRABACKUP} --backup --user=root --password='${DB_PASSWORD}' --target-dir=/backup/base >/tmp/xb-backup.log 2>&1
    ${XTRABACKUP} --prepare --target-dir=/backup/base >/tmp/xb-prepare.log 2>&1" ||
    {
      docker exec "${DB}" tail -n 20 /tmp/xb-backup.log /tmp/xb-prepare.log >&2
      print_error "xtrabackup backup or prepare failed"
    }
  BACKUP_SECONDS=$(($(now) - started))
  BACKUP_DONE_AT="$(now)"
  create_marker "${TAG_AFTER_BACKUP}"
  create_marker "${TAG_AFTER_TARGET}"
  kms_down
  # Loss of one node: it rejoins empty through an SST and serves every object, including the writes made after the backup.
  started="$(now)"
  docker rm --force --volumes "${DB}-b" >/dev/null
  docker volume rm "${volume_b}" >/dev/null
  galera_node "${DB}-b" "${volume_b}" "${DB}"
  galera_wait "${DB}" 2
  galera_wait "${DB}-b" 2
  GALERA_B_PORT="$(galera_port "${DB}-b")"
  DB_PORT="${GALERA_B_PORT}"
  finish_scenario node-loss "${started}" 0 "one node lost: it is rebuilt by SST from the other, nothing is lost" present present
  DB_PORT="$(galera_port "${DB}")"
  mysql_root -e "CREATE DATABASE kms_empty; GRANT ALL ON kms_empty.* TO 'kms'@'%'"
  verify_fails_on_empty_database kms_empty
  corrupt_galera_backup
  detect_corruption "innochecksum of the prepared backup" galera_intact_backup galera_corrupt_backup
  record corrupt-backup n/a n/a "a corrupted page of the prepared backup is rejected by innochecksum before any restore"
  docker exec "${DB}" test -s /backup/base/xtrabackup_checkpoints || print_error "no backup to restore"
  docker rm --force --volumes "${DB}" "${DB}-b" >/dev/null
  docker volume rm "${volume_a}" "${volume_b}" >/dev/null
  DISASTER_AT="$(now)"
  # Loss of the whole cluster: copy the backup back on one node and bootstrap the cluster from it.
  docker run --rm --user mysql --volume "${volume_a}:/var/lib/mysql" --volume "${BACKUP_VOLUME}:/backup" \
    --entrypoint "${XTRABACKUP}" "${DB_IMAGE}" --copy-back --target-dir=/backup/base --datadir=/var/lib/mysql \
    >"${WORK_DIR}/copy-back.log" 2>&1 || {
    cat "${WORK_DIR}/copy-back.log" >&2
    print_error "xtrabackup --copy-back failed"
  }
  galera_node "${DB}" "${volume_a}"
  galera_wait "${DB}" 1
  DB_PORT="$(galera_port "${DB}")"
  finish_scenario cluster-restore "${DISASTER_AT}" "$((DISASTER_AT - BACKUP_DONE_AT))" \
    "backup copied back on one node and bootstrapped: writes after the backup are lost, in every region" absent absent
  started="$(now)"
  galera_node "${DB}-b" "${volume_b}" "${DB}"
  galera_wait "${DB}-b" 2
  DB_PORT="$(galera_port "${DB}-b")"
  finish_scenario sst-second-node "${started}" n/a "the second node starts empty and receives the restored data by SST" absent absent
}

# ── Spock multi-region PostgreSQL ───────────────────────────────────────────────

# Two pgEdge regions on a private network: region A is the container ${DB} (it is backed up), region B is ${DB}-b.
SPOCK_B_PORT=""
readonly SPOCK_DSN_SUFFIX="port=5432 dbname=kms user=kms password=${DB_PASSWORD}"

# spock_sql <container> <sql>
spock_sql() { docker exec --user postgres "$1" psql --username kms --dbname kms --no-align --tuples-only --quiet \
  --variable ON_ERROR_STOP=1 -c "$2"; }

spock_port() { docker port "$1" 5432/tcp | head -n1 | sed 's/.*://'; }

# Start region $1 on the data volume $2; archive=1 turns on the WAL archiving of the region that is backed up.
spock_start() {
  local name="$1" data_volume="$2" archive="$3"
  local -a archive_args=()
  [ "${archive}" = 0 ] || archive_args=(-c archive_mode=on -c archive_timeout=5 -c "archive_command=${PG_ARCHIVE_COMMAND}")
  docker rm --force --volumes "${name}" >/dev/null 2>&1 || true
  docker run --detach --name "${name}" --network "${DB}-net" --publish 127.0.0.1::5432 --env POSTGRES_USER=kms \
    --env POSTGRES_PASSWORD="${DB_PASSWORD}" --env POSTGRES_DB=kms --volume "${data_volume}:${PG_DATA_DIR}" \
    --volume "${WAL_VOLUME}:/wal" --volume "${BACKUP_VOLUME}:/backup" "${DB_IMAGE}" postgres \
    -c listen_addresses='*' -c wal_level=logical -c max_worker_processes=10 -c max_replication_slots=10 \
    -c max_wal_senders=10 -c track_commit_timestamp=on -c shared_preload_libraries=spock \
    -c output_plugin_libraries=spock_output "${archive_args[@]}" >/dev/null
  wait_for_command 120 docker exec "${name}" pg_isready --quiet --host 127.0.0.1 --username kms --dbname kms ||
    {
      docker logs "${name}" >&2
      print_error "PostgreSQL ${name} did not start"
    }
}

# Replicate every table of the region $1 (node $2) except the local-only cluster_nodes and object_creation_conflicts
# (absent before 5.32.0), and make the GCM counter merge by delta: the settings of docs "Multi-region active-active
# deployment".
spock_replicate_tables() {
  spock_sql "$1" "SELECT spock.repset_add_all_tables('default', ARRAY['public'])" >/dev/null
  spock_sql "$1" "SELECT spock.repset_remove_table('default', 'cluster_nodes')" >/dev/null
  spock_sql "$1" "SELECT spock.repset_remove_table('default', 'object_creation_conflicts') WHERE to_regclass('public.object_creation_conflicts') IS NOT NULL" >/dev/null
  spock_sql "$1" "ALTER TABLE gcm_invocations ALTER COLUMN count SET (log_old_value = true, delta_apply_function = spock.delta_apply)"
}

# Create the subscription $2 of region $1 on the provider region $3, optionally copying its structure and data; the
# creation can stall right after the node is created, so it is bounded and retried once.
spock_subscribe() {
  local container="$1" sub="$2" provider="$3" sync="$4" attempt
  for attempt in 1 2; do
    timeout 60 docker exec --user postgres "${container}" psql --username kms --dbname kms --quiet --no-align --tuples-only \
      --variable ON_ERROR_STOP=1 -c "SELECT spock.sub_create(subscription_name := '${sub}', provider_dsn := 'host=${provider} ${SPOCK_DSN_SUFFIX}', synchronize_structure := ${sync}, synchronize_data := ${sync})" \
      >/dev/null && {
      spock_sql "${container}" "SELECT spock.sub_wait_for_sync('${sub}')" >/dev/null
      return 0
    }
    spock_sql "${container}" "SELECT spock.sub_drop('${sub}', true)" >/dev/null 2>&1 || true
  done
  print_error "Spock subscription ${sub} on ${container} could not be created"
}

# Wait until everything committed so far on region $1 (Spock node $3) is applied on region $2.
spock_sync() {
  local lsn applied
  lsn="$(spock_sql "$1" "SELECT spock.sync_event()")"
  applied="$(spock_sql "$2" "CALL spock.wait_for_sync_event(NULL, '$3', '${lsn}'::pg_lsn, 120)")"
  [ "${applied}" = t ] || print_error "region $2 did not apply the writes of region $1"
}

# Attach the empty region B to the running region A (node n1): B copies A, then A subscribes to B. This is the procedure
# of the documentation, and also how the initial mesh is built.
spock_attach_b() {
  local b="${DB}-b"
  spock_sql "${DB}" "SELECT spock.sub_drop('sub_n1_n2', true)" >/dev/null 2>&1 || true
  # A slot left by the lost subscription of B would make the new one fail.
  spock_sql "${DB}" "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name LIKE 'spk_kms_n1_%' AND NOT active" >/dev/null
  spock_sql "${b}" "CREATE EXTENSION IF NOT EXISTS spock" >/dev/null
  spock_sql "${b}" "SELECT spock.node_create(node_name := 'n2', dsn := 'host=${b} ${SPOCK_DSN_SUFFIX}')" >/dev/null
  spock_subscribe "${b}" sub_n2_n1 "${DB}" true
  spock_replicate_tables "${b}"
  spock_subscribe "${DB}" sub_n1_n2 "${b}" false
  SPOCK_B_PORT="$(spock_port "${b}")"
}

# Remove from the restored region A the Spock metadata that came with the backup: the subscriptions, the nodes of the
# other regions and the replication origins behind them. A keeps its own node and its replication sets.
spock_strip_region() {
  spock_sql "${DB}" "SELECT spock.sub_drop(sub_name, true) FROM spock.subscription" >/dev/null
  spock_sql "${DB}" "SELECT spock.node_drop(node_name, true) FROM spock.node WHERE node_name <> 'n1'" >/dev/null
  spock_sql "${DB}" "SELECT pg_replication_origin_drop(roname) FROM pg_replication_origin" >/dev/null
}

# A write on region B must reach region A and the two regions must hold the same objects: the mesh works both ways again.
spock_check_mesh() {
  local count_a count_b
  SPOCK_MESH_N=$((${SPOCK_MESH_N:-0} + 1))
  DB_PORT="${SPOCK_B_PORT}"
  kms_up kms
  create_marker "bkr-mesh-${SPOCK_MESH_N}"
  kms_down
  spock_sync "${DB}-b" "${DB}" n2
  spock_sync "${DB}" "${DB}-b" n1
  count_a="$(spock_sql "${DB}" "SELECT count(*) FROM objects")"
  count_b="$(spock_sql "${DB}-b" "SELECT count(*) FROM objects")"
  [ "${count_a}" = "${count_b}" ] && [ "${count_a}" -gt 0 ] ||
    print_error "the regions disagree after the rebuild: ${count_a} objects in A, ${count_b} in B"
  DB_PORT="$(spock_port "${DB}")"
}

# Disaster of both regions, restore of region A with the recovery settings $2, rebuild of region B, and verification of
# both. spock_disaster <scenario> <recovery conf> <after-backup> <after-target> <rpo> <note>
spock_disaster() {
  local scenario="$1" started data_volume_a="kms-bkr-spock-a-$$-$1" data_volume_b="kms-bkr-spock-b-$$-$1"
  docker rm --force --volumes "${DB}" "${DB}-b" >/dev/null 2>&1 || true
  DISASTER_AT="$(now)"
  started="${DISASTER_AT}"
  restore_pg_base "${data_volume_a}" "$2"
  spock_start "${DB}" "${data_volume_a}" 0
  wait_for_command 120 pg_not_in_recovery || print_error "region A did not finish recovery"
  spock_strip_region
  DB_PORT="$(spock_port "${DB}")"
  finish_scenario "${scenario}-restore-region" "${started}" "$5" "$6" "$3" "$4"
  VOLUMES+=("${data_volume_b}")
  spock_start "${DB}-b" "${data_volume_b}" 0
  spock_attach_b
  DB_PORT="${SPOCK_B_PORT}"
  finish_scenario "${scenario}-both-regions" "${started}" n/a \
    "both regions serve again: the other one is rebuilt empty from the restored one and what it wrote after the backup is replaced" "$3" "$4"
  spock_check_mesh
}

run_spock() {
  local volume_a="kms-bkr-spock-a-$$" volume_b="kms-bkr-spock-b-$$" started target_time lsn archived_gap
  VOLUMES+=("${volume_a}" "${volume_b}" "${WAL_VOLUME}" "${BACKUP_VOLUME}")
  docker network create "${DB}-net" >/dev/null
  docker run --rm --user root --volume "${WAL_VOLUME}:/wal" --volume "${BACKUP_VOLUME}:/backup" \
    --entrypoint chown "${DB_IMAGE}" postgres:postgres /wal /backup
  spock_start "${DB}" "${volume_a}" 1
  DB_PORT="$(spock_port "${DB}")"
  # The first start of the KMS creates its tables, which Spock needs to replicate.
  kms_up kms
  spock_sql "${DB}" "CREATE EXTENSION IF NOT EXISTS spock" >/dev/null
  spock_sql "${DB}" "SELECT spock.node_create(node_name := 'n1', dsn := 'host=${DB} ${SPOCK_DSN_SUFFIX}')" >/dev/null
  spock_replicate_tables "${DB}"
  spock_start "${DB}-b" "${volume_b}" 0
  spock_attach_b
  populate
  started="$(now)"
  docker exec --user postgres "${DB}" pg_basebackup --username kms --pgdata /backup/base --wal-method stream \
    --checkpoint fast --no-sync
  BACKUP_SECONDS=$(($(now) - started))
  BACKUP_DONE_AT="$(now)"
  create_marker "${TAG_AFTER_BACKUP}"
  target_time="$(pg_sql 'SELECT clock_timestamp()')"
  create_marker "${TAG_AFTER_TARGET}"
  lsn="$(pg_sql 'SELECT pg_current_wal_lsn()')"
  wait_for_command 120 pg_archived_up_to "${lsn}" || print_error "WAL not archived within 120 s"
  archived_gap="$(pg_sql "SELECT round(extract(epoch FROM last_archived_time - '${target_time}'::timestamptz))::int FROM pg_stat_archiver")"
  spock_sync "${DB}" "${DB}-b" n1
  kms_down
  # Loss of region B: it is rebuilt empty from A and serves every object, including the writes made after the backup.
  started="$(now)"
  docker rm --force --volumes "${DB}-b" >/dev/null
  docker volume rm "${volume_b}" >/dev/null
  spock_start "${DB}-b" "${volume_b}" 0
  spock_attach_b
  DB_PORT="${SPOCK_B_PORT}"
  finish_scenario region-loss "${started}" 0 "one region lost: it is rebuilt from the other, nothing is lost" present present
  spock_check_mesh
  pg_sql 'CREATE DATABASE kms_empty' >/dev/null
  verify_fails_on_empty_database kms_empty
  docker exec "${DB}" test -s /backup/base/PG_VERSION || print_error "no base backup to restore"
  corrupt_pg_backup
  detect_corruption "pg_verifybackup" pg_verifybackup_base pg_verifybackup_corrupt
  record corrupt-backup n/a n/a "a corrupted base backup is rejected by pg_verifybackup before any restore"
  spock_disaster pitr-to-end "restore_command = 'cp /wal/%f %p'" present present "${archived_gap}" \
    "the restored region replays the whole archive; loss window = archive lag (archive_timeout 5 s)"
  spock_disaster base "" absent absent "$(($(now) - BACKUP_DONE_AT))" "base backup only: writes after it are lost in every region"
}

# ── Main ────────────────────────────────────────────────────────────────────────

print_header "Backup/restore: ${BACKEND} (${VARIANT})"
"run_${BACKEND}"
print_status "timings"
column -t -s "$(printf '\t')" "${REPORT}"
print_success "${BACKEND} backup/restore passed (${VARIANT})"
