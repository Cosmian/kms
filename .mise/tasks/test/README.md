# KMS Test Scenarios — Architecture & Sequence Diagrams

> This document describes the component topology and runtime flow for every
> MISE test task under `.mise/tasks/test/`.  A task id is its path under that
> directory with `/` replaced by `:` (`db/psql` → `test:db:psql`); the
> `_default` file of a group is the group itself (`test:db`).

---

## Table of Contents

1. [Master Orchestrator](#1-master-orchestrator)
2. [Database Backends](#2-database-backends)
3. [HSM Backends](#3-hsm-backends)
4. [Cloud Provider Integrations](#4-cloud-provider-integrations)
5. [Secret Backends](#5-secret-backends)
6. [SPIRE / SPIFFE](#6-spire--spiffe)
7. [PKI & Revocation](#7-pki--revocation)
8. [Audit, SIEM, Monitoring & Observability](#8-audit-siem-monitoring--observability)
9. [Database TDE Integrations](#9-database-tde-integrations)
10. [Client & Protocol Integrations](#10-client--protocol-integrations)
11. [Kubernetes E2E Tests](#11-kubernetes-e2e-tests)
12. [Web UI & WASM](#12-web-ui--wasm)
13. [Docker, Helm & Packaging](#13-docker-helm--packaging)
14. [Miscellaneous](#14-miscellaneous)

---

## 1. Master Orchestrator

Every runnable test task is a **leaf script** under `.mise/tasks/test/<group>/<name>`. A leaf checks its own prerequisites and, when it cannot run on this machine, calls `skip_test "<reason>"` (`.mise/lib/common.sh`), which prints `SKIP: <reason>` and exits 77. Each group's `_default` task runs an explicit list of its adjacent leaves with `run_test_leaves` and counts exit 77 as a skip; leaves named `<group>:<leaf>` in `TEST_SKIP_LEAVES` are skipped without running. CI runs one leg per group and variant in `.github/workflows/test-all.yml` (`test-suites`, `mise run test:<group>`).

| Command | Effect |
|---------|--------|
| `mise run test` | Runs every group's `_default` (and `spire`) |
| `mise run test:<group>` | Runs the leaves listed in that group's `_default`: `authz`, `db`, `hsm`, `pkcs11`, `interop`, `pki`, `obs`, `ui`, `cloud`, `k8s`, `pkg` |
| `mise run test:<group>:<name>` | Runs one leaf; exit 77 means it was skipped |

A leaf that cannot run here (unsupported `--variant`, missing tool, Docker, cluster, credentials or submodule) is skipped with its reason instead of failing. In CI (`CI=true`) the local probes (`nix`, `docker`, `cmd`, `file`, Kubernetes) are not evaluated, so the leaf runs and fails on its own, and a missing secret of an upstream leaf calls `print_error` before the skip, so a green upstream leg proves its leaves ran. The summary lists the `[PASS]`, `[SKIP]` and `[FAIL]` leaves; `run_test_leaves` returns 1 if any leaf failed, and a failing leaf never stops the others.

Tasks that no group `_default` lists are not part of `test`: manual or hardware-bound runs (`hsm:luna`, `hsm:matrix`, `k8s:hsm`, `pki:scep-apple`, `db:upgrade`), the `db` leaves CI runs as their own `.github/ci-paths.toml` units (`db:pgedge`, `db:galera`, `db:multi-region-guards`, `db:backup-restore`), helpers called by leaves (`obs:audit-fixture`, `hsm:jose`, the `spire:*` sub-tasks) and image builders (`k8s:*-image`, `pkg:musl-*`). Run them by name.

### Leaf prologue

A leaf starts, in this order, with:

```bash
source "${MISE_CONFIG_ROOT}/.mise/lib/common.sh"
source "${MISE_CONFIG_ROOT}/.mise/lib/nix_helpers.sh"   # only with ensure_nix_shell or WITH_* flags
kms_init_env "${usage_variant:-<default-variant>}" "${usage_link:-static}"
setup_test_logging
REPO_ROOT="$(get_repo_root "${MISE_CONFIG_ROOT}")"       # only when the body or a gate uses it
# gates: variant, OS, profile, env, local probes, apt, then
export WITH_X=1   # only when the leaf needs the nix-shell
ensure_nix_shell
docker compose -f "${REPO_ROOT}/docker-compose.yml" up -d <service> || { …; skip_test "…"; }
```

Gates are one-liners such as `[ "$VARIANT" = non-fips ] || skip_test "non-fips only"` and `has_env_vars A B || skip_test "env A B not set"`. Probes of the local machine sit in one `if [ "${CI:-}" != true ]; then … fi` block. A leaf that needs repository secrets in CI calls `print_error` (not `skip_test`) when the secret is unset and `CI=true`.

### Adding a leaf

1. Create `.mise/tasks/test/<group>/<name>` (executable) with the standard header and the prologue above.
2. Add `<name>` to the `run_test_leaves` line of `.mise/tasks/test/<group>/_default`.
3. A helper script the leaf calls goes in `.mise/scripts/test/<group>/` (see [`.mise/scripts/test/README.md`](../../scripts/test/README.md)). A shell script there that no other tracked file names fails `mise run dev:ci-orphan-suites --strict` (the `changes` job of `main.yml`): delete it with its last caller.
4. It then runs in CI with its group (a unit of `.github/ci-paths.toml`, hence a leg of `test-suites` in `.github/workflows/test-all.yml`); the leaf must declare `-v --variant`. A leaf no group lists runs locally only.
5. A `test` or `test:*` task that no CI job reaches fails `mise run dev:ci-orphan-suites --strict` unless its header (line 3, after `#MISE description`) declares `#CI local-only: <reason>`, for instance the hardware, cloud account or person it needs, or the CI step that already runs the same script. An `#[ignore]` Rust test that no CI `cargo test --ignored` (or `--include-ignored`) runs fails the same check unless its reason starts with `local-only:` (`local-only: debug replay of a <aggregate> step, which CI runs` for a step of an aggregate test) or `child of <parent test>`.

### Sequence Diagram

```mermaid
sequenceDiagram
    participant User as Developer
    participant Group as group _default
    participant Leaf as leaf script

    User->>Group: mise run test:db --variant fips
    loop each listed leaf
        Group->>Leaf: bash leaf (usage_variant, usage_link)
        Leaf->>Leaf: gates, then docker compose up and the test body
        Leaf-->>Group: exit 0 PASS, 77 SKIP, other FAIL
    end
    Group-->>User: PASS, SKIP and FAIL summary, exit 1 if any FAIL
```

---

## 2. Database Backends

**Tasks:** `test:db:sqlite`, `test:db:psql`, `test:db:mysql`, `test:db:mariadb`, `test:db:percona`, `test:db:redis`, `test:db:pgedge`, `test:db:galera`, `test:db:multi-region-guards`, `test:db:backup-restore`
**Orchestrator:** `test:db`

All DB tests follow the same pattern: enter Nix shell (FIPS OpenSSL) → run `cargo test` against the KMS server and database crates with the target backend configured via environment variables.

| Task | Backend | FIPS? | Notes |
|------|---------|-------|-------|
| `sqlite` | SQLite (file) | yes | Default. Also tests workspace binaries and integration targets (`tests/*.rs`) on CI. |
| `psql` | PostgreSQL | yes | Includes pg-failover test (docker compose stop pg1). Starts `postgres-mtls` for the `sslmode` TLS tests. Runs `test_db_postgresql_state_event_merge` (lifecycle event-log merge and startup reconcile), the live SQLSTATE classification tests (`characterization_tests::transient_and_permanent_sqlstates`, `terminated_backend_is_retryable`, `pg_connection_released_during_backoff`) and the client-certificate connection `tests::mtls_db::test_db_postgresql_mtls_connection` (`postgres-mtls`, port 5433). |
| `mysql` | MySQL | yes | CI: non-FIPS on pull requests, both variants otherwise. Starts `mysql-mtls` for the `ssl-mode` TLS tests (`test_mysql_tls_*`; non-FIPS also runs `test_db_mysql_mtls_connection`). |
| `mariadb` | MariaDB | yes | — |
| `percona` | Percona XtraDB | yes | — |
| `redis` | Redis + Findex | **no** | Non-FIPS only. Runs `routes::jwks::tests::test_jwks_excludes_disabled_keys_until_enabled_redis_findex` last: its fixture flushes the database. |
| `pgedge` | Two PostgreSQL nodes with Spock | yes | Lifecycle, grants, GCM counter, Crypto Officer activation and local-heartbeat convergence; CRL leader gating; leader-region failover drill (second leader refused, promotion, RTO); ceremony gating and ceremony activation after a leader-region change in non-FIPS mode; negative scenarios (replication partition, region database stopped, restarted and paused). |
| `galera` | Two Percona XtraDB Cluster nodes (Galera) | yes | Lifecycle-state merge, Destroyed payload guard, exact GCM counter and grants across two multi-primary nodes. |
| `multi-region-guards` | Two PostgreSQL nodes with Spock, two Galera nodes | yes | Replays the behavioral proofs, then checks primary keys, lifecycle triggers, replication sets and counter delta-apply (PostgreSQL); Galera wiring and InnoDB primary keys (MySQL). CI runs non-FIPS only. |
| `backup-restore` | SQLite, PostgreSQL, PostgreSQL with pgBackRest, MySQL, Galera, Spock | yes | Backup, wipe, restore and `ckms` verification per backend, with measured RTO and RPO. Not in the `_default` leaves: CI runs it as the `db:backup-restore` unit. |

### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host / CI"]
        Nix["Nix shell<br/>FIPS OpenSSL"]
        Cargo["cargo test"]
        SoftHSM["SoftHSM2<br/>(PKCS#11)"]
    end

    subgraph Variants["DB Backends"]
        SQLite[("SQLite<br/>file")]
        PG[("PostgreSQL<br/>:5432")]
        MySQL[("MySQL<br/>:3306")]
        MariaDB[("MariaDB<br/>:3306")]
        Percona[("Percona XtraDB<br/>:3306")]
        Redis[("Redis<br/>+ Findex")]
        PGEdgeA[("pgEdge region A")]
        PGEdgeB[("pgEdge region B")]
    end

    Nix --> Cargo
    Cargo --> SQLite
    Cargo --> PG
    Cargo --> MySQL
    Cargo --> MariaDB
    Cargo --> Percona
    Cargo --> Redis
    Cargo --> PGEdgeA & PGEdgeB
    PGEdgeA <-.->|"Spock replication<br/>excluding cluster_nodes"| PGEdgeB
    SoftHSM --> Cargo
```

### Sequence Diagram (common pattern)

```mermaid
sequenceDiagram
    participant Script as DB test script
    participant Nix as Nix shell
    participant SoftHSM as softhsm2_setup
    participant Cargo as cargo test
    participant DB as Database

    Script->>Nix: ensure_nix_shell (WITH_HSM=1)
    Script->>SoftHSM: init tokens + setenv
    SoftHSM-->>Script: SOFTHSM2_CONF, HSM_SLOT_ID, etc.
    Script->>Cargo: cargo test -p cosmian_kms_server
    Cargo->>DB: Connect (env URL)
    DB-->>Cargo: CRUD ops + crypto
    Cargo->>DB: SoftHSM crypto ops
    DB-->>Cargo: key material
    Cargo-->>Script: test results
    alt PostgreSQL only
        Script->>Cargo: test_db_postgresql_state_event_merge
        Cargo->>DB: event-log merge, reopen, startup reconcile
        DB-->>Cargo: derived states and event counts
        Script->>DB: docker compose up pg-failover-1 / pg-failover-2
        Script->>Cargo: test_db_postgresql_failover (background)
        Cargo->>DB: warm pool on pg1
        Script->>DB: docker stop pg1
        Cargo->>DB: failover to pg2
        DB-->>Cargo: success
    end
```

### `test:db:pgedge`

[Task](db/pgedge): accepts `--variant fips|non-fips` and `--link static|dynamic`, starts the `pgedge` Compose profile, runs the database and CRL proofs, the leader-region failover drill (region A is lost, a second leader is refused while its claim is fresh, [`promote_region.sh`](../scripts/ops/promote_region.sh) promotes region B once the claim expired, and region B generates CRLs; it prints `FAILOVER_DRILL_RTO` and takes about two minutes because the claim lasts one minute), adds the two ceremony proofs in non-FIPS mode (gating, then activation in a region promoted to leader, each in its own `cargo test` run because both reset the same databases), then the partition and region-outage negative tests. The outage test never calls docker: it writes `stop|start|pause|unpause` requests to a temporary directory (`KMS_MR_FAULT_DIR`) that the task serves with `docker`, and the task restores both containers afterwards. Its exit trap stops both containers.

### `test:db:galera`

[Task](db/galera): accepts `--variant fips|non-fips` and `--link static|dynamic`, starts the `galera` Compose profile (two Percona XtraDB Cluster nodes), waits until both are synced and runs `test_db_galera_active_active`. Its exit trap removes both containers and their data, so a rerun always bootstraps a fresh cluster.

```mermaid
sequenceDiagram
    participant Task as test:db:galera
    participant Docker as docker compose (galera profile)
    participant G1 as galera1
    participant G2 as galera2
    participant Cargo as cargo test

    Task->>Task: generate shared TLS certificates (target/galera-certs)
    Task->>Docker: up galera-1
    Docker-->>G1: bootstrap cluster
    Task->>G1: wait wsrep_ready = ON
    Task->>Docker: up galera-2
    G2->>G1: join (SST)
    Task->>G1: wait wsrep_cluster_size = 2
    Task->>G2: wait wsrep_local_state_comment = Synced
    Task->>Cargo: test_db_galera_active_active
    Cargo->>G1: writes (node 1)
    Cargo->>G2: writes (node 2)
    Cargo-->>Task: state merge, payload guard, GCM, grants verdict
    Task->>Docker: rm -fsv galera-1 galera-2 (EXIT trap)
```

### `test:db:multi-region-guards`

[Task](db/multi-region-guards), backed by [multi_region_guards.sh](../../lib/multi_region_guards.sh): accepts the same variant/link flags plus `--configs` (space-separated complete server TOML fixtures), `--skip-live` and `--backend postgresql|mysql|all` (default `all`). It validates source/configuration invariants, prebuilds the test binaries before starting the containers, runs the behavioral proofs and checks each node's primary keys, `ENABLE ALWAYS` triggers, Spock wiring, local-only `cluster_nodes` and delta-apply GCM counter (pgEdge), and Galera wiring, InnoDB primary keys and the lifecycle/payload/GCM/grants proof (Galera). Without `--configs` it exercises synthetic detector cases. Missing Docker or `--skip-live` produces an incomplete result and exits with failure, never a passing live proof.

```mermaid
sequenceDiagram
    participant Task as test:db:multi-region-guards
    participant Static as static guards
    participant Cargo as cargo (behavioral tests)
    participant Docker as docker compose
    participant PG as pgedge1 and pgedge2
    participant Galera as galera1 and galera2

    Task->>Static: source model wiring (leader gating)
    alt --configs given
        Task->>Static: topology, backend, clear_database, ceremony keys, incompatible features
    else no --configs
        Task->>Static: detector self-test on synthetic configs
    end
    alt --skip-live, or Docker unavailable
        Task-->>Task: live checks skipped, result INCOMPLETE (exit 1)
    else live checks
        Task->>Cargo: prebuild the behavioral test binaries (containers still down)
        opt backend is postgresql or all
            Task->>Docker: up pgedge-1 pgedge-2
            Task->>Cargo: state merge and grants, CRL gating, ceremony gating (non-FIPS only), partition and region-outage negative tests
            Cargo->>PG: create the schema, wire Spock full-mesh, write on both nodes
            Task->>PG: primary keys, lifecycle triggers, cluster tables, replication set, Spock wiring
        end
        opt backend is mysql or all
            Task->>Docker: up galera-1 galera-2 (wait until synced)
            Task->>Cargo: state merge, payload guard, GCM, grants
            Cargo->>Galera: writes on both nodes
            Task->>Galera: wsrep wiring, InnoDB primary keys
        end
        Task->>Docker: stop pgedge, remove galera (EXIT trap)
    end
    Task-->>Task: exit 1 if any guard failed, else all guards passed
```

Schema invariants are checked against the running databases, not the location of SQL text in the source tree. The live guards verify primary keys, replica identity and lifecycle trigger definitions on both nodes.

### `test:db:backup-restore`

[Task](db/backup-restore), backed by [run_db_backup_restore.sh](../../scripts/test/db/run_db_backup_restore.sh): accepts `--variant fips|non-fips`, `--backend sqlite|postgresql|pgbackrest|mysql|galera|spock|all` (default `all`, one process per backend in parallel), `--kms` and `--ckms` (default: the cargo-built branch binaries) and `--artifacts-dir` (default `target/db-backup-restore/<variant>`). The PostgreSQL, pgBackRest, MySQL, Galera and Spock backends need a running Docker daemon (Spock also needs GNU `timeout`, from coreutils on macOS); without one the task is skipped (exit 77). It proves the procedures of [Back up and restore](../../../documentation/docs/installation/backup_restore.md) end to end:

- **SQLite**: online backup through the SQLite backup API while the server runs.
- **PostgreSQL**: `pg_basebackup` plus continuous WAL archiving (`archive_timeout` 5 s, each segment copied to a temporary name and renamed, so killing the server mid-copy never archives a truncated segment). Three restores into a fresh data directory: the base backup alone, point-in-time recovery to a chosen time, and recovery to the end of the archive.
- **pgBackRest**: the PostgreSQL image plus the `pgbackrest` package of its signed PGDG apt repository (a derived image built by the script and removed on exit), `archive_command = pgbackrest ... archive-push`, a full backup into a repository on a volume, then three restores with `pgbackrest restore`: `--type=immediate`, `--type=time --target=...` and the default replay of the whole archive.
- **MySQL**: `mysqldump --single-transaction` plus the binary log streamed with `mysqlbinlog --stop-never` (run from the Percona XtraDB Cluster image, the `mysql` image has no `mysqlbinlog`). Three restores into a new server: the dump alone, replay up to a chosen position, and replay to the end of the archive.
- **Galera**: a two-node Percona XtraDB Cluster started with `docker run` on a private network (cluster-traffic TLS from `target/galera-certs`, as the `galera` compose profile), backed up on one node with the XtraBackup bundled in the image (`--backup`, then `--prepare`). Scenarios: `node-loss` (one node removed with its data and restarted empty: it rejoins by SST and serves every object, markers included), then, after destroying both nodes, `cluster-restore` (`--copy-back` on a new volume, bootstrap of one node) and `sst-second-node` (the second node starts empty and receives the restored data by SST).
- **Spock**: two pgEdge PostgreSQL regions started with `docker run` on a private network (region A is backed up with `pg_basebackup` and WAL archiving, as for PostgreSQL). Scenarios: `region-loss` (region B destroyed and rebuilt empty with `spock.sub_create` and `synchronize_structure`/`synchronize_data`), then, after destroying both regions, `pitr-to-end` and `base` (region A restored, its Spock metadata removed with `sub_drop`, `node_drop` and the replication origins, region B rebuilt empty from it). Each rebuild is followed by a write on B that must reach A, and by the same object count in both regions.
- Each restore must pass `populate_db.sh verify`, and two marker objects written after the backup (the second after the recovery target) must be present or absent exactly as the scenario states. A check that `populate_db.sh verify` fails on an empty database guards the verification itself, and a missing or empty backup artifact fails the task. A `corrupt-backup` scenario per backend alters a copy of the backup and requires the documented integrity check to accept the intact backup and reject the corrupted one (SQLite `PRAGMA integrity_check`, PostgreSQL `pg_verifybackup`, pgBackRest `verify` (its report, since it exits 0 even on errors), Galera `innochecksum` of the prepared backup, MySQL dump completion marker, plus a failed verification of a database loaded from the truncated dump).
- Timings (backup, RTO from the disaster to a verified restore, RPO) land in `<artifacts-dir>/backup-restore-<backend>.tsv` and are printed as a table.
- CI: the `db:backup-restore` unit (`ci-paths.toml`) runs when the task, its scripts or the database crate change, and on schedule, tag and dispatch.

```mermaid
sequenceDiagram
    participant Task as test:db:backup-restore
    participant DB as database (container or file)
    participant KMS as cosmian_kms
    participant Ckms as populate_db.sh and ckms

    Task->>DB: start the database
    Task->>KMS: start on the database
    Task->>Ckms: populate every object kind
    Task->>DB: backup while the KMS runs
    Task->>Ckms: create the marker objects after the backup
    Task->>KMS: stop
    Task->>KMS: start on an empty database
    Task->>Ckms: verify must fail
    Task->>DB: destroy (disaster)
    loop each restore scenario
        Task->>DB: restore the backup, replay the archive up to the target
        Task->>KMS: start on the restored database
        Task->>Ckms: verify every object, check the markers
        Task->>Task: record RTO and RPO
    end
    Task->>DB: remove containers and volumes (EXIT trap)
```

---

## 3. HSM Backends

**Tasks:** `test:hsm:softhsm2`, `test:hsm:kryoptic`, `test:hsm:utimaco`, `test:hsm:proteccio`, `test:hsm:crypt2pay`, `test:hsm:luna`, `test:hsm:crypt2pay-simulator`, `test:hsm:idemia-sphere-simulator`, `test:hsm:aws-cloudhsm`, `test:hsm:azure-cloud-hsm`, `test:hsm:azure-cloud-hsm-build`, `test:hsm:gcp-cloud-hsm`, `test:hsm:smartcardhsm`, `test:hsm:jose`, `test:hsm:other`, `test:hsm:nix-helpers`
**Orchestrator:** `test:hsm`
**Matrix:** `test:hsm:matrix` (cross-product HSM × DB × variant; Linux includes `crypt2pay-simulator`)

| Task | HSM Model | Platform | DB param |
|------|-----------|----------|----------|
| `softhsm2` | SoftHSM2 (software); the server `test_hsm_all` includes keyset rotation (re-key, retirement, all-generation processing; SoftHSM2 stores no key dates, so scheduling is asserted refused), the `rsa-aes-key-wrap` KEK test, which skips itself on SoftHSM2 (no RSA-OAEP `C_Encrypt`/`C_Decrypt`), and the `ecdh-aes-key-wrap` KEK test, which skips itself too (`C_DeriveKey` fails with `CKR_MECHANISM_PARAM_INVALID`); the RSA certificate transport key test is not run: SoftHSM2 accepts RSA-OAEP with SHA-1 only, so `rsa.supports_oaep_key_wrap` is false. Also runs `test:pkcs11:library` on the SoftHSM2 module, the three-token tests (`HSM_SLOT_ID_1..3`: server `multi_hsm::test_multi_hsm_routing`, non-FIPS only, the issue #933 replay `synology_dsm::test_issue_933_modify_attribute_kmip12_payload`, `ckms` `multi_softhsm2::test_multi_hsm_key_creation_test`) and, each in its own process, the loader tests `low_level_test`, `pkcs11_v3_capability_probe_is_additive`, `sensitive_aes_key_without_sensitive_attribute`, `rsa_oaep_sha256_rejected` and, non-FIPS only (SoftHSM2 OAEP is SHA-1 only), `rsa_oaep_encrypt` and `multi_threaded_rsa_encrypt_decrypt_test`; then, in its own process, `test_hsm_reload` (HSM configuration reload on the three standard tokens: PIN change, slot added and removed, admins changed, instance added, removed and added back, invalid configurations refused, requests in flight, KEK checks, one audit event per attempt) | All | configurable |
| `kryoptic` | Kryoptic 1.5.2 (PKCS#11 v3.0 software token built out of tree): loader tests, the server `test_hsm_all` (which includes the `rsa-aes-key-wrap` KEK test: migration from `rsa-oaep`, and the `ecdh-aes-key-wrap` HSM EC KEK test) and the `test_kms_server` HSM vector tests, the two-slot `hsm-bound` key distribution test (`test_hsm_key_distribution`: master key, in-HSM SP 800-108 derivation, wrapped import on a second slot, renewal; the task initialises the tokens of slots 1 and 2 and exports `HSM_SLOT_ID_2`), the same flow driven through the `ckms` binary (`tests::hsm::key_distribution`, after `kryoptic_provision_distribution_keks` provisions the distribution KEK on both slots in its own process), and (non-FIPS) the two-process RSA certificate transport key test (`provision`, server `test_hsm_transport_key_certificate`, `destroy`) | All | configurable |
| `utimaco` | Utimaco simulator: loader tests, KMS startup with an HSM KEK and the server keyset rotation test, whose scheduler pass relies on the simulator storing `CKA_START_DATE` / `CKA_END_DATE`, then `test_hsm_rsa_aes_key_wrap_kek` (migration from `rsa-oaep` to `rsa-aes-key-wrap`, AES key creation, ReKey) and `test_hsm_ecdh_kek` (the `ecdh-aes-key-wrap` HSM EC KEK); each in its own process, the seven loader steps that `test_hsm_utimaco_all` leaves out because, chained, they abort the simulator, with `aes_cbc_multi_round_encrypt` last of the task (after it the simulator answers `CKR_DEVICE_REMOVED` to signing, even from another process); the `ckms` `tests::hsm::test_all_hsm_cli`; non-FIPS, `cosmian_kms_cli_actions` `google_cmd::using_hsm::hsm_google_cse_create_key_pair` (dry run, no Google endpoint) | Linux only | passthrough |
| `proteccio` | Proteccio (nightly, real HSM): loader `test_hsm_proteccio_all`, then `eddsa_sign_all_curves` and `low_level_test`, each in its own process, and KMS startup with an HSM KEK (`hsm_startup_tests::test_startup_with_hsm_kek_proteccio`) | Linux only | passthrough |
| `crypt2pay` | Crypt2Pay: loader tests, the `C_WrapKey` check of every wrap mechanism the slot offers (`wrap_key_through_hsm_trait`), the server `test_hsm_rsa_aes_key_wrap_kek` (`rsa-aes-key-wrap` HSM RSA KEK: migration of a plain RSA-OAEP row, AES key creation, ReKey, unwrapped cache) and `test_hsm_ecdh_kek` (the `ecdh-aes-key-wrap` HSM EC KEK created through KMIP, startup round-trip probe), BPCE scenario 3, non-FIPS only (PKCS#12 needs PKCS12KDF), in two processes (`crypt2pay_provision_transport_key` loads the public key of an RSA certificate and creates a sensitive, extractable AES key in the HSM, then the server `test_hsm_transport_key_certificate` imports the certificate as a PKCS#12 `hsm_transport_key` and checks that Encrypt/Decrypt on that AES key run in the KMS; both HSM objects are destroyed afterwards), and KMS startup with an HSM KEK | Linux only | passthrough |
| `crypt2pay-simulator` | Crypt2Pay simulator (local `bnt`; `CRYPT2PAY_SIM_PASSWORD` = PIN, default empty): loader tests, the server `test_hsm_rsa_aes_key_wrap_kek` and `test_hsm_ecdh_kek` (as for `crypt2pay`), and KMS startup with an HSM KEK | Linux only | passthrough |
| `idemia-sphere-simulator` | Idemia SPHERE simulator (Windows, SoftHSM2 backend; the `rsa-aes-key-wrap` KEK tests of `test_hsm_all` skip themselves); loader `test_hsm_idemia_sphere_all`, then, each in its own process, `low_level_test`, `pkcs11_v3_capability_probe_is_additive` and, non-FIPS only (SHA-1), `rsa_oaep_encrypt`; `fips` variant = FIPS-level simulator + OpenSSL FIPS provider + IV shim | Windows only (CI: the `windows-hsm-idemia` leg of `test-group.yml`) | — |
| `other` | Generic PKCS#11 shim over SoftHSM2 (v2/v3 message API, caller-IV policy per variant) | All (Windows: `.mise/scripts/windows/test_hsm_other.ps1`) | — |
| `nix-helpers` | nix-shell re-entry secret-handling regression test (no HSM) | All | — |
| `luna` | Thales Luna (`LUNA_PASSWORD`, `LUNA_SLOT`; not in `test:hsm`) | Linux only | — |

### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host"]
        Nix2["Nix shell<br/>FIPS OpenSSL + softhsm2"]
        Cargo2["cargo test<br/>-p cosmian_kms_server<br/>-p test_kms_server<br/>-p loader"]
    end

    subgraph HSMs["HSM Backends"]
        SHSM[("SoftHSM2<br/>.so / .dylib")]
        Utimaco[("Utimaco<br/>Simulator")]
        Proteccio[("Proteccio<br/>HSM")]
        Crypt2Pay[("Crypt2Pay<br/>HSM")]
        Crypt2PaySim[("Crypt2Pay Simulator<br/>software HSM")]
    end

    Nix2 --> Cargo2
    Cargo2 --> SHSM
    Cargo2 --> Utimaco
    Cargo2 --> Proteccio
    Cargo2 --> Crypt2Pay
    Cargo2 --> Crypt2PaySim
```

### Sequence Diagram (SoftHSM2 example; others analogous)

```mermaid
sequenceDiagram
    participant Script as hsm:softhsm2 script
    participant Nix as Nix shell
    participant Setup as softhsm2_setup
    participant Cargo as cargo test
    participant HSM as SoftHSM2

    Script->>Nix: ensure_nix_shell (WITH_HSM=1)
    Nix-->>Script: softhsm2, openssl in PATH
    Script->>Setup: init tokens / my_token
    Setup-->>Script: SOFTHSM2_CONF, slot_id
    Script->>Cargo: env HSM_MODEL=softhsm2 KMS_TEST_DB=...
    Cargo->>HSM: PKCS#11 create key
    HSM-->>Cargo: key handle
    Cargo->>HSM: PKCS#11 sign / encrypt
    HSM-->>Cargo: raw signature / ciphertext
    Script->>Cargo: test_hsm_reload (HSM_SLOT_ID_2, HSM_SLOT_ID_3)
    Cargo->>HSM: reconfigure slots, C_Login with the new PIN
    HSM-->>Cargo: login result
    Cargo-->>Script: pass / fail
```

---

### `test:hsm:aws-cloudhsm`

Runs against the persistent AWS CloudHSM CI cluster (Linux only; flags `--variant`, `--link`, `--db`, the latter only for matrix consistency). Enters the Nix shell with `WITH_HSM=1`, sources [`prepare_aws_cloudhsm.sh`](../../../.github/reusable_scripts/prepare_aws_cloudhsm.sh) (installs the CloudHSM PKCS#11 client, registers the cluster, starts the AWS Client VPN tunnel when needed, exports `AWS_CLOUDHSM_PKCS11_LIB`, `HSM_USER_PASSWORD`, `HSM_SLOT_ID`), then runs the loader test `tests::test_hsm_aws_cloudhsm_all` of `aws_cloudhsm_pkcs11_loader` and the KMIP-level `tests::hsm::test_hsm_all` of `cosmian_kms_server` with `HSM_MODEL=aws_cloudhsm`. On failure it dumps the CloudHSM client logs; the VPN is always torn down.

```mermaid
sequenceDiagram
    participant Task as test:hsm:aws-cloudhsm
    participant Prep as prepare_aws_cloudhsm.sh
    participant HSM as AWS CloudHSM cluster
    participant Cargo as cargo test
    Task->>Prep: install client, register cluster, start VPN
    Prep->>HSM: connect
    Task->>Cargo: loader test_hsm_aws_cloudhsm_all
    Cargo->>HSM: PKCS#11 session tests
    Task->>Cargo: server test_hsm_all with HSM_MODEL=aws_cloudhsm
    Cargo->>HSM: KMIP Create / HsmStore path
    Task->>Task: stop VPN, dump logs on failure
```

### `test:hsm:azure-cloud-hsm`

Runs the Azure Cloud HSM PKCS#11 loader tests (Linux only). CI passes `AZURE_CLOUD_HSM_USER_PASSWORD` and `AZURE_CLOUD_HSM_SLOT_ID`, mapped to `HSM_USER_PASSWORD` / `HSM_SLOT_ID`; both are required. [`prepare_azure_cloudhsm.sh`](../../../.github/reusable_scripts/prepare_azure_cloudhsm.sh) installs the SDK, writes the resource configuration, opens the VPN if needed and starts the `azcloudhsm_client` daemon. `tests::test_hsm_azure_cloud_hsm_all` of `azure_cloud_hsm_pkcs11_loader` is attempted up to `AZURE_CLOUD_HSM_TEST_ATTEMPTS` times (default 3); between attempts the daemon is restarted to clear a stale cluster membership view. The link mode is always static.

```mermaid
sequenceDiagram
    participant Task as test:hsm:azure-cloud-hsm
    participant Prep as prepare_azure_cloudhsm.sh
    participant Daemon as azcloudhsm_client
    participant Cargo as cargo test
    Task->>Prep: install SDK, start daemon
    Prep->>Daemon: start
    Task->>Cargo: test_hsm_azure_cloud_hsm_all
    Cargo->>Daemon: PKCS#11 calls
    Task->>Daemon: restart and retry on failure
```

### `test:hsm:azure-cloud-hsm-build`

Compiles the Azure Cloud HSM loader and its tests (`cargo test -p azure_cloud_hsm_pkcs11_loader --features azure_cloud_hsm --lib --no-run`) without any HSM, so that a loader build break is caught on runners that have no cluster access. Flag: `--variant`.

```mermaid
sequenceDiagram
    participant Task as test:hsm:azure-cloud-hsm-build
    participant Cargo as cargo
    Task->>Cargo: test --no-run azure_cloud_hsm_pkcs11_loader
    Cargo-->>Task: compiled test binary
```

### `test:hsm:gcp-cloud-hsm`

Runs `tests::test_hsm_gcp_cloud_hsm_all` of `gcp_cloud_hsm_pkcs11_loader` against Google's `libkmsp11.so` (Linux only). Requires `GCP_CLOUD_HSM_PKCS11_LIB` and `HSM_USER_PASSWORD`; `HSM_SLOT_ID` defaults to `0`. Google credentials are taken from the environment by the library, see [GCP Cloud HSM](../../../documentation/docs/hsm_support/gcp_cloud_hsm.md).

```mermaid
sequenceDiagram
    participant Task as test:hsm:gcp-cloud-hsm
    participant Cargo as cargo test
    participant Lib as libkmsp11.so
    participant Cloud as GCP Cloud KMS
    Task->>Cargo: test_hsm_gcp_cloud_hsm_all
    Cargo->>Lib: PKCS#11 calls
    Lib->>Cloud: key operations
```

### `test:hsm:smartcardhsm`

Runs `tests::test_hsm_smartcardhsm_all` of `smartcardhsm_pkcs11_loader` (Linux only). Needs a physical reader with an initialised SmartcardHSM token and `HSM_USER_PASSWORD` / `HSM_SLOT_ID` exported by the caller; there is no simulator, so it never runs on standard CI runners.

```mermaid
sequenceDiagram
    participant Task as test:hsm:smartcardhsm
    participant Cargo as cargo test
    participant Card as SmartcardHSM token
    Task->>Cargo: test_hsm_smartcardhsm_all
    Cargo->>Card: PKCS#11 calls
```

### `test:hsm:jose`

Covers JOSE with an HSM key using Kryoptic (SoftHSM2 2.6.1 rejects RSA-OAEP with explicit parameters). It builds the Kryoptic cdylib, bootstraps a token with the loader test `tests::test_hsm_kryoptic_all`, then runs three steps of the `cosmian_kms_server` tests with `HSM_MODEL=kryoptic`: `tests::hsm::test_hsm_jose` (RSA-OAEP-256 decrypt through the HSM crypto oracle), `tests::jose::cek_kid` and `tests::jwks_endpoint`. A failed step does not stop the others; the task fails at the end and lists the failed steps.

```mermaid
sequenceDiagram
    participant Task as test:hsm:jose
    participant Kry as Kryoptic token
    participant Cargo as cargo test
    Task->>Kry: build cdylib and set up token
    Task->>Cargo: loader test_hsm_kryoptic_all (bootstrap)
    Task->>Cargo: jose-hsm-decrypt
    Cargo->>Kry: RSA-OAEP-256 decrypt
    Task->>Cargo: jose-cek-kid and jwks-endpoint
    Task->>Task: fail if any step failed
```

### `test:hsm:other`

Starts the KMS with `hsm_model = other` against a PKCS#11 shim ([`pkcs11_fips_iv_shim.c`](../../scripts/test/hsm/pkcs11_fips_iv_shim.c)) layered on SoftHSM2, in three scenarios: `v2`, `v3` and `v3-stubs` (message API entries answer `CKR_FUNCTION_NOT_SUPPORTED`). The shim models the AES-GCM IV policy of the build: FIPS = the module generates every IV and refuses a caller IV; non-FIPS = the KMS chooses the IV (`-DACCEPT_CALLER_IV`). Each scenario runs `hsm_startup_tests::test_startup_with_hsm_kek_other` of `test_kms_server` and checks the shim call marker (classic path ran; message API attempted for v3). For `v2` the C and Python probes ([`pkcs11_gcm_iv_probe.c`](../../scripts/test/hsm/pkcs11_gcm_iv_probe.c), [`.py`](../../scripts/test/hsm/pkcs11_gcm_iv_probe.py)) must print the verdict lines expected for the variant. On Windows the task delegates to [`test_hsm_other.ps1`](../../scripts/windows/test_hsm_other.ps1).

```mermaid
sequenceDiagram
    participant Task as test:hsm:other
    participant Shim as PKCS#11 shim
    participant Soft as SoftHSM2
    participant KMS as test_kms_server test
    Task->>Shim: compile v2, v3, v3-stubs
    loop each scenario
    Task->>Soft: new token
    Task->>KMS: start with HSM-backed KEK
    KMS->>Shim: classic and message GCM calls
    Shim->>Soft: forward
    Task->>Task: assert call marker
    end
    Task->>Shim: run C and Python IV probes on v2
```

### `test:hsm:nix-helpers`

Regression test of [`nix_helpers.sh`](../../lib/nix_helpers.sh) re-entry ([`test_nix_helpers.sh`](../../scripts/test/hsm/test_nix_helpers.sh)): a fake `nix-shell` re-executes the task with `--run`, and fails if the test password appears in any `nix-shell` argument, so secrets reach the child only through the environment. Variant independent: it runs in the `non-fips` leg only.

```mermaid
sequenceDiagram
    participant Task as test:hsm:nix-helpers
    participant Fake as fake nix-shell
    participant Helper as nix_helpers.sh
    Task->>Helper: ensure_nix_shell with a secret in the environment
    Helper->>Fake: re-enter via --run
    Fake->>Fake: fail if the secret is in the arguments
    Fake-->>Helper: run the task body
```

---

## 4. Cloud Provider Integrations

**Tasks:** `test:cloud:azure-ekm`, `test:cloud:google-cse`, `test:cloud:google-cse-remote`, `test:cloud:gcp-cmek`, `test:cloud:xks`, `test:cloud:xks-remote`

| Task | Cloud | FIPS? | Credential requirement |
|------|-------|-------|------------------------|
| `azure-ekm` | Azure EKM | no | Nix shell; runs the plain (KMS built with the `insecure` feature, client auth disabled) + mTLS scripts against a local KMS |
| `google-cse` | Google CSE | yes | OAuth client + service account key |
| `google-cse-remote` | Google CSE (cse.cosmian.com, cse.test.cosmian.com) | no | Local only, skipped in CI: `~/.cosmian/cse.cosmian.com.toml` or `CKMS_CSE_CONF` (KMS OAuth `refresh_token` + `gmail_api_conf`) |
| `gcp-cmek` | GCP CMEK wrapping | yes | Nix shell; `cargo test tests::gcp_cmek --ignored` against a local KMS |
| `xks` | AWS XKS (local) | no | KMS build + SigV4 test script |
| `xks-remote` | AWS XKS (remote) | no | Nix shell (`WITH_XKS=1`), `KMS_XKS_SIGV4_ACCESS_KEY_ID` / `KMS_XKS_SIGV4_SECRET_ACCESS_KEY`, no build |

The shared XKS host runs without KMIP authentication on `0.0.0.0`, so the new binary refuses to start unless `insecure_allow_unauthenticated` is on. `deploy_xks_remote.sh` mimics the server's configuration lookup (`-c`/`--config` in `ExecStart`, else `COSMIAN_KMS_CONF` if that file exists, else `/etc/cosmian/kms.toml` if it exists; override with `KMS_XKS_REMOTE_CONF`). With a configuration file (which ignores environment variables) it adds a tagged `insecure_allow_unauthenticated = true` key; with none, a systemd drop-in sets `KMS_INSECURE_ALLOW_UNAUTHENTICATED`. Either is undone once the server is healthy or on rollback, because binaries without the setting reject the unknown TOML key.

### Architecture Overview

```mermaid
graph TB
    subgraph Local["Local / CI"]
        KMS["Cosmian KMS server<br/>(local build)"]
        TestScripts["test scripts<br/>(curl / SigV4 / JWE)"]
        CargoCloud["cargo test<br/>(google-cse, gcp-cmek)"]
    end

    subgraph Cloud["Cloud Providers"]
        Azure["Azure EKM<br/>SQL Server TDE"]
        GoogleCSE["Google Workspace CSE<br/>/Gmail Drive"]
        GCPCMEK["GCP Cloud KMS<br/>CMEK wrapping"]
        AWSXKS["AWS External Key Store<br/>XKS proxy"]
    end

    KMS --> Azure
    TestScripts --> Azure
    KMS --> GoogleCSE
    CargoCloud --> GoogleCSE
    KMS --> GCPCMEK
    CargoCloud --> GCPCMEK
    KMS --> AWSXKS
    TestScripts --> AWSXKS
```

### Sequence Diagram (representative — `test:cloud:xks`)

```mermaid
sequenceDiagram
    participant Script as xks test script
    participant Nix as Nix shell
    participant KMS as KMS server
    participant Test as test_xks.sh
    participant AWS as AWS XKS test harness

    Script->>Nix: ensure_nix_shell (WITH_XKS=1)
    Script->>KMS: build + start
    Script->>Test: bash test_xks.sh --variant non-fips
    Test->>KMS: curl + AWS SigV4 GET /xks/v1/keys
    KMS-->>Test: JWKS key metadata
    Test->>KMS: POST /xks/v1/keys/{id}/encrypt
    KMS-->>Test: ciphertext blob
    Test->>KMS: POST /xks/v1/keys/{id}/decrypt
    KMS-->>Test: plaintext
    Test-->>Script: assertions OK
```

---

## 5. Secret Backends

**Tasks:** `test:cloud:secret-aws`, `test:cloud:secret-azure`, `test:cloud:secret-cosmian-kms`, `test:cloud:secret-vault`

All four tasks delegate to the same underlying test harness; only the target backend changes. Each `test_secret_<backend>.sh` runs `cargo test -p cosmian_kms_secret_backends --lib -- --ignored --exact tests::test_secret_<backend>` (the crate has no feature flag).

`test:cloud:secret-cosmian-kms` registers its secret and reads the returned `UniqueIdentifier` through `.mise/scripts/lib/kmip_json.py` (`post`, `find`), the shared KMIP JSON-TTLV helper. `test:cloud:secret-vault` starts an isolated dev Vault service via root `docker-compose.yml` (`--profile secret-vault`, `up -d --wait`, ephemeral loopback port, `down -v --remove-orphans`).

### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host / CI"]
        Scripts["test_secret_*.sh"]
    end

    subgraph Targets["Secret Targets"]
        AWS["AWS SSM<br/>Parameter Store"]
        AzureKV["Azure Key Vault"]
        Vault["HashiCorp Vault"]
        CKMS["Local Cosmian KMS"]
    end

    Scripts --> AWS
    Scripts --> AzureKV
    Scripts --> Vault
    Scripts --> CKMS
```

### Sequence Diagram

```mermaid
sequenceDiagram
    participant Script as secret_* script
    participant Env as Env check
    participant Test as test_secret_*.sh
    participant Backend as Secret Backend

    Script->>Env: validate required env vars
    Env-->>Script: OK
    Script->>Test: delegate --variant --link
    Test->>Backend: connect + authenticate
    Backend-->>Test: session token
    Test->>Backend: store / retrieve / rotate secret
    Backend-->>Test: secret value / metadata
    Test-->>Script: pass / fail
```

---

## 6. SPIRE / SPIFFE

### `test:spire`

**Description:** SPIRE + Mistral client full integration (non-FIPS only). Multi-tenant topology with two independent SPIRE deployments against the same KMS.

After the Mistral agent, adversarial and outage scenarios it delegates to the standalone suites: SDS delivery (step 16), `test:spire:pki` (17), `test:spire:jwt-svid` (18), `test:spire:kmip` (19) and `test:spire:vault-transit-seal` (20).

Token-less `ckms` provisioning (PKI CA `certify`, AppRole creation, `grant_spire_pki_certify.sh`) in `test:spire`, `:pki`, `:sds` and `:jwt-svid` authenticates with an API token, so that the PKI CA key is owned by `default_username` (`kms-default-user`), as `routes/spire/pki.rs` requires. `test_data/spire/config/kms.toml` sets `api_token_id = "spire-api-token"`; once the KMS is up, the task creates that symmetric key with a random 256-bit value (`ckms sym keys create --bytes-b64`) through the mTLS client certificate `test_data/spire/certs/admin.crt` (CN `admin`, signed by the test CA; trusted via `[tls] clients_ca_cert_file`), then copies the complete `test_configs/client/spire_api_token.toml` fixture and substitutes its `server_url` and `access_token` with the KMS URL and that value (`spire_write_api_token_conf` in `.mise/lib/spire_test.sh`, also used by `test:interop:sops`). That fixture sets `accept_invalid_certs = true` because the test KMS certificate's CA is not installed in the system trust store. Every later `ckms` step on the CA key uses the token configuration. The KMS maps a valid API token to `default_username`; mTLS, JWT or session identities equal to `default_username` are refused with 401, so the admin certificate can no longer own the CA key. The key is looked up per request, so it may be created after the KMS started.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host"]
        AuthVrf["auth-verifier<br/>:8443"]
        CKMS["ckms CLI"]
        Mistral["Mistral Client<br/>(workload)"]
    end

    subgraph Docker["Docker Compose"]
        SSA["SPIRE Server A"]
        SBA["SPIRE Server B"]
        SAA["SPIRE Agent A"]
        SAB["SPIRE Agent B"]
    end

    subgraph KMS3["Cosmian KMS"]
        KMS_S["KMS server<br/>:9998"]
    end

    AuthVrf --> |AppRole provisioning| KMS3
    SSA --> |X.509-SVID + JWT-SVID| Mistral
    SBA --> |X.509-SVID + JWT-SVID| Mistral
    Mistral --> |mTLS + JWT-SVID| KMS3
    CKMS -- "certify, provision<br/>API token" --> KMS3
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as test:spire script
    participant Auth as auth-verifier
    participant KMS as KMS (bootstrap)
    participant SSA as SPIRE Server A
    participant SBA as SPIRE Server B
    participant Mistral as Mistral Client

    Test->>Auth: start auth-verifier
    Test->>KMS: start KMS, create root CA
    Test->>Auth: provision AppRoles
    Auth-->>Test: ROLE_ID_A, SECRET_ID_A
    loop For tenant A and B
        Test->>SSA: docker compose up spire-server-a
        Test->>SSA: register entries, mint SVIDs
        Test->>SBA: docker compose up spire-server-b
        Test->>SBA: register entries, mint SVIDs
    end
    Test->>Mistral: start with SPIFFE SVID
    Mistral->>KMS: mTLS + JWT-SVID authenticate
    KMS-->>Mistral: key ops OK
```

---

### `test:spire:jwt-svid`

**Description:** SPIFFE JWT-SVID end-to-end authentication via SPIRE + ckms CLI, with **real** JWT validation on Linux/CI. Non-FIPS only. On macOS native-tls ignores `SSL_CERT_FILE`, so the KMS cannot trust the test CA: the task then builds the KMS with the `insecure` feature, serves the JWKS over http, and skips the checks that need signature/audience validation (wrong audience, tampered signature) and the native `spire-agent` login step (Docker Desktop host networking). Those checks are covered by the Rust `real_validation` unit tests.

On Linux the KMS is built **without** the `insecure` feature: signature, issuer, audience and expiry are all verified, and the JWKS URI must be `https`. The exported SPIRE trust bundle (x509-svid and jwt-svid keys, served unfiltered) is published by a small `python3` HTTPS server (`http.server` + `ssl`, `test_data/spire/certs/kms.crt|kms.key`, SAN `localhost`) at `https://localhost:8088/jwks.json`; only the KMS process gets `SSL_CERT_FILE=test_data/spire/certs/ca.crt`. Every temporary file (bearer-token configs, cookie jar, generated TOML, SPIRE agent state, the ckms config directory) is removed by the EXIT trap.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host"]
        CKMS2["ckms CLI"]
        Playwright["Playwright E2E"]
        JWKS["Python JWKS<br/>HTTPS server :8088"]
        Agent["SPIRE Agent<br/>unix socket"]
        AuthVrf2["auth-verifier<br/>:8443"]
    end

    subgraph Docker2["Docker"]
        SPIRE_Srv["SPIRE Server A"]
    end

    subgraph KMS_Host["KMS"]
        K0["KMS bootstrap<br/>:9998"]
        K1["KMS jwt_svid_auth<br/>:9998"]
        K3["KMS jwt_svid_auth=false<br/>:9998"]
        K2["KMS mTLS + jwt_svid<br/>:9998"]
    end

    AuthVrf2 --> |AppRole provisioning| K0
    SPIRE_Srv --> |bundle show| JWKS
    K1 --> |GET https jwks.json<br/>trust SSL_CERT_FILE=ca.crt| JWKS
    CKMS2 --> |access_token JWT-SVID| K1
    CKMS2 --> |wrong aud / bad signature: 401| K1
    CKMS2 --> |valid JWT-SVID rejected| K3
    CKMS2 --> |login spire| Agent
    Agent --> |Attest and fetch| SPIRE_Srv
    Playwright --> |Bearer token + /ui/login_svid session| K1
    CKMS2 --> |mTLS client cert| K2
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant CKMS as ckms CLI
    participant Auth as auth-verifier
    participant K0 as KMS bootstrap
    participant SP as SPIRE Server A
    participant JWKS as JWKS HTTPS Server
    participant K1 as KMS jwt_svid
    participant Agent as SPIRE Agent
    participant PW as Playwright
    participant K3 as KMS no jwt_svid
    participant K2 as KMS dual auth

    CKMS->>CKMS: build KMS (no insecure feature), ckms, auth-verifier
    CKMS->>Auth: start auth-verifier on :8443
    CKMS->>K0: start KMS bootstrap
    CKMS->>K0: sym keys create spire-api-token (mTLS admin cert)
    CKMS->>K0: certify vault_pki_ca_cert (API token = default_username)
    CKMS->>Auth: provision AppRoles
    Auth-->>CKMS: ROLE_ID_A, SECRET_ID_A
    CKMS->>SP: docker compose up spire-server-a
    SP-->>CKMS: bundle show (SPIFFE JWKS)
    CKMS->>JWKS: python3 HTTPS server :8088 (test CA cert)
    CKMS->>K0: stop bootstrap KMS
    CKMS->>K1: start KMS, jwt_svid_auth=true, provider without audience
    K1-->>CKMS: exits non-zero, log mentions the missing audience
    CKMS->>K1: start KMS with idp_auth jwt_svid_auth=true and audience
    K1->>JWKS: fetch JWKS over HTTPS (SSL_CERT_FILE=ca.crt)
    CKMS->>SP: spire-server jwt mint
    SP-->>CKMS: JWT-SVID token
    CKMS->>K1: sym keys create access_token=JWT
    K1-->>CKMS: key created, owned by SPIFFE ID
    CKMS->>SP: mint SVID for another audience
    CKMS->>K1: bearer + POST /ui/login_svid with wrong-audience SVID
    K1-->>CKMS: ckms fails, HTTP 401
    CKMS->>K1: bearer + POST /ui/login_svid with tampered signature
    K1-->>CKMS: ckms fails, HTTP 401
    CKMS->>Agent: spire-agent start (join token, workload entry)
    CKMS->>Agent: ckms login spire (must succeed if spire-agent is installed)
    Agent->>SP: fetch JWT-SVID via Workload API
    Agent-->>CKMS: token stored in ckms config
    PW->>K1: E2E with TEST_JWT_SVID_TOKEN (spiffe-jwt-svid-auth.spec.ts)
    PW->>K1: session via POST /ui/login_svid then SPA (spiffe-ui-login.spec.ts, only with a real ui/dist)
    CKMS->>SP: mint demo-user JWT-SVID
    SP-->>CKMS: demo JWT token
    CKMS->>K1: POST /ui/login_svid + GET /ui/whoami
    K1-->>CKMS: Authenticated + SPIFFE ID
    CKMS->>K1: stop KMS
    CKMS->>K3: start KMS with jwt_svid_auth=false
    CKMS->>K3: valid JWT-SVID as bearer / POST /ui/login_svid
    K3-->>CKMS: ckms fails, bearer HTTP 401, login_svid not 200
    CKMS->>K3: stop KMS
    CKMS->>K2: start KMS with mTLS + jwt_svid_auth
    CKMS->>K2: sym keys create via JWT-SVID
    CKMS->>K2: sym keys create via mTLS cert
```

---

### `test:spire:kmip-key-manager`

**Description:** SPIRE kmip KeyManager plugin — binary KMIP 2.1 TCP/TLS.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host3["Host"]
        Go3["Go toolchain"]
        OpenSSL3["openssl"]
    end

    subgraph SPIRE_Build3["SPIRE build"]
        SPIRE_Fork3["Cosmian/spire fork<br/>eviden-kms-plugins"]
        SPIRE_Bin3["spire-server binary"]
    end

    subgraph KMS4["KMS"]
        HTTPS3["HTTPS API :9998"]
        KMIP_Socket["Binary KMIP TCP<br/>socket_server :5696"]
    end

    subgraph Certs3["mTLS certificates"]
        CA3["Test CA P-384"]
        KMS_Cert3["KMS server cert"]
        SP_Cert3["SPIRE client cert"]
    end

    SPIRE_Fork3 --> |go build| SPIRE_Bin3
    SPIRE_Bin3 --> |KeyManager plugin| KMIP_Socket
    SPIRE_Bin3 --> |mTLS| Certs3
    KMIP_Socket --> |mTLS| Certs3
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as test script
    participant Cargo as cargo build
    participant Go as go build
    participant OpenSSL as openssl
    participant KMS as KMS socket_server + HTTPS
    participant SP as SPIRE Server kmip KeyManager

    Test->>Cargo: build KMS server non-fips
    Test->>Cargo: build ckms CLI
    Test->>Go: clone Cosmian/spire fork
    Test->>Go: go build spire-server
    Test->>OpenSSL: generate CA + KMS cert + SPIRE client cert
    Test->>KMS: write kms.toml HTTPS :9998 socket_server :5696 mTLS
    Test->>KMS: start KMS
    KMS-->>Test: HTTPS ready, KMIP TCP ready
    Test->>SP: write server.conf KeyManager kmip mTLS
    Test->>SP: spire-server run -config server.conf
    SP->>KMS: KMIP Create + Get KeyManager ops
    KMS-->>SP: key material via binary TTLV
    Test->>SP: spire-server healthcheck
    SP-->>Test: healthy
    Test->>SP: spire-server token generate
    SP-->>Test: join token proves KeyManager created signing key
    Test->>SP: grep ERROR/FATAL in spire.log
    SP-->>Test: no errors
```

---

### `test:spire:kmip`

**Description:** Entry point used by `test:spire`; delegates to `test:spire:kmip-key-manager` (the only SPIRE `kmip` plugin suite).

---

### `test:spire:pki`

**Description:** KMS PKI capability validation — M-01 through M-10 from Aembit Capability Validation Test Plan.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host5["Host"]
        CKMS4["ckms CLI"]
        AuthVrf3["auth-verifier<br/>:8443"]
        TestScript["test_pki.sh"]
    end

    subgraph KMS6["KMS :9998"]
        API["HTTPS API"]
        SQLite2[(SQLite DB)]
    end

    AuthVrf3 --> |AppRole provisioning| KMS6
    CKMS4 -- "certify, keys create<br/>API token" --> KMS6
    TestScript --> CKMS4
    TestScript --> AuthVrf3
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as test script
    participant Cargo as cargo build
    participant Auth as auth-verifier
    participant KMS as KMS :9998
    participant CKMS as ckms CLI
    participant TestPKI as test_pki.sh

    Test->>Cargo: build KMS server non-fips
    Test->>Cargo: build auth-verifier
    Test->>Cargo: build ckms CLI
    Test->>Auth: start auth-verifier :8443
    Test->>KMS: start KMS :9998
    Test->>CKMS: sym keys create spire-api-token (mTLS admin cert)
    CKMS->>KMS: create API token key
    Test->>CKMS: certificates certify vault_pki_ca_cert (API token = default_username)
    CKMS->>KMS: create root CA key + cert
    Test->>Auth: provision AppRoles
    Auth-->>Test: ROLE_ID_A, SECRET_ID_A
    Test->>TestPKI: run test_pki.sh
    Note over TestPKI: M-01 / PKI-06 Self-signed cert prohibition<br/>M-02 / PKI-11 TLS version enforcement<br/>M-03 / PKI-12 Algorithm policy change<br/>M-04 / PKI-04 Zero-downtime CA rotation<br/>M-05 / PKI-17 Trust re-establishment<br/>M-06 / OBS-05 PKI signing latency less-than 500ms<br/>M-07 / INFO-2 DPoP signing key lifecycle<br/>M-08 / RES-08 Legacy + SPIFFE coexistence<br/>M-09 / PKI-03 Client/server certificate parity<br/>M-10 / WI-05 Revocation propagation
    TestPKI-->>Test: all scenarios passed
```

---

### `test:spire:sds`

**Description:** PKI-10 Service mesh SDS delivery — Envoy + SPIRE + Cosmian KMS.

#### Architecture Overview

```mermaid
graph TB
    subgraph DockerCompose["Docker Compose profile: spire"]
        SP_Srv2["SPIRE Server A"]
        SP_Agt2["SPIRE Agent A<br/>unix socket + SDS"]
        Envoy_U2["Envoy upstream<br/>mTLS server"]
        Envoy_D2["Envoy downstream<br/>mTLS client"]
    end

    subgraph Host6["Host"]
        AuthVrf4["auth-verifier<br/>:8443"]
        CKMS5["ckms CLI"]
        TestSDS2["test_sds.sh"]
    end

    subgraph KMS7["KMS :9998"]
        API2["HTTPS API"]
    end

    KMS7 --> |signs intermediate CA| SP_Srv2
    SP_Srv2 --> |issues X.509-SVIDs| SP_Agt2
    SP_Agt2 --> |SDS delivery| Envoy_U2
    SP_Agt2 --> |SDS delivery| Envoy_D2
    Envoy_D2 --> |mTLS| Envoy_U2
    AuthVrf4 --> |AppRole provisioning| KMS7
    CKMS5 -- "certify, provision<br/>API token" --> KMS7
    TestSDS2 --> |orchestrates| DockerCompose
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as test script
    participant Cargo as cargo build
    participant Auth as auth-verifier
    participant KMS as KMS :9998
    participant CKMS as ckms CLI
    participant SP_Srv as SPIRE Server A
    participant SP_Agt as SPIRE Agent A
    participant Envoy_U as Envoy upstream
    participant Envoy_D as Envoy downstream
    participant TestSDS as test_sds.sh

    Test->>Cargo: build KMS server, auth-verifier, ckms
    Test->>Auth: start auth-verifier :8443
    Test->>KMS: start KMS :9998
    Test->>CKMS: sym keys create spire-api-token (mTLS admin cert)
    CKMS->>KMS: create API token key
    Test->>CKMS: certificates certify vault_pki_ca_cert (API token = default_username)
    CKMS->>KMS: create root CA key + cert
    Test->>Auth: provision AppRoles
    Auth-->>Test: ROLE_ID_A, SECRET_ID_A
    Test->>SP_Srv: docker compose up spire-server-a Vault AppRole
    SP_Srv->>SP_Srv: ready http://localhost:8080/ready
    Test->>SP_Srv: spire-server token generate
    SP_Srv-->>Test: join token
    Test->>SP_Agt: docker compose up spire-agent-a join_token
    SP_Agt->>SP_Srv: Node attestation + SVID fetch
    SP_Agt-->>Test: ready http://localhost:8082/ready
    Test->>TestSDS: run test_sds.sh
    TestSDS->>SP_Srv: register workload entries
    TestSDS->>Envoy_U: start Envoy SDS upstream
    TestSDS->>Envoy_D: start Envoy SDS downstream
    Envoy_U->>SP_Agt: fetch tls_certificate via SDS
    Envoy_D->>SP_Agt: fetch tls_certificate via SDS
    SP_Agt-->>Envoy_U: X.509-SVID cert + key
    SP_Agt-->>Envoy_D: X.509-SVID cert + key
    Envoy_D->>Envoy_U: mTLS handshake with SDS-provided certs
    Envoy_U-->>Envoy_D: connection established
    TestSDS-->>Test: PKI-10 SDS delivery passed
```

---

### `test:spire:vault-transit-seal`

**Description:** HashiCorp Vault OSS (Docker, `hashicorp/vault:1.21` pinned by digest) auto-unseals with `seal "transit"` against the KMS Transit engine (`/v1/transit/encrypt|decrypt`). Non-FIPS only. Checks init + unseal, auto-unseal after restart (KV secret readable), auto-unseal after KMS key rotation, and that Vault stays sealed once the KMS key is deleted. See `documentation/docs/integrations/hashicorp_vault_auto_unseal.md`.

```mermaid
sequenceDiagram
    participant Test as vault-transit-seal
    participant AV as auth-verifier :8443
    participant KMS as KMS :9998
    participant Vault as Vault OSS<br/>(dynamic host port)

    Test->>AV: ckms vault approle create-role vault-seal
    Test->>KMS: POST /v1/auth/approle/login
    Test->>KMS: POST /v1/transit/keys/vault-autounseal
    Test->>Vault: docker run (seal "transit")
    Test->>Vault: PUT /v1/sys/init
    Vault->>KMS: encrypt root key
    Test->>Vault: docker restart
    Vault->>KMS: decrypt root key
    Test->>Vault: read KV secret
    Test->>KMS: POST /v1/transit/keys/vault-autounseal/rotate
    Test->>Vault: docker restart
    Vault->>KMS: decrypt v1 root key
    Test->>KMS: DELETE /v1/transit/keys/vault-autounseal
    Test->>Vault: docker restart
    Vault-->>Test: remains sealed
```

### `test:interop:openbao`

**Description:** The real OpenBao CLI (`bao kv`, container image `ghcr.io/openbao/openbao`) against the KMS Vault KV v2-compatible secret store. Runs in both FIPS and non-FIPS variants and needs only Docker and no submodule. The KMS validates `X-Vault-Token` directly against a throw-away OpenBao dev server (two `userpass` logins, `alice` and `bob`, each mapped to its own entity) through OpenBao's own `/v1/auth/token/lookup-self`; no proxy sits in between.

By default the KMS uses SQLite; CI also runs the scenario on PostgreSQL and MySQL through `test:db:openbao` (starts the `postgres` and `mysql` compose services in turn and sets `OPENBAO_DATABASE_URL`; `--db psql` or `--db mysql` runs only one). Set `OPENBAO_DATABASE_URL` (`postgresql://…` or `mysql://…`, e.g. `postgresql://kms:kms@127.0.0.1:5432/kms` after `docker compose up -d postgres`) to replay the whole scenario on that backend by hand; the scenario also checks the 219-character path limit.

The CLI always prefixes requests with `/v1/`, writes with `PUT` and first calls `GET /v1/sys/internal/ui/mounts/<path>` to detect KV v2; the KMS serves the KV routes on both `/<kv_mount>` and `/v1/<kv_mount>` for that reason. The scenario ([`test_openbao_kv.sh`](../../scripts/test/interop/openbao/test_openbao_kv.sh)) covers put/get, versioning (`-version=1`), nested `list`, metadata, soft delete (including retained older versions), hard delete (including older versions and path recreation), and the `options.ttl` sweep (`kv_ttl_check_interval_secs = 1`). Unit tests verify that users without grants cannot write, read metadata, delete, or discover paths through `list`; the CLI scenario also checks, against the authenticated KMS, that eight concurrent writes yield only 200 or 409 with one version per success, that an invalid token is rejected and that `bob` gets 403 on read, write and hard delete of `alice`'s secret.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host / CI"]
        Task["test:interop:openbao"]
        KMS7["Cosmian KMS<br/>kv_enabled"]
    end

    subgraph Docker["Docker"]
        Bao["OpenBao CLI<br/>bao kv"]
    end

    Task --> KMS7
    Bao --> |"PUT, GET on /v1/kv"| KMS7
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as test:interop:openbao script
    participant KMS as KMS (kv_enabled)
    participant Bao as bao CLI container

    Test->>KMS: start KMS with the kv section
    Test->>Bao: bao kv put, get, list, delete
    Bao->>KMS: GET /v1/sys/internal/ui/mounts (KV v2 detection)
    KMS-->>Bao: type kv, options version 2
    Bao->>KMS: PUT, GET /v1/kv/data and /v1/kv/metadata
    KMS-->>Bao: versioned secrets
    Test->>KMS: write with options.ttl, wait for sweep
    KMS-->>Test: 404 after expiry
```

### `test:interop:openbao-auth-verifier`

**Description:** The real OpenBao CLI against the KMS Vault KV v2-compatible store, with the Cosmian Auth Verifier (not OpenBao) issuing the tokens: the deployment with only the KMS and the Auth Verifier. Runs in both variants; needs Docker, `cargo` and the `authentication` submodule. The task builds and starts the Auth Verifier from [`test_configs/auth_verifier/vault_kv.toml`](../../../test_configs/auth_verifier/vault_kv.toml) (plain HTTP, SQLite, `vault_userpass_realm = "kv-users"`), provisions a realm, users `alice` and `bob` and an AppRole with `curl`, then starts the KMS with `vault_auth_verifier_url` set to it.

Every login goes through the KMS, which forwards `/v1/auth/*` to the Auth Verifier: `bao login -method=userpass` for both users, a wrong password (must fail), `bao login <token>` (exercises `/v1/auth/token/lookup-self`) and `bao write auth/approle/login`. [`test_openbao_kv.sh`](../../scripts/test/interop/openbao/test_openbao_kv.sh) then runs the KV scenario with the two userpass tokens, and the AppRole token puts and reads back a secret. The CLI runs through [`bao_cli.sh`](../../scripts/test/interop/openbao/bao_cli.sh).

#### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host / CI"]
        Task["test:interop:openbao-auth-verifier"]
        KMS["Cosmian KMS<br/>kv_enabled"]
        AV["Auth Verifier<br/>vault_kv.toml"]
    end

    subgraph Docker["Docker"]
        Bao["OpenBao CLI<br/>bao login, kv"]
    end

    Task --> |"provision realm, users, AppRole"| AV
    Bao --> |"/v1/auth/* and /v1/kv"| KMS
    KMS --> |"forward auth, lookup-self"| AV
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Bao as bao CLI container
    participant KMS as KMS (kv_enabled)
    participant AV as Auth Verifier

    Bao->>KMS: POST /v1/auth/userpass/login/alice
    KMS->>AV: forwarded unchanged
    AV-->>Bao: client_token
    Bao->>KMS: PUT /v1/kv/data/app (X-Vault-Token)
    KMS->>AV: GET /v1/auth/token/lookup-self
    AV-->>KMS: entity_id userpass:kv-users:alice
    KMS-->>Bao: 200
```

To run it by hand: `mise run test:interop:openbao-auth-verifier --variant non-fips`.

### `test:interop:sops`

**Description:** SOPS native key-source interoperability against a KMS configured with the
Vault-compatible Transit API. The non-FIPS-only task starts the Auth Verifier and KMS from the
complete SPIRE fixtures on free ports and uses the complete PEM-mTLS client fixture with the SPIRE
admin certificate to provision AppRole and API-token access. It verifies SOPS encryption, decryption,
and `updatekeys` rotation to a second key for both sources: a second Transit key for
`hc_vault_transit`, a second card-backed OpenPGP key for `pgp`; after each rotation it checks that the
SOPS metadata names the new key and no longer the old one. SOPS (`VAULT_CACERT`) and `curl`
(`--cacert`) trust the fixture CA. SOPS, GnuPG, and `gnupg-pkcs11-scd` come from the pinned Nix shell
(`WITH_SOPS=1`); the OpenPGP scenario uses the KMS PKCS#11 smartcard provider and the complete
API-token client fixture `test_configs/client/spire_api_token.toml`, and checks that each
OpenPGP secret key is held by the card (token serial number in the `sec` record). On failure, the
script identifies the active encryption, decryption, metadata, or rotation check in the CI log.

```mermaid
sequenceDiagram
    participant Test as test:interop:sops
    participant Auth as Auth Verifier
    participant KMS as Cosmian KMS
    participant SOPS as SOPS
    participant GPG as GnuPG

    Test->>Auth: start from the complete test fixture
    Test->>KMS: start Vault-compatible Transit API
    Test->>Auth: create AppRole through the KMS auth proxy
    Test->>KMS: create API-token key with admin mTLS
    Test->>KMS: log in AppRole and create Transit keys
    Test->>SOPS: encrypt and decrypt YAML with hc_vault_transit
    Test->>SOPS: updatekeys to the second Transit key
    Test->>KMS: create two RSA keys + certificates (gnupg-card)
    Test->>GPG: bind each card key to an OpenPGP key
    Test->>SOPS: encrypt and decrypt YAML with pgp
    Test->>SOPS: updatekeys to the second pgp key
```

To run it by hand: `mise run test:interop:sops --variant non-fips`.

### `test:interop:openbao-kmip`

**Description:** OpenBao auto-unseal through the KMS binary KMIP listener: the reverse direction of `test:interop:openbao`, with OpenBao as a KMIP consumer. Runs in both variants and needs only Docker. The task generates a throw-away CA, a KMS server certificate and an OpenBao client certificate (`CN=openbao-seal`), starts the KMS with mTLS HTTPS and `[socket_server]` (KMIP over TCP/TLS), then creates and activates an AES-256 wrapping key as the OpenBao identity through `POST /kmip/2_1`. OpenBao (image `ghcr.io/openbao/openbao`, override with `BAO_IMAGE`) is configured with `seal "kmip"` (`endpoint`, `kms_key_id`, `client_cert`, `client_key`, `ca_cert`, `encrypt_alg = "AES_GCM"`).

The scenario checks that `bao operator init` completes with seal type `kmip` (no software seal fallback), that OpenBao is unsealed, and that after a container restart it unseals itself again. OpenBao connects straight to the KMS KMIP socket. The KMS runs with `cosmian_kms_server=debug`, which logs each KMIP request's operation, protocol version, target key identifier, cryptographic algorithm and block cipher mode (never the data, the IV or key material). [`check_kmip_seal_audit.py`](../../scripts/test/interop/openbao/check_kmip_seal_audit.py) reads only the KMS log and asserts that KMIP `Encrypt` and `Decrypt` were served for the `openbao-seal` client certificate identity only, and that the requests are KMIP 1.4, target the wrapping key, and use AES in GCM mode.

In the `fips` variant the scenario cannot succeed by design: OpenBao picks the AES-GCM IV itself and ignores the one the server returns, and a FIPS KMS refuses a caller-supplied AES-GCM IV (FIPS 140-3 IG C.H). The task then asserts that `bao operator init` fails and that the KMS log holds that refusal for the `openbao-seal` identity, and stops before the unseal and audit steps.

To run it by hand: `mise run test:interop:openbao-kmip --variant non-fips`. The KMS is built with the `insecure` feature because the `cert.toml` fixture sets `google_cse_disable_tokens_validation`, which a KMS built without it refuses to start with. The KMS must listen with `[socket_server]` and `clients_ca_cert_file` set, and OpenBao must trust the CA that signed the KMS certificate (`server_name` must match a SAN of that certificate).

HashiCorp Vault is deliberately not covered: it has no `seal "kmip"` stanza, so `BAO_IMAGE` must not be pointed at a Vault image. Its seals are the cloud KMS ones, `transit` (the KMS Transit emulation has no `encrypt`/`decrypt` routes) and Enterprise-only `pkcs11`; supporting Vault needs a different KMS integration, see [OpenBao and Eviden KMS](../../../documentation/docs/integrations/openbao.md#hashicorp-vault-is-not-supported-for-auto-unseal).

#### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host / CI"]
        Task["test:interop:openbao-kmip"]
        KMS["Cosmian KMS<br/>mTLS HTTPS + socket_server"]
        Audit["check_kmip_seal_audit.py"]
    end

    subgraph Docker["Docker"]
        Bao["OpenBao<br/>seal kmip, AES_GCM"]
    end

    Task --> |"throw-away CA and certs"| KMS
    Task --> |"POST /kmip/2_1 Create, Activate"| KMS
    Bao --> |"KMIP over TCP/TLS<br/>Encrypt, Decrypt"| KMS
    Audit --> |"reads KMS log"| KMS
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as test:interop:openbao-kmip script
    participant KMS as KMS (HTTPS + KMIP socket)
    participant Bao as OpenBao container
    participant Audit as check_kmip_seal_audit.py

    Test->>KMS: start with mTLS and socket_server
    Test->>KMS: POST /kmip/2_1 Create AES-256 (CN=openbao-seal)
    Test->>KMS: POST /kmip/2_1 Activate
    Test->>Bao: start with seal "kmip"
    alt non-FIPS variant
    Test->>Bao: bao operator init
    Bao->>KMS: KMIP Encrypt (master key, AES-GCM)
    KMS-->>Bao: wrapped key
    Bao-->>Test: seal type kmip, unsealed
    Test->>Bao: docker restart
    Bao->>KMS: KMIP Decrypt
    KMS-->>Bao: master key
    Bao-->>Test: unsealed again
    Test->>Audit: KMS debug log
    Audit-->>Test: Encrypt and Decrypt by openbao-seal only, KMIP 1.4, AES-GCM, wrapping key
    else FIPS variant
        Test->>Bao: bao operator init
        Bao->>KMS: KMIP Encrypt (caller-supplied AES-GCM IV)
        KMS-->>Bao: Invalid_Field, IV refused in FIPS mode
        Bao-->>Test: init fails
        Test->>Test: grep the KMS log for the refusal by openbao-seal, then stop
    end
```

### `test:interop:ssh-secrets`

**Description:** Runs two scenarios one after the other, both variants, and reports every failure. The scripts keep their own names so each can also be run directly.

1. SSH certificates ([`test_ssh_certificates.sh`](../../scripts/test/interop/test_ssh_certificates.sh)): KMS-issued OpenSSH user certificates checked by a real, unprivileged `sshd` (`TrustedUserCAKeys`); needs `sshd` and `ssh-keygen` on the host. It creates an ECDSA P-256 CA and then an RSA-3072 CA with `ckms`, configures the CA and a role, and issues a 6-second certificate. A raw KMIP `Sign` with the CA key (RSA: `SHA256WithRSAEncryption`, `PKCS1v15` padding, SHA-256) succeeds for the key owner and fails for the role user. It asserts that `ssh-keygen -L` parses the certificate and that its signing key is the published CA key; that `sshd` accepts it before expiry, refuses a principal different from the login and refuses it after expiry; and that a principal outside the role (401), a TTL above the role maximum (422) and an RSA-2048 subject key (422) are rejected. The HSM-resident CA path is covered by `tests::hsm::ssh_ca` in `test:hsm:softhsm2`.
2. Secret rotation ([`test_secret_rotation.sh`](../../scripts/test/interop/test_secret_rotation.sh)): database password rotation published to the KV store, run once per engine (`--db postgres`, `--db mysql`; the task runs both). Needs Docker (`postgres:16-alpine`, `mysql:8.4` and the OpenBao image used as token verifier, as in `test:interop:openbao`). The KMS side is identical for every engine: only the `db_*` helper functions at the top of the script differ. It generates a password with `POST /v1/secrets/password`, changes the account password, and writes it to KV. It asserts that the new password works, the old one is refused, and a KV consumer reads the new value. In a second scenario the KV write is refused (invalid token): the pending value is kept, the rotation is not reported complete, and publishing the same value again succeeds.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host / CI"]
        Task["test:interop:ssh-secrets"]
        KMS["Cosmian KMS<br/>SSH CA, KV, secrets"]
        Ckms["ckms CLI"]
        Sshd["unprivileged sshd<br/>TrustedUserCAKeys"]
    end

    subgraph Docker["Docker"]
        Bao["OpenBao<br/>token verifier"]
        PG["PostgreSQL 16"]
        MY["MySQL 8.4"]
    end

    Task --> |"test_ssh_certificates.sh"| Ckms
    Task --> |"test_secret_rotation.sh --db postgres, mysql"| KMS
    Ckms --> KMS
    Task --> |"ssh login with certificate"| Sshd
    KMS --> |"X-Vault-Token lookup-self"| Bao
    Task --> |"ALTER password"| PG
    Task --> |"ALTER password"| MY
```

#### Sequence Diagram: SSH certificates

```mermaid
sequenceDiagram
    participant Test as test_ssh_certificates.sh
    participant KMS as KMS (mTLS, roles)
    participant Keygen as ssh-keygen
    participant Sshd as sshd (inetd mode)

    loop EC P-256 CA, then RSA-3072 CA
        Test->>KMS: ckms creates the CA key (owner)
        Test->>KMS: PUT /v1/ssh/config/ca and PUT /v1/ssh/roles/developers
        Test->>KMS: raw KMIP Sign with the CA key (RSA PKCS1v15, SHA-256)
        KMS-->>Test: owner served, role user refused
        Test->>KMS: GET /v1/ssh/public_key
        KMS-->>Test: CA public key (sshd TrustedUserCAKeys)
        Test->>KMS: POST /v1/ssh/sign/developers as a caller outside the role
        KMS-->>Test: denied
        Test->>KMS: POST /v1/ssh/sign/developers (role user, short TTL)
        KMS-->>Test: signed_key
        Test->>Keygen: ssh-keygen -L
        Keygen-->>Test: principals, Key ID, signing CA = published CA
        Test->>Sshd: login before expiry
        Sshd-->>Test: accepted
        Test->>KMS: sign for another allowed principal
        Test->>Sshd: login with that certificate
        Sshd-->>Test: refused
        Test->>KMS: disallowed principal, TTL above max_ttl, RSA-2048 subject key
        KMS-->>Test: 401, 422, 422
        Test->>Sshd: login after expiry
        Sshd-->>Test: refused
    end
    Test->>Test: no PRIVATE KEY in the KMS log
```

#### Sequence Diagram: secret rotation (per engine)

```mermaid
sequenceDiagram
    participant Test as test_secret_rotation.sh
    participant KMS as KMS (kv_enabled)
    participant DB as PostgreSQL or MySQL
    participant Bao as OpenBao (token verifier)
    participant Cons as KV consumer

    Test->>KMS: POST /v1/secrets/password (anonymous, invalid token)
    KMS-->>Test: 401, 403
    Test->>KMS: POST /v1/secrets/password (rotator)
    KMS->>Bao: GET /v1/auth/token/lookup-self
    KMS-->>Test: 200
    Test->>KMS: write initial secret to KV (rotator)
    Cons->>KMS: GET /v1/kv/data/path
    KMS-->>Cons: refused (no grant yet)
    Test->>KMS: grant Get on the metadata object to the consumer
    Cons->>KMS: GET /v1/kv/data/path
    KMS-->>Cons: initial password
    Cons->>KMS: overwrite (also with expected_owner), soft-delete, hard-delete
    KMS-->>Cons: all refused
    Test->>KMS: generate a 32-character password
    KMS-->>Test: new password (kept in a pending file)
    Test->>DB: alter app_user password
    Test->>KMS: POST /v1/kv/data/path (rotator)
    KMS-->>Test: 200 (pending file removed)
    Cons->>KMS: GET /v1/kv/data/path
    KMS-->>Cons: new password
    Test->>DB: login with new password, then with the old one
    DB-->>Test: accepted, refused
    Note over Test,KMS: Recovery: second rotation with an invalid KV token
    Test->>DB: alter app_user password
    Test->>KMS: POST /v1/kv/data/path (invalid token)
    KMS-->>Test: refused, rotation not reported complete, pending file kept
    Test->>KMS: publish the pending password again (rotator)
    KMS-->>Test: 200, no second database change
```

---

## 7. PKI & Revocation

**Tasks:** `test:pki:ocsp`, `test:pki:revocation`, `test:pki:scep-interop`, `test:pki:est-interop`, `test:pki:scep-apple`

### `test:pki:ocsp`

**Description:** OCSP responder (RFC 6960) black-box test suite using `openssl ocsp` and `curl`. Tests GET/POST, nonce, caching, delegated signing, and root-compromise cascade.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host7["Host"]
        OpenSSL5["openssl ocsp client"]
        Curl["curl"]
        CKMS6["ckms CLI"]
    end

    subgraph KMS8["Fresh KMS per scenario"]
        OCSP["OCSP responder<br/>GET /ocsp/{b64url}<br/>POST /ocsp/"]
        Store[("SQLite<br/>CA + leaf certs")]
    end

    CKMS6 --> |certify, revoke, export| Store
    OpenSSL5 --> |DER req| OCSP
    Curl --> |b64url DER| OCSP
    OCSP --> Store
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as ocsp test script
    participant KMS as Fresh KMS
    participant CKMS as ckms
    participant OpenSSL as openssl ocsp
    participant Curl as curl

    Test->>Test: Build KMS + ckms
    loop Each scenario
        Test->>KMS: start with ocsp_enabled=true + policy
        Test->>CKMS: issue_ca, issue_leaf, issue_delegate
        CKMS->>KMS: store certs
        Test->>OpenSSL: ocsp -issuer ca -cert leaf -url KMS/ocsp/
        OpenSSL->>KMS: POST DER OCSPRequest
        KMS-->>OpenSSL: OCSPResponse good/revoked/unknown
        Test->>Curl: GET /ocsp/{b64url}
        Curl->>KMS: base64url DER request
        KMS-->>Curl: HTTP 200 + Cache-Control + ETag
    end
    Test->>KMS: stop
```

---

### `test:pki:revocation`

**Description:** PKI revocation black-box test — CDP/CRL, AIA/OCSP, CA-compromise cascade.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host8["Host"]
        OpenSSL6["openssl verify<br/>openssl ocsp"]
        CKMS7["ckms CLI"]
    end

    subgraph KMS9["Fresh KMS"]
        OCSP2["OCSP responder"]
        CRL["CRL endpoint<br/>auto-generated"]
        Store2[("SQLite<br/>cert chain")]
    end

    CKMS7 --> |certify, revoke, validate| Store2
    OpenSSL6 --> |verify -crl_check| CRL
    OpenSSL6 --> |ocsp| OCSP2
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as pki-revocation script
    participant KMS as Fresh KMS
    participant CKMS as ckms
    participant OpenSSL as openssl verify / ocsp

    Test->>KMS: start with ocsp_enabled=true kms_public_url set
    Test->>CKMS: issue_ca root, issue_ca intermediate, issue_leaf
    CKMS->>KMS: store chain
    Test->>OpenSSL: verify -crl_check leaf
    OpenSSL->>KMS: fetch CRL from CDP
    KMS-->>OpenSSL: CRL includes revoked certs
    Test->>CKMS: revoke intermediate keyCompromise
    Test->>OpenSSL: verify -crl_check leaf
    OpenSSL-->>Test: invalid / revoked
    Test->>CKMS: validate leaf
    CKMS->>KMS: internal cascade check
    KMS-->>CKMS: Invalid compromised root ancestor
```

---

### `test:pki:scep-interop`

Black-box SCEP (RFC 8894) test of a live KMS with the third-party `scepclient` (micromdm/scep, built with Go; `WITH_GO=1` Nix shell unless `go` is on PATH). [`test_scep_interop.sh`](../../scripts/test/pki/test_scep_interop.sh) checks: `GetCACaps` advertises exactly POSTPKIOperation, SHA-256, AES and Renewal (no DES3, no SHA-1); PKCSReq with the challenge issues a certificate from the KMS CA; a RenewalReq with the existing certificate and no challenge renews it; a wrong challenge answers `failInfo: badRequest`. The Apple client is covered by `test:pki:scep-apple`.

```mermaid
sequenceDiagram
    participant Test as test_scep_interop.sh
    participant KMS as KMS server (SCEP)
    participant Client as scepclient
    Test->>KMS: start, create CA, enable SCEP
    Client->>KMS: GetCACaps
    Test->>Test: assert capabilities
    Client->>KMS: PKCSReq with challenge
    KMS-->>Client: certificate
    Client->>KMS: RenewalReq without challenge
    KMS-->>Client: renewed certificate
    Client->>KMS: PKCSReq with wrong challenge
    KMS-->>Client: badRequest
```

### `test:pki:est-interop`

Black-box EST (RFC 7030) test of a live KMS over TLS with the globalsign `estclient` (Go; override with `ESTCLIENT_MODULE`). [`test_est_interop.sh`](../../scripts/test/pki/test_est_interop.sh) exercises `/cacerts`, `/csrattrs`, `/simpleenroll` (HTTP Basic bootstrap; wrong credentials and template violations are rejected) and `/simplereenroll` over mutual TLS with the certificate being renewed (a different Subject is rejected, RFC 7030 section 4.2.2). The CA is created on a plain-HTTP instance, then the same database is served over TLS with `clients_ca_cert_file` set to the EST CA.

```mermaid
sequenceDiagram
    participant Test as test_est_interop.sh
    participant KMS as KMS server (EST, TLS)
    participant Client as estclient
    Test->>KMS: create CA over HTTP, restart over TLS
    Client->>KMS: cacerts and csrattrs
    Client->>KMS: simpleenroll with Basic credentials
    KMS-->>Client: certificate
    Client->>KMS: simpleenroll with wrong credentials
    KMS-->>Client: rejected
    Client->>KMS: simplereenroll over mTLS
    KMS-->>Client: renewed certificate
```

### `test:pki:scep-apple`

Interactive, macOS only, never run in CI. [`test_scep_apple.sh`](../../scripts/test/pki/test_scep_apple.sh) starts a KMS with SCEP, creates a test CA, and drives the native Apple SCEP client through a recording proxy: the user approves the generated configuration profile in System Settings. It checks the GetCACaps / GetCACert / PKIOperation(POST) sequence, the issued certificate in a keychain, and that the request uses SHA-256, AES and an RSA-2048 key, then stores the capture under `test_data/scep/apple/macos-<version>/` (`SCEP_APPLE_OVERWRITE=1` replaces an existing one). CI replays the stored capture with `cargo test -p cosmian_kms_server apple_scep`. Optional env: `SCEP_APPLE_WAIT_SECS`, `SCEP_APPLE_RENEW=1` (renewal is recorded, not asserted), `SCEP_APPLE_FP_ALG`.

```mermaid
sequenceDiagram
    participant User as developer
    participant Test as test_scep_apple.sh
    participant KMS as KMS server (SCEP)
    participant Mac as macOS SCEP client
    Test->>KMS: start, create test CA
    Test->>User: ask to approve the profile
    User->>Mac: install profile
    Mac->>KMS: GetCACaps, GetCACert, PKIOperation (via proxy)
    KMS-->>Mac: certificate
    Test->>Test: assert flow and certificate
    Test->>Test: store capture as fixture
```

---

## 8. Audit, SIEM, Monitoring & Observability

**Tasks:** `test:obs:alert-rules`, `test:obs:audit`, `test:obs:audit-fixture`, `test:obs:audit-opensearch`, `test:obs:audit-splunk`, `test:obs:audit-postgres`, `test:obs:cef-format`, `test:obs:cef-syslog`, `test:obs:cef-tcp-syslog`, `test:obs:fluent-bit`, `test:obs:filebeat`, `test:obs:monitoring`, `test:obs:otel`

**Orchestrator:** `test:obs` runs every task above except `audit-fixture`, a helper that generates the JSONL fixture. In CI the four `audit*` suites share one job.

### `test:obs:audit`

**Description:** Tamper-evident JSONL audit log + HTTP audit middleware capture. The SIEM compatibility checks are separate suites (`test:obs:audit-opensearch`, `test:obs:audit-splunk`, `test:obs:audit-postgres`) that `test:obs` runs next.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host9["Host"]
        KMS10["KMS server<br/>audit middleware"]
        TestAudit["test_audit_log.sh"]
    end

    subgraph Outputs["Audit Outputs"]
        JSONL["/tmp/kms-audit-*.jsonl<br/>hash chain"]
    end

    TestAudit --> KMS10
    KMS10 --> JSONL
    TestAudit --> JSONL
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as audit test script
    participant KMS as KMS with audit middleware
    participant JSONL as JSONL log file

    Test->>KMS: start KMS with audit logging
    Test->>KMS: perform KMIP operations
    KMS->>JSONL: append tamper-evident JSONL line
    KMS->>JSONL: hash chain link
    JSONL-->>Test: file exists, hash verified
```

---

### `test:obs:audit-postgres`

**Description:** PostgreSQL audit backend. Starts the `postgres-audit` Compose service, runs the `#[ignore]`-gated `audit` unit tests of `cosmian_kms_server_database`, `cosmian_kms_cli_actions` and `cosmian_kms_server`, then `test_audit_postgres_log.sh`: a real KMS server (fixtures `test_configs/server/test/audit_postgres.toml` and `audit_postgres_checkpoint.toml`) writes to PostgreSQL and `ckms audit verify` checks the result: chain, unknown instance, tampered row sealed and rolled to a new generation, and signed checkpoints (`--checkpoint-key` accepts the signing key's public key and rejects another one).

```mermaid
sequenceDiagram
    participant Test as test_audit_postgres_log.sh
    participant KMS as KMS server
    participant PG as PostgreSQL

    Test->>KMS: start (audit_postgres.toml), KMIP operations
    KMS->>PG: audit events
    Test->>PG: ckms audit verify: chain OK
    Test->>PG: tamper last row, restart KMS
    KMS->>PG: seal generation 0, reanchor into generation 1
    Test->>PG: ckms audit verify: generation 0 fails, 1 passes
    Test->>KMS: create EC signing key, restart (audit_postgres_checkpoint.toml)
    KMS->>PG: audit events and audit:checkpoint
    Test->>PG: ckms audit verify --checkpoint-key: signer OK, other key rejected
```

---

### `test:obs:audit-opensearch` / `test:obs:audit-splunk`

These take a pre-generated KMS JSONL audit file and verify full-field compatibility with the target SIEM backend.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host["Host / CI"]
        Task["test:obs:audit-opensearch<br/>test:obs:audit-splunk"]
        Fixture["test:obs:audit-fixture<br/>KMS + operations"]
        Validate["validate_audit_compat.py"]
    end

    subgraph Docker["Docker"]
        SIEM["OpenSearch or Splunk<br/>ephemeral container"]
    end

    Task --> |"JSONL file, generated if --file omitted"| Fixture
    Task --> |"start"| SIEM
    Task --> Validate
    Validate --> |"index, search all fields"| SIEM
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Script as audit-compat script
    participant Fixture as audit-compat-generate-fixture
    participant Docker as ephemeral container
    participant Python as validate_audit_compat.py

    Script->>Fixture: generate live JSONL if --file omitted
    Fixture->>Docker: run KMS + perform ops
    Docker-->>Fixture: JSONL file
    Fixture-->>Script: /tmp/kms-audit-*.jsonl
    Script->>Docker: docker compose --profile audit-opensearch|audit-splunk up -d --wait
    Docker-->>Script: healthy + ephemeral port
    Script->>Python: validate --backend opensearch|splunk
    Python->>Docker: index / search all fields
    Docker-->>Python: mappings + hits
    Python-->>Script: PASS all fields compatible
    Script->>Docker: docker compose down -v --remove-orphans
```

---

### CEF Tests (`test:obs:cef-format`, `test:obs:cef-syslog`, `test:obs:cef-tcp-syslog`)

**Description:** CEF v27 format validation and syslog transport (UDP and TCP/rsyslog).

#### Architecture Overview

```mermaid
graph TB
    subgraph Host10["Host"]
        KMS11["KMS server<br/>non-fips build"]
        CEFScript["CEF test script<br/>curl / rsyslog receiver"]
    end

    subgraph Receivers["Syslog Receivers"]
        UDP["UDP syslog<br/>:514"]
        TCP["TCP syslog<br/>rsyslog :5514"]
    end

    KMS11 --> |CEF v27| UDP
    KMS11 --> |CEF v27| TCP
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as CEF test script
    participant KMS as KMS non-fips
    participant Receiver as syslog receiver

    Test->>KMS: start KMS with CEF export
    Test->>Receiver: UDP listener or docker compose --profile siem-rsyslog up -d --wait
    Test->>KMS: trigger KMIP operations
    KMS->>Receiver: CEF v27 syslog messages
    Receiver-->>Test: captured lines
    Test->>Test: validate format, extensions, keys
```

---

### SIEM Tests (`test:obs:fluent-bit`, `test:obs:filebeat`)

**Description:** Fluent Bit JSONL file-tailing and Filebeat → Elasticsearch forwarding.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host11["Host"]
        KMS12["KMS server<br/>non-fips build"]
        FluentBit["Fluent Bit<br/>Docker"]
        Filebeat["Filebeat<br/>Docker"]
    end

    subgraph Search["Search Backend"]
        ES["Elasticsearch<br/>:9200"]
    end

    KMS12 --> |JSONL audit log| FluentBit
    KMS12 --> |JSONL audit log| Filebeat
    FluentBit --> |parsed events| ES
    Filebeat --> |parsed events| ES
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as SIEM test script
    participant KMS as KMS non-fips
    participant Agent as Fluent Bit / Filebeat
    participant ES as Elasticsearch

    Test->>ES: ensure elasticsearch running
    Test->>KMS: start KMS with JSONL audit
    Test->>Agent: start Docker agent
    Test->>KMS: trigger KMIP operations
    KMS->>Agent: write JSONL lines
    Agent->>ES: POST parsed documents
    ES-->>Test: index contains expected events
```

---

### `test:obs:monitoring`

**Description:** Monitoring stack — OTel collector → VictoriaMetrics → Grafana.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host12["Host"]
        KMS13["KMS server<br/>OTLP exporter"]
    end

    subgraph Monitoring["Monitoring Stack"]
        OTel["OTel Collector<br/>contrib"]
        VM["VictoriaMetrics"]
        Grafana["Grafana<br/>:3000"]
    end

    KMS13 --> |OTLP/gRPC| OTel
    OTel --> |remote_write| VM
    Grafana --> |query| VM
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as monitoring test script
    participant KMS as KMS with OTLP
    participant OTel as OTel Collector
    participant VM as VictoriaMetrics
    participant Grafana as Grafana

    Test->>OTel: docker compose --profile monitoring-test up -d --wait
    Note over OTel,Grafana: isolated project, ephemeral ports, VM + Grafana healthchecks
    Test->>KMS: start KMS with otlp URL
    KMS->>OTel: push metrics OTLP/gRPC
    OTel->>VM: remote_write via service DNS
    Test->>VM: query kms_server_uptime_seconds_total
    VM-->>Test: non-zero value
    Test->>Grafana: GET /api/health
    Grafana-->>Test: HTTP 200
    Test->>OTel: docker compose down -v --remove-orphans
```

---

### `test:obs:alert-rules`

**Description:** Checks and unit-tests the alert rules of the multi-region monitoring profiles ([`monitoring/alert-rules.yml`](../../../monitoring/alert-rules.yml)) with `promtool`, run from the Prometheus image of the root `docker-compose.yml` (service `prometheus` of the `images` profile, read by `compose_image`). It does not start the stack: [`monitoring/alert-rules.test.yml`](../../../monitoring/alert-rules.test.yml) feeds synthetic series to every rule and asserts, at fixed evaluation times, which alerts fire with which labels and annotations. A rule that never fires, fires too early or too late, or reports on the wrong series fails the leaf.

**Prerequisites:** Docker with a running daemon; the leaf is skipped (exit 77) otherwise outside CI. `--variant` and `--link` are accepted for the group runner and unused.

#### Architecture Overview

```mermaid
graph TB
    subgraph Repo["Repository"]
        Rules["monitoring/alert-rules.yml"]
        Tests["monitoring/alert-rules.test.yml<br/>synthetic series and expected alerts"]
        Catalog["docker-compose.yml<br/>service prometheus, profile images"]
    end

    Leaf["test:obs:alert-rules"]

    subgraph Container["Prometheus image, read-only mount of monitoring/"]
        Promtool["promtool check rules<br/>promtool test rules"]
    end

    Leaf --> |compose_image prometheus| Catalog
    Leaf --> |docker run| Promtool
    Promtool --> |reads| Rules
    Promtool --> |reads| Tests
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Leaf as alert-rules leaf
    participant Compose as root docker-compose.yml
    participant Docker as Docker
    participant Tool as promtool

    Leaf->>Compose: compose_image prometheus
    Compose-->>Leaf: image reference pinned by digest
    Leaf->>Docker: docker run promtool check rules alert-rules.yml
    Docker->>Tool: parse the rules
    Tool-->>Leaf: rules found, syntax valid
    Leaf->>Docker: docker run promtool test rules alert-rules.test.yml
    Docker->>Tool: evaluate the rules on the synthetic series
    Tool-->>Leaf: alerts match the expected ones at each evaluation time
```

---

### `test:obs:otel`

**Description:** OTLP/OpenTelemetry export integration test. Validates KMS metrics export to an OTel collector: the series asserted include the active key and object counts, the HTTP, database and cache counters, and the leader gauges `kms.cluster.is_leader` and `kms.region.is_leader` (both 1 on the single node of the test).

#### Architecture Overview

```mermaid
graph TB
    subgraph Host13["Host"]
        KMS14["KMS server<br/>cargo run"]
        Collector["OTel Collector<br/>Docker"]
    end

    KMS14 --> |OTLP/gRPC :4317| Collector
    Collector --> |:8889 /metrics| Prometheus_Scrape
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as otel test script
    participant KMS as KMS cargo run
    participant Collector as OTel Collector
    participant Jaeger as Jaeger

    Test->>Collector: docker compose up -d otel-collector jaeger
    Collector->>Jaeger: traces
    Test->>KMS: write config with otlp endpoint
    Test->>KMS: cargo run KMS
    KMS->>Collector: OTLP metrics export
    Collector-->>Test: /metrics endpoint responds
    Test->>Test: scrape, assert expected series
```

---

## 9. Database TDE Integrations

**Tasks:** `test:interop:ase`, `test:interop:db2`, `test:interop:edb-tde`, `test:interop:percona-pg-tde`, `test:interop:scylladb`, `test:pkg:docker-oracle`, `test:interop:iris`, `test:interop:mongodb`, `test:interop:nfs-ganesha`

| Task | Database | Protocol | FIPS? | Requirement |
|------|----------|----------|-------|-------------|
| `ase` | SAP ASE | KMIP | no | Docker (builds the `cosmian-ase-kmip` image on the fly) |
| `db2` | IBM Db2 LUW | KMIP | no | Docker |
| `edb-tde` | EDB Postgres | KMIP | no | Docker + EDB_SUBSCRIPTION_TOKEN |
| `scylladb` | ScyllaDB (table + commitlog encryption at rest) | KMIP | yes | Docker, image `scylladb` of `docker-compose.yml` (no licence key); KMS fixture `test_configs/server/auth/cert.toml` |
| `percona-pg-tde` | Percona PostgreSQL 17 (`pg_tde`) | KMIP | yes | Docker, image `percona-pg-tde` of `docker-compose.yml`; KMS fixture `test_configs/server/auth/cert.toml` |
| `docker-oracle` | Oracle | TDE | no | Docker, non-fips amd64 only; `DOCKER_IMAGE_NAME`, `ORACLE_KMS_DEMO_USER_PASS`, `COSMIAN_HSM_PIN` |
| `iris` | InterSystems IRIS | mTLS | no | Docker |
| `mongodb` | MongoDB Community (CSFLE explicit encryption, `pymongo[encryption]`) | KMIP / mTLS | no | Docker + Python 3.12; hash-pinned `requirements-mongodb-csfle.txt`; image `mongodb` of `docker-compose.yml` |
| `nfs-ganesha` | NFS-Ganesha `kmip_fscrypt` on CephFS (key Get, fscrypt policy enforcement) | KMIP / mTLS | no | Docker (builds the `cosmian-kms-nfs-ganesha-test` image on the fly: Ganesha V15.13 + Ceph 21) |

### Architecture Overview

```mermaid
graph TB
    subgraph Host14["Host"]
        Nix5["Nix shell<br/>FIPS OpenSSL"]
        KMS15["Cosmian KMS<br/>local build"]
        TestScripts2["test_*_tde.sh"]
    end

    subgraph DBContainers["Database Containers"]
        ASE["SAP ASE<br/>Docker"]
        DB2["IBM Db2<br/>Docker"]
        EDB["EDB Postgres<br/>Docker"]
        Scylla["ScyllaDB<br/>Docker"]
        PgTde["Percona pg_tde<br/>Docker"]
        Oracle["Oracle<br/>Docker"]
        IRIS["InterSystems IRIS<br/>Docker"]
        Mongo["MongoDB Community<br/>Docker"]
        Ganesha["NFS-Ganesha + Ceph<br/>Docker"]
    end

    Nix5 --> KMS15
    TestScripts2 --> KMS15
    TestScripts2 --> ASE
    TestScripts2 --> DB2
    TestScripts2 --> EDB
    TestScripts2 --> Scylla
    TestScripts2 --> PgTde
    TestScripts2 --> Oracle
    TestScripts2 --> IRIS
    TestScripts2 --> Mongo
    TestScripts2 --> Ganesha
    KMS15 <--> |KMIP / mTLS| ASE
    KMS15 <--> |KMIP| DB2
    KMS15 <--> |KMIP| EDB
    KMS15 <--> |KMIP / mTLS| Scylla
    KMS15 <--> |KMIP / mTLS| PgTde
    KMS15 <--> |TDE| Oracle
    KMS15 <--> |mTLS| IRIS
    KMS15 <--> |KMIP / mTLS| Mongo
    KMS15 <--> |KMIP / mTLS| Ganesha
```

### Sequence Diagram (generic TDE pattern)

```mermaid
sequenceDiagram
    participant Test as TDE test script
    participant Nix as Nix shell
    participant KMS as Cosmian KMS
    participant DB as Database Container

    Test->>Nix: ensure_nix_shell
    Test->>KMS: build + start on free port
    Test->>DB: docker run database
    DB-->>Test: DB ready
    Test->>KMS: provision KEK via ckms / KMIP
    KMS-->>Test: key UID
    Test->>DB: configure TDE with KMS URL + key UID
    DB->>KMS: KMIP: Create / Get / Encrypt / Decrypt
    KMS-->>DB: key material / encrypted page keys
    Test->>DB: create encrypted tablespace
    DB-->>Test: success
    Test->>DB: verify data readable with TDE key
    DB-->>Test: plaintext confirmed
```

### `test:interop:scylladb`

[Task](interop/scylladb): accepts `--variant fips|non-fips` (default `fips`) and `--link static|dynamic`. It builds the KMS with the `insecure` feature (the `test_configs/server/auth/cert.toml` fixture sets `google_cse_disable_tokens_validation`), starts it on two free ports (HTTPS and KMIP socket, mTLS), then starts the `scylladb` image of `docker-compose.yml` (`scylladb/scylla`) with `kmserver.acme.com` mapped to the Docker host. It first writes a secret with no encryption configured and asserts the greps see it in the commitlog and the SSTables (control). It then configures the KMS as `kmip_hosts` entry and as `system_info_encryption` key provider, restarts, creates a table `WITH scylla_encryption_options` using the `KmipKeyProviderFactory` plus an unencrypted control table, and asserts: a key was created in the KMS (`Create`), the secret is absent from the commitlog and from the SSTables of the encrypted table but present in those of the control table, the encrypted table is readable after a restart that fetches the key again (`Get`, `GetAttributes`), and the node refuses to start (`Startup failed ... Connection refused`) once the KMS is stopped.

```mermaid
sequenceDiagram
    participant Task as scylladb task
    participant KMS as Cosmian KMS
    participant DB as ScyllaDB

    Task->>KMS: build with insecure feature and start with mTLS fixture
    Task->>DB: docker run, write control secret
    DB-->>Task: secret visible in commitlog and SSTable
    Task->>DB: add kmip_hosts and system_info_encryption, restart
    DB->>KMS: KMIP Locate, Create, Activate
    Task->>DB: create encrypted table, insert secret
    DB-->>Task: no secret in commitlog or encrypted SSTable
    Task->>DB: restart and read
    DB->>KMS: KMIP Locate, Get, GetAttributes
    DB-->>Task: encrypted table readable
    Task->>KMS: stop
    Task->>DB: restart and read
    DB-->>Task: key unreachable, table not served
    Task->>DB: remove container
```

### `test:interop:percona-pg-tde`

[Task](interop/percona-pg-tde): accepts `--variant fips|non-fips` (default `fips`) and `--link static|dynamic`. It builds the KMS with the `insecure` feature (the `test_configs/server/auth/cert.toml` fixture sets `google_cse_disable_tokens_validation`), starts it on two free ports (HTTPS and KMIP socket, mTLS), then starts the `percona-pg-tde` image of `docker-compose.yml` (`percona/percona-distribution-postgresql:17`) with `kmserver.acme.com` mapped to the Docker host. Inside the container it runs `initdb`, registers the KMS as a `pg_tde` KMIP key provider, creates a principal key and asserts: the principal key reached the KMS (`Register`), `tde_heap` is encrypted on disk while a control `heap` table is not, the table is readable after a restart that re-fetches the key (`Get` + `GetAttributes`), and the table is unreadable once the KMS is stopped. The exit trap stops the KMS and removes the container. The captured `pg_tde` 2.2 requests are replayed by the Rust test `test_postgres_pg_tde_2_2` (`crate/server/src/tests/ttlv_tests/integrations/postgres.rs`).

```mermaid
sequenceDiagram
    participant Task as percona-pg-tde task
    participant KMS as Cosmian KMS
    participant PG as PostgreSQL 17 with pg_tde

    Task->>KMS: build with insecure feature and start with mTLS fixture
    Task->>PG: docker run, initdb, start
    Task->>PG: add KMIP key provider, create principal key
    PG->>KMS: KMIP Locate, Register
    Task->>PG: create tde_heap and control heap tables
    PG-->>Task: tde file has no plaintext, control file has it
    Task->>PG: restart
    PG->>KMS: KMIP Locate, Get, GetAttributes
    PG-->>Task: encrypted table readable
    Task->>KMS: stop
    Task->>PG: restart and read
    PG-->>Task: key unreachable, table not served
    Task->>PG: remove container
```

---

## 10. Client & Protocol Integrations

**Tasks:** `test:interop:jose`, `test:interop:kmip-go`, `test:pkcs11:haproxy`, `test:pkcs11:kerberos-pkinit`, `test:pkcs11:luks`, `test:pkcs11:nginx`, `test:pkcs11:openssh`, `test:pkcs11:pam-pkcs11`, `test:interop:pykmip`, `test:interop:python-client`, `test:pkcs11:release-signing`, `test:pkcs11:strongswan`, `test:pkcs11:stunnel`, `test:pkcs11:veracrypt`, `test:interop:kmipkit`, `test:pkcs11:library`, `test:pkcs11:support`, `test:pkcs11:panic`, `test:pkcs11:gnupg`, `test:pkcs11:tool`, `test:pkcs11:conformance`

| Task | Client / Protocol | FIPS? | Notes |
|------|-------------------|-------|-------|
| `jose` | JOSE REST API + jwcrypto | no | Nix shell, KMS server |
| `kmip-go` | ovh/kmip-go (KMIP 1.0–1.4) | no | Go toolchain, binary TTLV |
| `haproxy` | HAProxy TLS, key held by the KMS via pkcs11-provider ([`test_haproxy.sh`](../../scripts/test/pkcs11/test_haproxy.sh)) | no | WITH_HAPROXY=1 (haproxy, curl, pkcs11-provider); shared helper `.mise/lib/pkcs11_tls.sh` |
| `luks` | LUKS disk encryption PKCS#11 | no | WITH_LUKS=1, HSM |
| `nginx` | nginx TLS, key held by the KMS via pkcs11-provider ([`test_nginx.sh`](../../scripts/test/pkcs11/test_nginx.sh)) | no | WITH_NGINX=1 (nginx, curl, pkcs11-provider); shared helper `.mise/lib/pkcs11_tls.sh` |
| `openssh` | OpenSSH PKCS#11 | no | WITH_OPENSSH=1, HSM |
| `kerberos-pkinit` | Kerberos TGT with PKINIT (MIT KDC + `kinit`), user certificate and key held by the KMS ([`test_kerberos_pkinit.sh`](../../scripts/test/pkcs11/test_kerberos_pkinit.sh)) | no | Docker (Linux container with `krb5-kdc`, `krb5-pkinit`, `krb5-user`, Rust toolchain; built from [`kerberos_pkinit/Dockerfile`](../../scripts/test/pkcs11/kerberos_pkinit/Dockerfile)); shared helper `.mise/lib/pkcs11_tls.sh` |
| `pam-pkcs11` | PAM smart-card login (`pam_pkcs11` + `pamtester`), certificates and keys held by the KMS ([`test_pam_pkcs11.sh`](../../scripts/test/pkcs11/test_pam_pkcs11.sh)) | no | Docker (Linux container with `libpam-pkcs11`, `pamtester`, `libfaketime`, `gdb`, Rust toolchain; built from [`pam_pkcs11/Dockerfile`](../../scripts/test/pkcs11/pam_pkcs11/Dockerfile)); shared helper `.mise/lib/pkcs11_tls.sh` |
| `pykmip` | PyKMIP + Synology DSM | no | WITH_PYTHON=1 |
| `python-client` | `cosmian-kms` Python wheel (PyO3, maturin) + pytest ([`test_python_client.sh`](../../scripts/test/interop/test_python_client.sh)) | yes | WITH_PYTHON=1, hash-locked `requirements-python-client.txt`; pip and pytest run without the Nix OpenSSL environment, only the KMS server keeps it; tests of non-FIPS algorithms are skipped against a FIPS server |
| `release-signing` | git commits and tags (GnuPG and SSH), apt repository and RPM signed with keys held by the KMS via `gnupg-pkcs11-scd` and `ssh-agent` ([`test_release_signing.sh`](../../scripts/test/pkcs11/test_release_signing.sh)) | no | Docker (Linux container with `gnupg`, `gnupg-pkcs11-scd`, `git`, `openssh-client`, `apt-utils`, `rpm`, Rust toolchain; built from [`release_signing/Dockerfile`](../../scripts/test/pkcs11/release_signing/Dockerfile)); shared helper `.mise/lib/pkcs11_tls.sh` |
| `strongswan` | strongSwan IKEv2 SA between two peers in network namespaces, keys held by the KMS via the `pkcs11` plugin ([`test_strongswan.sh`](../../scripts/test/pkcs11/test_strongswan.sh)) | no | Docker (Linux container with strongSwan, `iproute2`, `socat`, Rust toolchain; built from [`strongswan/Dockerfile`](../../scripts/test/pkcs11/strongswan/Dockerfile)); shared helper `.mise/lib/pkcs11_tls.sh` |
| `stunnel` | stunnel TLS, key held by the KMS via pkcs11-provider ([`test_stunnel.sh`](../../scripts/test/pkcs11/test_stunnel.sh)) | no | WITH_STUNNEL=1 (stunnel, curl, pkcs11-provider); shared helper `.mise/lib/pkcs11_tls.sh` |
| `veracrypt` | VeraCrypt PKCS#11 | no | `veracrypt` binary on PATH |

### Architecture Overview

```mermaid
graph TB
    subgraph Host15["Host"]
        KMS16["Cosmian KMS<br/>local build"]
        Nix6["Nix shell<br/>FIPS OpenSSL + PKCS#11"]
    end

    subgraph Clients["External Clients"]
        JOSE["jwcrypto / Python<br/>JOSE REST API"]
        KMIPGO["ovh/kmip-go<br/>binary TTLV"]
        LUKS2["cryptsetup<br/>LUKS format"]
        OpenSSH["ssh-keygen<br/>ssh-agent"]
        Nginx["nginx<br/>pkcs11-provider"]
        Stunnel["stunnel<br/>pkcs11-provider"]
        HAProxy["HAProxy<br/>pkcs11-provider"]
        PyKMIP["PyKMIP client<br/>Synology DSM"]
        VeraCrypt["VeraCrypt<br/>volume mount"]
    end

    Nix6 --> KMS16
    KMS16 <--> |HTTPS JOSE| JOSE
    KMS16 <--> |TCP 5696 KMIP| KMIPGO
    KMS16 <--> |PKCS#11| LUKS2
    KMS16 <--> |PKCS#11| OpenSSH
    KMS16 <--> |PKCS#11| Nginx
    KMS16 <--> |PKCS#11| Stunnel
    KMS16 <--> |PKCS#11| HAProxy
    KMS16 <--> |KMIP JSON| PyKMIP
    KMS16 <--> |PKCS#11| VeraCrypt
```

`test:interop:jose` posts its KMIP `Get` requests and extracts key material through `.mise/scripts/lib/kmip_json.py` (`post`, `find`), the shared KMIP JSON-TTLV helper.

### Sequence Diagram (JOSE example; others analogous)

```mermaid
sequenceDiagram
    participant Test as jose test script
    participant Nix as Nix shell
    participant KMS as KMS server
    participant JOSE as jwcrypto client

    Test->>Nix: ensure_nix_shell
    Test->>KMS: build + start
    Test->>JOSE: generate RSA / EC keypair
    JOSE->>KMS: JOSE REST create JWK
    KMS-->>JOSE: key handle
    JOSE->>KMS: sign / verify / encrypt / decrypt
    KMS-->>JOSE: JOSE response
    Test->>JOSE: assert jwcrypto interop
```

### `test:pkcs11:nginx`

[`test_nginx.sh`](../../scripts/test/pkcs11/test_nginx.sh) starts a plain-HTTP KMS from the `test_data` fixtures `server/auth/none.toml` and `client/default.toml` (only the port, host and `sqlite_path` / `server_url` values change), creates an RSA-2048 key pair and an EC P-256 key pair, each with a self-signed `localhost` certificate, with `ckms`, and starts nginx with one TLS port per key: the certificate file and, as `ssl_certificate_key`, a PEM file that holds only a `pkcs11:` URI. The OpenSSL configuration that loads `pkcs11-provider` is passed to the nginx process only. The test asserts that the key directory holds no `PRIVATE KEY`; that `pkcs11_tls_check_handshake` (`curl --cacert` gets nginx's response, `openssl s_client` reports the negotiated version and server signature type, the KMS log shows at least one new KMIP `Sign`) passes on the RSA port for TLS 1.2 (`openssl s_client` restricted to `RSA+SHA256`: RSA PKCS#1 v1.5) and for TLS 1.3 (RSA-PSS through `CKM_SHA256_RSA_PKCS_PSS`, #1584); that it passes on the EC port for TLS 1.2 and TLS 1.3 (`openssl s_client` restricted to `ECDSA+SHA256`; `pkcs11-provider` loads the key from the `CKA_EC_POINT` of the private key and signs with `CKM_ECDSA_SHA256`, #1833); that the `pkcs11-provider` log then holds no `Enable fallback for mechanism` line (the fallback fails with `Failure in sigver fallback` for RSA-PSS and makes nginx abort the ECDSA handshake); and that, once the KMS is stopped, new TLS 1.2 and TLS 1.3 handshakes fail on both ports (`pkcs11_tls_check_handshakes_fail`). nginx runs with `master_process off`: see the constraints in the script header. The helper functions live in [`.mise/lib/pkcs11_tls.sh`](../../lib/pkcs11_tls.sh) and are shared by the other PKCS#11 TLS tests.

```mermaid
sequenceDiagram
    participant Test as test_nginx.sh
    participant KMS as KMS server
    participant Nginx as nginx
    participant Prov as pkcs11-provider<br/>libcosmian_pkcs11
    participant Curl as curl

    Test->>KMS: build + start from fixtures
    Test->>KMS: create RSA-2048 and EC P-256<br/>key pairs + certificates
    Test->>Nginx: start, one port per key:<br/>certificate file + pkcs11 URI key file
    Nginx->>Prov: load keys by URI
    Prov->>KMS: locate key attributes<br/>(CKA_EC_POINT of the EC key)
    loop RSA port: TLS 1.2, then TLS 1.3
        Curl->>Nginx: handshake (curl, then openssl s_client,<br/>RSA+SHA256 only in TLS 1.2)
        Nginx->>Prov: sign ServerKeyExchange<br/>or CertificateVerify
        Prov->>KMS: KMIP Sign (PKCS#35;1 v1.5<br/>or RSA-PSS over the message)
        KMS-->>Prov: signature
        Prov-->>Nginx: signature
        Nginx-->>Curl: handshake done + HTTP 200
        Test->>Test: assert version, signature type<br/>and Sign logged by the KMS
    end
    loop EC port: TLS 1.2, then TLS 1.3
        Curl->>Nginx: handshake (curl, then openssl s_client,<br/>ECDSA+SHA256 only)
        Nginx->>Prov: sign ServerKeyExchange<br/>or CertificateVerify
        Prov->>KMS: KMIP Sign (ECDSA-SHA256<br/>over the message)
        KMS-->>Prov: signature
        Prov-->>Nginx: signature
        Nginx-->>Curl: handshake done + HTTP 200
        Test->>Test: assert ecdsa_secp256r1_sha256<br/>and Sign logged by the KMS
    end
    Test->>Test: assert no pkcs11-provider<br/>sign fallback
    Test->>KMS: stop
    Test->>Curl: new TLS 1.2 and 1.3 handshakes<br/>must fail on both ports
```

### `test:pkcs11:stunnel`

[`test_stunnel.sh`](../../scripts/test/pkcs11/test_stunnel.sh) follows the same steps as `test:pkcs11:nginx` with stunnel in front of a local Python HTTP backend: the `key` of the stunnel service is a PEM file that holds only a `pkcs11:` URI, `pkcs11_tls_check_handshake` passes for TLS 1.2 (`openssl s_client` restricted to `RSA+SHA256`: RSA PKCS#1 v1.5) and for TLS 1.3 (RSA-PSS, #1584) (`curl --cacert` reads the backend's response, `openssl s_client` reports the version and server signature type, the KMS log shows at least one new KMIP `Sign`), and new TLS 1.2 and TLS 1.3 handshakes fail once the KMS is stopped while stunnel keeps running (the module must not overflow the 64 KiB stack of stunnel's connection threads). The script refuses a fork-model stunnel build (`stunnel -version` must report `Threading:PTHREAD`) because `libcosmian_pkcs11` does not survive `fork()`. The service sets `sslVersionMin = TLSv1.2` and no signature-algorithm restriction: the client picks the version and the signature algorithms. The helpers in [`.mise/lib/pkcs11_tls.sh`](../../lib/pkcs11_tls.sh) are shared with the nginx and HAProxy tests.

```mermaid
sequenceDiagram
    participant Test as test_stunnel.sh
    participant KMS as KMS server
    participant Stunnel as stunnel (threads)
    participant Prov as pkcs11-provider<br/>libcosmian_pkcs11
    participant Curl as curl
    participant Back as HTTP backend

    Test->>KMS: build + start from fixtures
    Test->>KMS: create RSA-2048 key pair + certificate
    Test->>Back: start python http.server
    Test->>Stunnel: start with certificate file + pkcs11 URI key file
    Stunnel->>Prov: load key by URI
    loop TLS 1.2, then TLS 1.3
        Curl->>Stunnel: handshake (curl, then openssl s_client,<br/>RSA+SHA256 only in TLS 1.2)
        Stunnel->>Prov: sign ServerKeyExchange<br/>or CertificateVerify
        Prov->>KMS: KMIP Sign
        KMS-->>Prov: signature
        Prov-->>Stunnel: signature
        Stunnel->>Back: plain HTTP request
        Back-->>Curl: HTTP 200 via stunnel
        Test->>Test: assert version, signature type<br/>and Sign logged by the KMS
    end
    Test->>KMS: stop
    Test->>Curl: new TLS 1.2 and 1.3<br/>handshakes must fail
    Test->>Stunnel: must still be running
```

### `test:pkcs11:haproxy`

[`test_haproxy.sh`](../../scripts/test/pkcs11/test_haproxy.sh) follows the same steps as `test:pkcs11:stunnel` with HAProxy in front of a local Python HTTP backend: the `crt` file of the HAProxy `bind` line is the certificate followed by a PEM block that holds only a `pkcs11:` URI, `pkcs11_tls_check_handshake` passes for TLS 1.2 (`openssl s_client` restricted to `RSA+SHA256`: RSA PKCS#1 v1.5) and for TLS 1.3 (RSA-PSS, #1584) (`curl --cacert` reads the backend's response, `openssl s_client` reports the version and server signature type, the KMS log shows at least one new KMIP `Sign`), and new TLS 1.2 and TLS 1.3 handshakes fail once the KMS is stopped. HAProxy is started in the foreground without `-W` and `-D` and the script checks that it has no child process, because `libcosmian_pkcs11` does not survive `fork()` (#1583). The `bind` line sets `ssl-min-ver TLSv1.2` and no signature-algorithm restriction.

```mermaid
sequenceDiagram
    participant Test as test_haproxy.sh
    participant KMS as KMS server
    participant HAProxy as HAProxy (one process, threads)
    participant Prov as pkcs11-provider<br/>libcosmian_pkcs11
    participant Curl as curl
    participant Back as HTTP backend

    Test->>KMS: build + start from fixtures
    Test->>KMS: create RSA-2048 key pair + certificate
    Test->>Back: start python http.server
    Test->>HAProxy: start in foreground (no -W, no -D) with crt file = certificate + pkcs11 URI block
    HAProxy->>Prov: load key by URI
    Test->>Test: assert HAProxy has no child process
    loop TLS 1.2, then TLS 1.3
        Curl->>HAProxy: handshake (curl, then openssl s_client,<br/>RSA+SHA256 only in TLS 1.2)
        HAProxy->>Prov: sign ServerKeyExchange<br/>or CertificateVerify
        Prov->>KMS: KMIP Sign
        KMS-->>Prov: signature
        Prov-->>HAProxy: signature
        HAProxy->>Back: plain HTTP request
        Back-->>Curl: HTTP 200 via HAProxy
        Test->>Test: assert version, signature type<br/>and Sign logged by the KMS
    end
    Test->>KMS: stop
    Test->>Curl: new TLS 1.2 and 1.3<br/>handshakes must fail
```

### `test:pkcs11:strongswan`

[`test_strongswan.sh`](../../scripts/test/pkcs11/test_strongswan.sh) proves that two strongSwan peers establish an IKEv2 SA authenticated with certificates whose private keys exist only in the KMS. The KMS runs on the host; strongSwan runs in a privileged Linux container (network namespaces are Linux-only) built from [`strongswan/Dockerfile`](../../scripts/test/pkcs11/strongswan/Dockerfile), which also compiles `libcosmian_pkcs11.so` for Linux ([`build_pkcs11_lib.sh`](../../scripts/test/pkcs11/strongswan/build_pkcs11_lib.sh), cached in the `kms-strongswan-cache` volume). [`strongswan_peers.sh`](../../scripts/test/pkcs11/strongswan/strongswan_peers.sh) builds a bridge, two namespaces (`left` 10.99.0.2, `right` 10.99.0.3), a `socat` relay from the bridge address to the host KMS, and one `charon-systemd` per namespace with the `pkcs11` plugin and a `token` secret. The test asserts that no `PRIVATE KEY` is on disk, that no charon has a child process (#1583), that the left peer reaches ESTABLISHED/INSTALLED with `RSA_EMSA_PKCS1_SHA2_256`, that the KMS log shows new `Sign` operations, that pings cross the ESP tunnel, and that no new IKE SA can be established once the KMS is stopped. The leaf is skipped when no Docker daemon is reachable (a failure in CI).

```mermaid
sequenceDiagram
    participant Test as test_strongswan.sh
    participant KMS as KMS server (host)
    participant Ctr as Linux container
    participant L as charon left (netns)
    participant R as charon right (netns)

    Test->>KMS: build + start from fixtures
    Test->>KMS: create two RSA-2048 key pairs + certificates
    Test->>Ctr: build libcosmian_pkcs11.so, start container
    Ctr->>Ctr: bridge, two namespaces, socat relay to the KMS
    Ctr->>L: start charon-systemd, load token secret
    Ctr->>R: start charon-systemd, load token secret
    Test->>L: swanctl --initiate
    L->>R: IKE_SA_INIT
    L->>KMS: KMIP Sign (IKE_AUTH)
    L->>R: IKE_AUTH
    R->>KMS: KMIP Sign (IKE_AUTH)
    R-->>L: IKE_AUTH, CHILD_SA installed
    Test->>Test: assert Sign logged, ping crosses ESP
    Test->>KMS: stop
    Test->>L: new initiate must fail
```

### `test:pkcs11:pam-pkcs11`

[`test_pam_pkcs11.sh`](../../scripts/test/pkcs11/test_pam_pkcs11.sh) proves that a PAM smart-card login works when the certificate and the private key are held by the KMS. The KMS runs on the host; `pamtester`, `pam_pkcs11` and `libcosmian_pkcs11.so` (built for Linux by the strongSwan [`build_pkcs11_lib.sh`](../../scripts/test/pkcs11/strongswan/build_pkcs11_lib.sh), cached in the shared `kms-strongswan-cache` volume) run in a Linux container built from [`pam_pkcs11/Dockerfile`](../../scripts/test/pkcs11/pam_pkcs11/Dockerfile). [`pam_pkcs11_run.sh`](../../scripts/test/pkcs11/pam_pkcs11/pam_pkcs11_run.sh) writes a PAM service whose only module is `pam_pkcs11` (chain verified against a trust directory, `subject` mapper, signature of a random challenge). The test asserts a login that succeeds with a KMIP `Sign` in the KMS log, then refusals for: a login without certificate, an unmapped certificate, an untrusted certificate, an expired certificate (`faketime`), a revoked certificate, a revoked private key and a stopped KMS. `pamtester` runs under `gdb`, so a crash prints a backtrace. With the KMS stopped, `libcosmian_pkcs11` must log a `C_FindObjectsInit` error, then `pam_pkcs11` either refuses or dereferences its NULL certificate list (a `pam_pkcs11` bug, #1786); the test accepts only that crash, identified by its `pam_sm_authenticate` frame in `pam_pkcs11.so`.

```mermaid
sequenceDiagram
    participant Test as test_pam_pkcs11.sh
    participant KMS as KMS server (host)
    participant Ctr as Linux container
    participant PAM as pamtester + pam_pkcs11

    Test->>KMS: build + start from fixtures
    Test->>KMS: create RSA-2048 key pairs + certificates
    Test->>Ctr: build libcosmian_pkcs11.so, configure PAM
    Test->>PAM: authenticate alice
    PAM->>KMS: list certificates, KMIP Sign (challenge)
    PAM-->>Test: success, Sign logged
    Test->>PAM: unmapped, untrusted, expired, revoked logins
    PAM-->>Test: refused
    Test->>KMS: stop
    Test->>PAM: authenticate alice
    PAM-->>Test: refused (or known pam_pkcs11 crash)
```

### `test:pkcs11:kerberos-pkinit`

[`test_kerberos_pkinit.sh`](../../scripts/test/pkcs11/test_kerberos_pkinit.sh) proves that a Kerberos user obtains a TGT with a certificate and a private key held by the KMS. The KMS runs on the host; the MIT KDC, `kinit` and `libcosmian_pkcs11.so` (built for Linux by the strongSwan [`build_pkcs11_lib.sh`](../../scripts/test/pkcs11/strongswan/build_pkcs11_lib.sh), cached in the shared `kms-strongswan-cache` volume) run in a Linux container built from [`kerberos_pkinit/Dockerfile`](../../scripts/test/pkcs11/kerberos_pkinit/Dockerfile). [`kerberos_run.sh`](../../scripts/test/pkcs11/kerberos_pkinit/kerberos_run.sh) creates a realm whose users have a random key nobody knows (PKINIT is the only way to a ticket), the KDC certificate signed by a test CA, the `pkinit_anchors` of the KDC and of the client, and the `pkinit_cert_match` subject rule (`dbmatch` certauth module) of each principal. `kinit -X X509_user_identity=PKCS11:module_name=<libcosmian_pkcs11.so>` must get a `krbtgt` ticket and the KMS log must show a KMIP `Sign`. The test then checks that `kinit` is refused for a principal without certificate in the KMS, a certificate not mapped to the principal, a mapped certificate that the KDC does not trust (KDC log `preauth (pkinit) verify failure`), another user's certificate, a revoked certificate, a revoked private key and a stopped KMS. The KDC's own key and the master key stash are plain files: the KMS does not hold them.

```mermaid
sequenceDiagram
    participant Test as test_kerberos_pkinit.sh
    participant KMS as KMS server (host)
    participant Ctr as Linux container
    participant K as kinit + PKINIT plugin
    participant KDC as krb5kdc

    Test->>KMS: build + start from fixtures
    Test->>KMS: create RSA-2048 key pairs + certificates
    Test->>Ctr: build libcosmian_pkcs11.so, create realm, start KDC
    Test->>K: kinit alice
    K->>KMS: list certificates, KMIP Sign (AS-REQ)
    K->>KDC: AS-REQ with PA-PK-AS-REQ
    KDC-->>K: TGT
    K-->>Test: success, Sign logged
    Test->>K: unmapped, untrusted, foreign, revoked logins
    K-->>Test: refused
    Test->>KMS: stop
    Test->>K: kinit alice
    K-->>Test: refused
```

### `test:pkcs11:release-signing`

[`test_release_signing.sh`](../../scripts/test/pkcs11/test_release_signing.sh) proves that git commits and tags, an apt repository and an RPM are signed by keys that stay in the KMS and verify with public material only. The KMS runs on the host; `gpg-agent` with `gnupg-pkcs11-scd`, `ssh-agent`, `git`, `apt`, `rpm` and `libcosmian_pkcs11.so` (built for Linux by the strongSwan [`build_pkcs11_lib.sh`](../../scripts/test/pkcs11/strongswan/build_pkcs11_lib.sh), cached in the shared `kms-strongswan-cache` volume) run in a Linux container built from [`release_signing/Dockerfile`](../../scripts/test/pkcs11/release_signing/Dockerfile). [`release_signing_run.sh`](../../scripts/test/pkcs11/release_signing/release_signing_run.sh) builds one OpenPGP identity over each KMS certificate (checking that the keys on disk are `shadowed-private-key` stubs), loads two KMS SSH keys into `ssh-agent`, signs, and verifies in public-key-only keyrings. The host script checks that every signing step produces a KMIP `Sign` in the KMS log, and that these are refused: a tampered commit, tag, `InRelease` and RPM payload, verification with another key, signing with a private key revoked in the KMS, and signing with the KMS stopped.

```mermaid
sequenceDiagram
    participant Test as test_release_signing.sh
    participant KMS as KMS server (host)
    participant Ctr as Linux container
    participant S as gpg-agent / ssh-agent

    Test->>KMS: build + start from fixtures
    Test->>KMS: create RSA keys + certificates, SSH keys
    Test->>Ctr: build libcosmian_pkcs11.so, set up identities
    Test->>S: git commit/tag, apt Release, rpmsign
    S->>KMS: KMIP Sign
    S-->>Test: signed artifacts, Sign logged
    Test->>Ctr: verify with public keys only
    Ctr-->>Test: accepted
    Test->>Ctr: tampered artifact, other key
    Ctr-->>Test: refused
    Test->>KMS: revoke a key, then stop
    Test->>S: sign
    S-->>Test: refused
```

---

### `test:pkcs11:library`

Checks that an external PKCS#11 library loads and exposes a usable function list by running `.mise/scripts/test/pkcs11/pkcs11_library_check.py` (Python `ctypes`, no third-party package): `C_GetFunctionList` returns `CKR_OK`, the list version is 2.x or 3.x, and the 68 PKCS#11 v2.40 entry points (OASIS PKCS#11 Base v2.40 §3.6) are all non-NULL. Its unit tests (`test_pkcs11_library_check.py`) run in `mise run dev:python-tests`. Flag `--module` or env `PKCS11_LIB` (required); needs `python3`. `test:hsm:softhsm2` runs it against SoftHSM2.

```mermaid
sequenceDiagram
    participant Task as test:pkcs11:library
    participant Py as pkcs11_library_check.py
    participant Lib as PKCS#11 library
    Task->>Py: run with the module path
    Py->>Lib: dlopen and C_GetFunctionList
    Lib-->>Py: CK_FUNCTION_LIST pointer
    Py->>Py: check version 2.x or 3.x
    Py->>Py: check the 68 v2.40 entries are non-NULL
```

### `test:pkcs11:support`

Non-FIPS only (skipped without `nix-shell` outside CI). Builds `cosmian_pkcs11`, `cosmian_kms_server` and `ckms`, starts a KMS on port 9998 with the `test_data` default client configuration and runs `ckms pkcs11 capabilities --dll <libcosmian_pkcs11>`, which prints the support report.

```mermaid
sequenceDiagram
    participant Task as test:pkcs11:support
    participant KMS as KMS server
    participant Ckms as ckms
    participant Lib as libcosmian_pkcs11
    Task->>Task: build lib, server and ckms
    Task->>KMS: start on 9998
    Task->>Ckms: pkcs11 capabilities --dll
    Ckms->>Lib: query mechanisms
    Ckms->>KMS: query capabilities
    Task->>KMS: stop
```

### `test:pkcs11:panic`

Checks panic containment of the shipped-profile library: builds `cosmian_pkcs11` with the `pkcs11-provider` profile (or uses `--lib <path>`, e.g. the Nix output) and runs `cargo test -p ckms --lib test_pkcs11_real_library` with `COSMIAN_PKCS11_LIB` set, so an internal panic must be turned into a PKCS#11 error by a child-process host instead of aborting the caller. Flags: `--variant`, `--link`, `--lib`.

```mermaid
sequenceDiagram
    participant Task as test:pkcs11:panic
    participant Cargo as cargo test (ckms)
    participant Host as child-process host
    participant Lib as libcosmian_pkcs11
    Task->>Task: build pkcs11-provider profile or take --lib
    Task->>Cargo: test_pkcs11_real_library
    Cargo->>Host: spawn
    Host->>Lib: trigger internal panic
    Lib-->>Host: PKCS#11 error, no abort
```

### `test:pkcs11:gnupg`

Non-FIPS only; needs `gpg` (and `nix-shell` outside CI; `WITH_HSM=1 WITH_GNUPG_PKCS11=1`). Runs [`test_gnupg.sh`](../../scripts/test/pkcs11/test_gnupg.sh) (OpenPGP interoperability) then [`test_gnupg_smartcard.sh`](../../scripts/test/pkcs11/test_gnupg_smartcard.sh) (`gnupg-pkcs11-scd` smartcard flow with SoftHSM2 and `pkcs11-tool`).

```mermaid
sequenceDiagram
    participant Task as test:pkcs11:gnupg
    participant Gpg as gpg
    participant KMS as KMS server
    participant Scd as gnupg-pkcs11-scd
    Task->>KMS: start (test_gnupg.sh)
    Task->>Gpg: OpenPGP interoperability checks
    Gpg->>KMS: use KMS-held keys
    Task->>Scd: smartcard checks (test_gnupg_smartcard.sh)
```

### `test:pkcs11:tool`

Non-FIPS only (`WITH_HSM=1`). Runs [`test_hsm_kek_pkcs11_comprehensive.sh`](../../scripts/test/pkcs11/test_hsm_kek_pkcs11_comprehensive.sh) (`pkcs11-tool` against a KMS whose KEK is held by an HSM) and then [`test_pkcs11_check.sh`](../../scripts/test/pkcs11/test_pkcs11_check.sh) (the external `pkcs11-check` suite against a plain KMS). Flag `--marker` / env `PKCS11_CHECK_MARKER` selects the pkcs11-check marker (default `smoke`; empty runs the full available corpus).

```mermaid
sequenceDiagram
    participant Task as test:pkcs11:tool
    participant Tool as pkcs11-tool
    participant Check as pkcs11-check
    participant KMS as KMS server
    Task->>KMS: start with HSM KEK
    Task->>Tool: HSM-KEK conformance tests
    Tool->>KMS: PKCS#11 operations
    Task->>KMS: start plain KMS
    Task->>Check: run with the marker
    Check->>KMS: PKCS#11 operations
```

### `test:pkcs11:conformance`

Non-FIPS only. Independent PKCS#11 v2/v3 conformance suite for `cosmian_pkcs11` ([`test_pkcs11_conformance.sh`](../../scripts/test/pkcs11/test_pkcs11_conformance.sh)) against a plain SQLite KMS: every mechanism the module implements is run against every PKCS#11 function it applies to with `pkcs11-tool`, and a `ctypes` harness ([`pkcs11_raw_abi_check.py`](../../scripts/test/pkcs11/pkcs11_raw_abi_check.py)) covers functions `pkcs11-tool` cannot reach. Each check prints one PASS/FAIL line. The hash-and-sign `CKM_SHA{256,384,512}_RSA_PKCS_PSS` rows (#1584) and `CKM_ECDSA_SHA{256,384,512}` rows (P-256, #1833) sign the message itself; ckms cross-verifies their signatures as bare RSASSA-PSS or ECDSA over the message digest.

```mermaid
sequenceDiagram
    participant Task as test:pkcs11:conformance
    participant KMS as plain KMS server
    participant Tool as pkcs11-tool
    participant Raw as ctypes harness
    Task->>KMS: start (SQLite)
    Task->>Tool: each mechanism x function
    Tool->>KMS: via libcosmian_pkcs11
    Task->>Raw: raw-ABI checks
    Task->>Task: one PASS or FAIL line per check
```

### `test:interop:kmipkit`

Non-FIPS only; needs `git`, `cargo`, `openssl` and `python3`. Fetches the pinned `garaguv/KMIPKit` commit `960bb2e5` (`main`, the ref the KMIPKit author names for conformance runs in #1674) (skips with exit 77 when the ref cannot be fetched), generates the mTLS PKI with KMIPKit's `verifications/cosmian/certs.sh`, builds and starts the KMS from the fixture [`test_configs/server/test/kmipkit.toml`](../../../test_configs/server/test/kmipkit.toml) (binary KMIP socket and HTTPS on free ports, KMIPKit's PKI, `[kmip] json_spec_names = true` so `/kmip` JSON responses use the KMIP Profiles names, `[kmip] certify_default_ca_uid = "kmipkit-default-ca"` so a PKCS#10 request certified without issuer is signed by that CA). Once the KMS is up, `ckms` (client fixture [`test_configs/client/kmipkit.toml`](../../../test_configs/client/kmipkit.toml), KMIPKit's client certificate, so the CA is owned by the KMIPKit identity `kmipkit`) creates an RSA-2048 key pair and self-signs the CA certificate `kmipkit-default-ca`. The task then runs the verification battery `kmipkit-verify` over TTLV/TLS, TTLV/HTTPS and JSON/HTTPS for KMIP 2.0 and 2.1, with the 5.30.0 claims as comparison column. `kmipkit-verify` is linked against this workspace's static non-FIPS OpenSSL (`openssl_non_fips_prefix` in `.mise/lib/openssl.sh`), not the system one: KMIPKit skips the TLS rows its OpenSSL lacks (X25519MLKEM768 needs 3.5), so the result would otherwise differ between hosts. The report is written to `target/kmipkit-report/`.

The battery exits 0 whatever the server supports, so the task is a regression gate: [`compare.sh`](../../scripts/test/interop/kmipkit/compare.sh) reads the "Measured" mark of every row for each of the six configurations (KMIP 2.0 / 2.1 × TTLV/TLS, TTLV/HTTPS, JSON/HTTPS; the report folds the transports of a version into one cell and lists them only when they differ) and compares it with [`expected.tsv`](../../scripts/test/interop/kmipkit/expected.tsv) (`configuration`, `table`, `row`, `expected` ∈ `OK` ✅, `FLEX` 🔧, `N/A`, `FAIL` for ❌ ⚠️ ·). The task fails when an `OK` row is no longer ✅, a `FLEX` row is neither ✅ nor 🔧, or an expected row is missing; a row that got better is printed as `IMPROVED:` and the PR that fixed it flips it in `expected.tsv`. A row that stays `FAIL` because of a documented deviation carries a `# deviation:` comment line above it. `compare.sh --write <report.md>` prints a full `expected.tsv` from a report (baseline refresh after a KMIPKit bump).

```mermaid
sequenceDiagram
    participant Task as test:interop:kmipkit
    participant KMS as KMS server (mTLS + HTTPS)
    participant Kit as kmipkit-verify
    Task->>Task: fetch pinned KMIPKit, run certs.sh
    Task->>KMS: build and start
    Task->>KMS: ckms create default CA kmipkit-default-ca
    Task->>Kit: cargo run kmipkit-verify
    Kit->>KMS: KMIP 2.0/2.1 over TTLV/TLS, TTLV/HTTPS, JSON/HTTPS
    Task->>Task: compare.sh report vs expected.tsv (fail on regression)
    Task->>KMS: stop
```

---

## 11. Kubernetes E2E Tests

**Tasks:** `test:k8s:plugin`, `test:k8s:plugin-mtls`, `test:k8s:operator`, `test:k8s:csi-provider`, `test:k8s:multi-region`, `test:k8s:hsm` (plus `test:k8s:helm` and the `test:k8s:*-image` smoke tasks documented in [Section 13](#13-docker-helm--packaging))

### `test:k8s`

**Description:** Orchestrator (`test:k8s`) that runs the Kubernetes E2E leaves (plugin, plugin over mTLS, operator, CSI provider), the Helm chart checks and the multi-region Helm deployment. Each leaf is skipped (exit 77, with its reason) when `kubectl`, `helm`, `minikube`, `openssl` or a reachable cluster is missing (for `multi-region`: `docker`, `kind`, `jq` or `curl`, or the Docker daemon); a failing leaf is recorded and the remaining ones still run.

#### Architecture Overview

```mermaid
graph TB
    subgraph Orchestrator3["test:k8s orchestrator"]
        Plugin["test:k8s:plugin"]
        PluginMTLS["test:k8s:plugin-mtls"]
        Operator["test:k8s:operator"]
        CSI["test:k8s:csi-provider"]
        MultiRegion["test:k8s:multi-region"]
    end

    subgraph Minikube["Minikube cluster"]
        KMS_Pod["KMS Pod<br/>Helm chart"]
        Plugin_Bin["kubernetes-kms-plugin<br/>Minikube node"]
        Operator_Job["Operator Job<br/>inject secret"]
        CSI_DS["CSI Provider<br/>DaemonSet"]
    end

    subgraph KindRegions["Two kind clusters and two pgEdge nodes"]
        Regions["Leader and follower regions<br/>Helm chart"]
    end

    Plugin --> KMS_Pod
    PluginMTLS --> KMS_Pod
    Operator --> KMS_Pod
    CSI --> KMS_Pod
    MultiRegion --> Regions
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Orch as test:k8s orchestrator
    participant Leaf as leaf task
    participant Cluster as Minikube cluster

    loop plugin, plugin-mtls, operator, csi-provider, helm, multi-region
        Orch->>Leaf: run
        alt kubectl, helm, minikube, openssl, kind, docker daemon or cluster missing
            Leaf-->>Orch: exit 77 (skipped with reason)
        else prerequisites present
            Leaf->>Cluster: deploy KMS and run the E2E scenario
            Cluster-->>Leaf: result
            Leaf-->>Orch: pass or fail (recorded, next leaf still runs)
        end
    end
    Orch-->>Orch: fail if any leaf failed
```

---

### `test:k8s:plugin`

**Description:** Kubernetes KMS Provider Plugin — etcd Secret encryption. Deploys KMS in-cluster, creates a KEK, installs the plugin binary on the Minikube node as a systemd service, and verifies etcd Secret encryption. gRPC is used only between kube-apiserver and the plugin (KMS v2 API over a unix socket); the plugin talks to the KMS over plain HTTP, or over HTTPS with client certificates when the task runs with `--mtls`.

The plugin configuration written on the node sets `allowed_peer_uids` (kube-apiserver UID: `0` for the kubeadm static pod, `65532` for a distroless non-root image) and `socket_gid: 65532`; the plugin refuses a non-root peer UID without a socket group. The test asserts the created socket has GID `65532` and mode `0660`.

The test deployment explicitly sets `kms.insecureAllowUnauthenticated=true` for its initial HTTP-only stage; the chart default remains `false`.

#### Architecture Overview

```mermaid
graph TB
    subgraph Minikube2["Minikube Node"]
        PluginSvc["kubernetes-kms-plugin<br/>systemd<br/>unix socket"]
        K8sAPI["kube-apiserver"]
        etcd[("etcd<br/>encrypted secrets")]
    end

    subgraph K8s_NS["kms-plugin-e2e namespace"]
        KMS_Pod2["Cosmian KMS Pod<br/>Helm"]
    end

    K8sAPI --> |gRPC KMS v2<br/>unix socket| PluginSvc
    PluginSvc --> |HTTP, or HTTPS + client certs with --mtls| KMS_Pod2
    K8sAPI --> |encrypted write| etcd
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as k8s:plugin script
    participant Helm as Helm
    participant KMS as KMS Pod
    participant Node as Minikube node
    participant Plugin as kubernetes-kms-plugin
    participant API as kube-apiserver
    participant etcd as etcd

    Test->>Helm: deploy KMS in namespace
    Helm-->>Test: ClusterIP known
    Test->>KMS: port-forward + create KEK
    KMS-->>Test: KEK UID
    Test->>Node: install plugin binary + config
    Test->>Node: systemctl start plugin
    Test->>Node: assert socket group 65532, mode 0660
    Test->>Node: enable etcd encryption on kube-apiserver
    Test->>API: kubectl create secret
    API->>Plugin: gRPC Encrypt (unix socket)
    Plugin->>KMS: KMIP Encrypt with the KEK (HTTP, or HTTPS + client certs with --mtls)
    KMS-->>Plugin: encrypted DEK
    Plugin-->>API: encrypted DEK
    API->>etcd: write encrypted Secret
    Test->>etcd: read raw value, expect k8s:enc:kms:v2 prefix
    Test->>API: kubectl get secret
    API->>Plugin: gRPC Decrypt (unix socket)
    Plugin->>KMS: KMIP Decrypt with the KEK
    KMS-->>Plugin: plaintext DEK
    Plugin-->>API: plaintext DEK
    API-->>Test: decrypted secret
```

---

### `test:k8s:operator`

**Description:** KMS Operator — injects a SecretData value from KMS into a workload Pod via initContainer.

The test-only KMS deployment opts into unauthenticated access with `kms.insecureAllowUnauthenticated=true`.

#### Architecture Overview

```mermaid
graph TB
    subgraph Minikube3["Minikube"]
        KMS_Pod3["KMS Pod"]
        Job["Kubernetes Job<br/>initContainer inject<br/>+ busybox verify"]
    end

    Job --> |HTTP inject: read SecretData| KMS_Pod3
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as k8s:operator script
    participant KMS as KMS Pod
    participant Job as Operator Job
    participant Verify as busybox verify

    Test->>KMS: deploy + create SecretData
    KMS-->>Test: Secret UID
    Test->>Job: kubectl apply Job
    Job->>KMS: initContainer inject: read SecretData over HTTP
    KMS-->>Job: SecretData value
    Job->>Job: write /output/injected-secret (shared emptyDir)
    Job->>Verify: cat /output/injected-secret
    Verify-->>Test: value matches
```

---

### `test:k8s:csi-provider`

**Description:** KMS CSI Provider — Secrets Store CSI Driver integration. DaemonSet in kube-system mounts secrets as volumes.

The provider ConfigMap lists the four KMS UIDs created by the test under `allowed_uids_by_namespace.default` (required, fail closed); the Secrets Store CSI Driver supplies the pod namespace through `podInfoOnMount`.

The test-only KMS deployment opts into unauthenticated access with `kms.insecureAllowUnauthenticated=true`.

#### Architecture Overview

```mermaid
graph TB
    subgraph kube_system["kube-system"]
        CSI_Driver["Secrets Store CSI Driver"]
        Provider_DS["cosmian-kms-csi-provider<br/>DaemonSet<br/>unix socket"]
    end

    subgraph Test_NS["kms-csi-e2e"]
        KMS_Pod4["KMS Pod"]
    end

    subgraph Test_Pods["Test Pods"]
        Pod1["csi-known-pod<br/>secret mounted"]
        Pod2["csi-rotate-pod<br/>key rotated"]
        Pod3["csi-revoked-pod<br/>mount denied"]
    end

    CSI_Driver --> |gRPC| Provider_DS
    Provider_DS --> |HTTP| KMS_Pod4
    Pod1 --> |volume mount| CSI_Driver
    Pod2 --> |volume mount| CSI_Driver
    Pod3 --> |volume mount| CSI_Driver
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as k8s:csi-provider script
    participant KMS as KMS Pod
    participant Driver as Secrets Store CSI Driver
    participant Provider as CSI Provider DaemonSet
    participant Pod as Test Pod

    Test->>KMS: deploy + create secrets + keys
    Test->>Driver: helm install secrets-store-csi-driver
    Test->>Provider: kubectl apply ConfigMap (allowed_uids_by_namespace) + DaemonSet
    Provider->>KMS: fetch secret value
    KMS-->>Provider: plaintext
    Test->>Pod: kubectl apply pod
    Pod->>Driver: mount request
    Driver->>Provider: gRPC Mount
    Provider-->>Pod: secret as file
    Test->>Pod: verify file contents
```

---

### `test:k8s:multi-region`

**Description:** Deploys the Helm chart as a leader region and a follower region with the shipped example values ([`values-leader.yaml` and `values-follower.yaml`](../../../charts/cosmian-kms/examples/multi-region/)), each on its own kind cluster, against the two pgEdge (Spock) nodes of the root `docker-compose.yml` (`pgedge` profile), and checks the multi-region behaviour: a key created in one region is readable in the other, and `GET /certificates/<id>/crl` is refused with HTTP 422 on the follower.

**Flags:** `--variant` selects `ghcr.io/cosmian/kms-fips` (default) or `ghcr.io/cosmian/kms` at the chart `appVersion`; the test does not build the KMS. `--local-image <repository>:<tag>` (`KMS_LOCAL_IMAGE`) deploys an image from the local Docker daemon instead: it is loaded into both kind clusters and used with `image.pullPolicy=Never`. `--link` is unused. CI runs `--variant non-fips` in two places: on pull requests, job `helm-multi-region` of `packaging-kubernetes.yml` (released image; skipped on pull requests into `release/*`, whose `appVersion` is not published yet); on packaging runs, job `test-k8s-multi-region` of `packaging-docker.yml` with `--local-image` set to the amd64 image built by `nix-docker-image`. The `ubuntu-24.04` runner image provides `helm`, `kind`, `kubectl`, `jq` and Docker Compose.

**Prerequisites:** `docker` with a running daemon, `kind`, `kubectl`, `helm`, `jq`, `curl`; the leaf is skipped (exit 77) when one is missing outside CI. It starts and removes the `pgedge1` and `pgedge2` containers of the `test:db:pgedge` task: do not run both at the same time.

Both kind clusters share the Docker network `kind`; the task connects the pgEdge containers to it, so the pods resolve `pgedge1` and `pgedge2` by name. The deployments set `kms.insecureAllowUnauthenticated=true` (test only). The CRL request needs no CA: the server checks the leader role before it looks up the issuer, so the leader answers with another error (issuer not found) and the follower with the leader-only message. On failure the task prints the pods, the KMS logs and the Spock subscriptions; it always removes the port-forwards, the two clusters and the pgEdge containers.

#### Architecture Overview

```mermaid
graph TB
    Task["test:k8s:multi-region<br/>kubectl and curl"]

    subgraph RegionA["kind cluster kms-mr-a"]
        LeaderPods["KMS pods<br/>values-leader.yaml<br/>KMS_REGION_ROLE leader"]
    end

    subgraph RegionB["kind cluster kms-mr-b"]
        FollowerPods["KMS pods<br/>values-follower.yaml<br/>KMS_REGION_ROLE follower"]
    end

    subgraph PgedgeNodes["Docker Compose profile pgedge"]
        PgEdge1["pgedge1<br/>Spock node n1"]
        PgEdge2["pgedge2<br/>Spock node n2"]
    end

    Task -->|"port-forward<br/>KMIP and CRL requests"| LeaderPods
    Task -->|"port-forward<br/>KMIP and CRL requests"| FollowerPods
    LeaderPods -->|"PostgreSQL<br/>Docker network kind"| PgEdge1
    FollowerPods -->|"PostgreSQL<br/>Docker network kind"| PgEdge2
    PgEdge1 <-->|"Spock subscriptions"| PgEdge2
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Task as script
    participant Pg as pgEdge
    participant Kind as kind a, b
    participant Helm as helm
    participant KMS as KMS a, b

    Task->>Pg: compose up pgedge-1 and pgedge-2 (empty)
    Task->>Kind: kind create cluster, twice
    Task->>Kind: kind load docker-image (with --local-image)
    Task->>Kind: connect pgedge1 and pgedge2 to the network kind
    Task->>Helm: install values-leader in a, values-follower in b, --wait
    Helm->>KMS: deploy the pods, each creates its schema
    Task->>Pg: wire Spock (nodes, replication set, subscriptions)
    Task->>KMS: Create an AES-256 key in a
    Task->>KMS: poll GetAttributes in b until the key is served
    Task->>KMS: Create a key in b, poll in a
    Task->>KMS: GET /certificates/unknown/crl on the follower
    KMS-->>Task: HTTP 422, only permitted on the leader region
    Task->>KMS: same request on the leader
    KMS-->>Task: past the role gate, no leader-only message
    Task->>Kind: delete the clusters, remove the pgEdge containers
```

---

### `test:k8s:hsm`

**Description:** Deploys the KMS on Minikube with a live Trustway Proteccio or Crypt2pay HSM using the exact client-image `Dockerfile`, Helm `values.yaml` and (for Crypt2pay) `PersistentVolumeClaim` blocks extracted from the `## Kubernetes (Helm chart)` section of `documentation/docs/hsm_support/<model>.md`, so the test fails whenever the documented deployment steps drift. Not part of `test:k8s` (`_default`) because it requires live HSM hardware.

- **Flags:** `-m --model <proteccio|crypt2pay>` (required), `-v --variant <fips|non-fips>` (default `fips`), `--image-tag <tag>` (`KMS_IMAGE_TAG`, default chart `appVersion`), `--local-image <repository>:<tag>` (`KMS_LOCAL_IMAGE`, loads from the local Docker daemon into Minikube with `image.pullPolicy=Never`; mutually exclusive with `--image-tag`).
- **Prerequisites:** vendor library and configuration installed by `.github/reusable_scripts/prepare_<model>.sh`, plus `PROTECCIO_PASSWORD`/`PROTECCIO_SLOT` or `CRYPT2PAY_PASSWORD` (and `OVPN_CONF` when Crypt2pay is reachable only over OpenVPN; locally `~/.cosmian/<model>.sh` is sourced when present). Image-loading unit checks run without a cluster or HSM via `python3 .mise/scripts/test/k8s/test_k8s_hsm_images.py`.
- **Checks:** (1) builds the vendor client image in Minikube, creates config/password Secrets and installs `charts/cosmian-kms` (`ghcr.io/cosmian/kms-fips` with FIPS `/version` assertion or `ghcr.io/cosmian/kms`); (2) creates an `hsm::<slot>::…` AES key via `ckms` in the KMS pod and round-trips AES-GCM (non-FIPS) or AES-CBC plus expected AES-GCM rejection (FIPS); (3) on Crypt2pay, deletes the pod and decrypts again through the PVC-persisted objects directory; (4) destroys the HSM key even on failure.
- The FIPS test expects GCM rejection because these vendor clients do not supply the required HSM-generated IV; the CBC round trip checks deployment only and is not an application encryption recommendation.
- **In CI:** runs in the `test-k8s-hsm` job of `.github/workflows/packaging-docker.yml` (`--local-image` from `nix-docker-image`). It shares each HSM's concurrency group with the `hsm:*` legs of `.github/workflows/test-all.yml`.

#### Architecture Overview

```mermaid
graph TB
    subgraph HostK8sHsm["Host / CI runner"]
        Guide["HSM Helm guide<br/>proteccio.md /<br/>crypt2pay.md"]
        VendorLib["Vendor PKCS#11<br/>/lib and /etc"]
    end

    subgraph MinikubeHsm["Minikube cluster"]
        ClientImg["Vendor client<br/>init image"]
        KmsHsmPod["KMS Pod<br/>Helm chart + PVC"]
    end

    subgraph LiveHsm["Live Hardware HSM"]
        HsmBox["Proteccio or<br/>Crypt2pay HSM"]
    end

    Guide --> ClientImg
    Guide --> KmsHsmPod
    VendorLib --> ClientImg
    ClientImg --> KmsHsmPod
    KmsHsmPod --> HsmBox
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Task as test:k8s:hsm
    participant Doc as HSM doc guide
    participant Cluster as Minikube + Helm
    participant Pod as KMS Pod + ckms
    participant HSM as Live HSM

    Task->>Doc: extract Dockerfile, values, PVC
    Task->>Cluster: build client image + load KMS image
    Task->>Cluster: create Secrets + helm upgrade --install
    Pod->>HSM: connect via PKCS#11 (OpenVPN if needed)
    Task->>Pod: ckms create AES key + encrypt/decrypt
    Pod->>HSM: PKCS#11 crypto round-trip
    HSM-->>Pod: ciphertext / plaintext
    alt Crypt2pay persistence check
        Task->>Cluster: delete pod, wait ready, decrypt again
    end
    Task->>Pod: destroy HSM test key + helm uninstall
```

---

## 12. Web UI & WASM

**Tasks:** `test:ui:standard`, `test:ui:auth`, `test:ui:oidc`, `test:ui:saml`, `test:ui:wasm`

**Orchestrator:** `test:ui` runs the five suites above, each on its own (they are also separate CI legs). `test:ui:wasm` also runs the UI Vitest integration suite (`ui/tests/integration/`, `pnpm run test:integration`): it builds the KMS, starts it from the complete fixture `test_configs/server/test/ui_integration.toml` (plain HTTP, unauthenticated, SQLite, free port patched in a temporary copy) and stops it on exit. The auth and SAML suites are non-FIPS only (the auth-verifier is not FIPS-aware) and are skipped when the `authentication` submodule is absent; the SAML suite also needs a running Docker daemon; the OIDC suite needs Auth0 secrets and skips cleanly without them.

**Auth Verifier login:** `test:ui:auth` loads the paired `test_configs/auth_verifier/ui_auth.toml` and `test_configs/server/auth/ui_auth.toml` fixtures. It logs in as the bootstrap admin of the fixture (`[bootstrap_admin]`, Authentication 0.6.0 has no default admin password) and uses the admin API to provision realm `kms` and user `kms-user` (`change_me`, test only), then exercises UI and Rust login flows as that non-admin user. Admin-realm tokens are never used to authenticate to KMS.

**Windows standard E2E:** `test_ui.ps1` disables the embedded UI for the test KMS. Vite serves the UI and exercises the fallback menu when `/ui/config` is absent, regardless of local KMS installations. It installs the UI dependencies with `--package-import-method=copy`: hardlinked `node_modules` files resolve to the pnpm store path under TypeScript's native realpath on ReFS volumes (TS6231).

**SAML single sign-on:** `test:ui:saml` (also run by `test:ui`; also available standalone; needs Docker with Docker Hub access, Nix, and the `authentication` submodule). It starts Keycloak (SAML IdP) and nginx in Docker on one HTTPS origin (`https://localhost:8443`) with `.mise/scripts/test/ui/saml_sso/stack.sh`, runs the Auth Verifier SAML build (SAML SP) on the host with `cargo run -p auth_verifier --features saml` inside the authentication repo's own `nix-shell` (it provides xmlsec; the first run builds it and takes several minutes), runs the KMS on the host, and drives the whole browser flow with Playwright (`ui/tests/e2e-saml/`). It checks the IdP login, the `_ea_` cookie attributes, KMIP calls authenticated by the cookie (owner = SAML user), the content-type CSRF guard, rejection of another realm's session, and logout revocation. Fixed host ports: 8443, 8444, 9443, 9998.

### Architecture Overview

```mermaid
graph TB
    subgraph Host16["Host"]
        KMS17["KMS server<br/>non-fips"]
        AuthVrf5["auth-verifier<br/>optional"]
        Playwright2["Playwright E2E<br/>Chromium"]
    end

    subgraph UI["Web UI"]
        React["React 19 + Vite"]
        WASM["cosmian_kms_client_wasm<br/>pkg"]
    end

    KMS17 --> |HTTPS| React
    AuthVrf5 --> |OIDC| React
    React --> WASM
    Playwright2 --> |automate browser| React
```

### Sequence Diagram (`test:ui:standard`, `test:ui:auth`, `test:ui:oidc`)

```mermaid
sequenceDiagram
    participant Test as ui test script
    participant Nix as Nix shell
    participant KMS as KMS server
    participant Auth as auth-verifier
    participant PW as Playwright

    Test->>Nix: ensure_nix_shell WITH_WASM=1
    Test->>KMS: build + start
    Test->>PW: run standard E2E suite (ui:standard)
    PW->>KMS: create keys, objects, certificates
    KMS-->>PW: responses
    Test->>Auth: build + start auth-verifier (ui:auth)
    Test->>PW: run auth E2E suite (ui:auth)
    PW->>Auth: login flow
    Auth-->>PW: JWT tokens
    Test->>PW: run OIDC E2E suite (ui:oidc)
    PW->>KMS: OIDC callback flow
    KMS-->>PW: session cookie
```

### WASM Build Sequence

```mermaid
sequenceDiagram
    participant Test as wasm test script
    participant Nix as Nix shell
    participant Rust as wasm-pack test --node
    participant Build as wasm-pack build --target web
    participant UI as UI source tree
    participant KMS as KMS server (HTTP)

    Test->>Nix: ensure_nix_shell WITH_WASM=1 (only if wasm-pack is missing or Node < 22)
    Test->>Rust: run wasm-bindgen unit tests
    Rust-->>Test: pass
    Test->>Build: build web-target WASM package
    Build-->>Test: pkg/ directory
    Test->>UI: copy pkg to ui/src/wasm/pkg
    Test->>UI: pnpm install + check + test:unit
    UI-->>Test: pass
    Test->>KMS: start plain-HTTP KMS from test_configs/server/test/ui_integration.toml
    Test->>UI: pnpm run test:integration (KMS_URL)
    UI->>KMS: KMIP requests built by the WASM client
    UI-->>Test: pass
    Test->>KMS: stop KMS, remove temp dir
```

---

## 13. Docker, Helm & Packaging

**Tasks:** `test:pkg:docker`, `test:pkg:docker-scan`, `test:db:upgrade`, `test:k8s:helm`, `test:k8s:kms-image`, `test:k8s:operator-image`, `test:k8s:csi-provider-image`, `test:pkg:musl-openssl-prebuild`, `test:pkg:musl-crosscheck`, `test:pkg:alpine-native-build`

The Kubernetes image and live-HSM smoke deployments also explicitly set `kms.insecureAllowUnauthenticated=true`; the image and chart do not opt in by default. The Alpine package smoke script ([`test_alpine_musl.sh`](../../scripts/test/pkg/test_alpine_musl.sh)) passes `KMS_INSECURE_ALLOW_UNAUTHENTICATED=true` to its temporary container, whose published port is loopback-only.

### `test:pkg:docker`

**Description:** Docker image smoke tests. Does **not** build an image: it exports `KMS_TLS_CONFIG_FLAVOR` (`fips` or `non_fips`, derived from `--variant`) and runs `.mise/scripts/test/pkg/test_docker_image.sh`, which starts the already-built and already-loaded image named by `DOCKER_IMAGE_NAME` through `docker compose -f .mise/scripts/docker-compose.yml up -d --wait`, probes TLS with `openssl s_client`, drives the stack with `ckms` (run through `cargo run -p ckms`), and checks the FIPS/non-FIPS variant reported by `/version`. The image itself is produced beforehand (Nix build via `mise run build:docker --load`, or the packaging CI workflow).

The no-config and non-root smoke containers explicitly set `KMS_INSECURE_ALLOW_UNAUTHENTICATED=true`. A configuration file (`-c`/`COSMIAN_KMS_CONF`) ignores environment variables, so the config-based services and scripts carry `insecure_allow_unauthenticated = true` under `[http]` instead: the `bench_helpers.sh` servers in their generated TOML, `test_xks.sh` via the `test_data/aws_xks/aws_xks.toml` fixture, and `kms-with-conf` in a temporary copy of the shipped `pkg/kms.toml` made by `test_docker_image.sh`. Other no-auth compose services use development opt-ins in their `test_data` fixtures; authenticated services retain their authentication.

The Oracle TDE step first pulls the Oracle Database image with `retry` (6 attempts, 30 s steps) because `container-registry.oracle.com` intermittently answers 502; `kms-oracle` uses the already-loaded local image and is never pulled.

#### Architecture Overview

```mermaid
graph TB
    subgraph Host17["Host"]
        TestScript2["test_docker_image.sh"]
        Docker2["Docker daemon<br/>image already loaded<br/>DOCKER_IMAGE_NAME"]
        Ckms["ckms via cargo run"]
        OpenSSL["openssl s_client"]
    end

    subgraph Compose["docker compose<br/>.mise/scripts/docker-compose.yml"]
        KMS18["KMS services<br/>no-auth, TLS 1.2/1.3, kms-no-conf,<br/>non-root, oracle profile, ..."]
    end

    TestScript2 --> |up -d --wait| Docker2
    Docker2 --> KMS18
    OpenSSL --> |TLS 1.2 / 1.3 handshakes| KMS18
    Ckms --> |sym keys create| KMS18
    TestScript2 --> |curl /version, /ui/index.html| KMS18
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Task as test:pkg:docker task
    participant Script as test_docker_image.sh
    participant Compose as docker compose
    participant KMS as KMS containers
    participant Ckms as ckms (cargo run)

    Task->>Task: export KMS_TLS_CONFIG_FLAVOR
    Task->>Script: run
    Script->>Compose: up -d --wait (image from DOCKER_IMAGE_NAME)
    Compose->>KMS: start services
    KMS-->>Compose: healthchecks pass
    Script->>Ckms: sym keys create (HTTP and mTLS configs)
    Ckms->>KMS: create keys
    Script->>KMS: openssl s_client TLS 1.2 / 1.3 (TLS 1.2 rejected on TLS 1.3-only ports)
    KMS-->>Script: handshake results
    Script->>KMS: curl /ui/index.html, /version (no-config, non-root)
    KMS-->>Script: HTTP 200 + version JSON
    Script->>KMS: assert FIPS or non-FIPS build in /version
    Script->>Compose: load balancer shutdown + Oracle TDE HSM tests
```

### `test:pkg:docker-scan`

**Description:** Vulnerability scan of an already-loaded KMS image. Flags: `--variant fips|non-fips` and `-i/--image` (env `DOCKER_IMAGE_NAME`, an image in the local Docker daemon). [`scan_docker_image.sh`](../../scripts/test/pkg/scan_docker_image.sh) builds `image-scan-tools` (Syft and Grype) with `nix-build`, writes the image SBOM (SPDX and CycloneDX) to `target/image-scan/<variant>/`, then runs Grype on that SBOM and on `Cargo.lock` and `ui/pnpm-lock.yaml` (the Rust crates and the Web UI bundle are compiled into the image, where Syft cannot see them). It fails on any fixable finding of severity `GRYPE_FAIL_ON` or above (default `high`), minus the matches marked `not_affected` or `fixed` in `sbom/openvex.json`.

The Grype vulnerability database comes from `grype.anchore.io`, which intermittently times out. It is fetched once with `grype db update` (5 attempts, 15 s steps) before the scans; the task fails if it never downloads, and the three scans then run with `GRYPE_DB_AUTO_UPDATE=false`.

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Task as docker-scan task
    participant Script as scan script
    participant Syft as Syft
    participant Grype as Grype

    Task->>Script: run (DOCKER_IMAGE_NAME, VARIANT)
    Script->>Script: nix-build image-scan-tools
    Script->>Grype: db update (up to 5 attempts)
    Grype-->>Script: vulnerability database downloaded
    Script->>Syft: scan docker image
    Syft-->>Script: SPDX and CycloneDX SBOMs
    Script->>Grype: scan the image SBOM
    Script->>Grype: scan Cargo.lock
    Script->>Grype: scan ui/pnpm-lock.yaml
    Grype-->>Script: findings (fixable, at or above GRYPE_FAIL_ON, minus VEX)
    Script-->>Task: exit non-zero if any scan found something
```

---

### `test:k8s:helm`

**Description:** Helm chart lint, template validation, and optional E2E deployment on a live Kubernetes cluster.

The optional live E2E deployment explicitly sets `kms.insecureAllowUnauthenticated=true` for the temporary test instance; static rendering still checks the secure default (`false`). Static rendering checks the default `Recreate` update strategy (with `rollingUpdate: null`) and a `RollingUpdate` override. It also checks `kms.regionRole`: `KMS_REGION_ROLE` is absent by default and rendered by the two [multi-region example values](../../../charts/cosmian-kms/examples/multi-region/) (with a `PodDisruptionBudget` and `topologySpreadConstraints`), a role other than `leader` or `follower` is refused, so is `kms.multiRegion=true` without a role, and so is `follower` on `sqlite` or `redis-findex`. `kms.httpWorkers` is checked to render `KMS_HTTP_WORKERS`. The live multi-region deployment is [`test:k8s:multi-region`](#testk8smulti-region).

#### Architecture Overview

```mermaid
graph TB
    subgraph Host18["Host"]
        Helm["helm CLI"]
        Kubectl["kubectl"]
    end

    subgraph Charts["charts/cosmian-kms"]
        Chart["Chart.yaml<br/>values.yaml<br/>templates/"]
    end

    subgraph Cluster["Live K8s Cluster<br/>option --e2e"]
        Release["Helm Release<br/>cosmian-kms-e2e"]
    end

    Helm --> |lint / template| Chart
    Helm --> |install --wait| Cluster
    Kubectl --> |cluster-info<br/>helm test| Cluster
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as helm test script
    participant Helm as helm
    participant Chart as cosmian-kms chart
    participant Cluster as Live K8s

    Test->>Helm: helm lint --strict
    Helm->>Chart: validate structure
    Chart-->>Helm: OK
    Test->>Helm: helm template (defaults, update strategy, TLS, Ingress, minimal, NetworkPolicy, multi-region role)
    Helm->>Chart: render manifests
    Chart-->>Helm: valid YAML
    alt --e2e
        Test->>Cluster: kubectl cluster-info
        Cluster-->>Test: reachable
        Test->>Helm: helm install cosmian-kms-e2e
        Helm->>Cluster: deploy pods + svc
        Cluster-->>Helm: ready
        Test->>Helm: helm test (wget probe)
        Helm->>Cluster: run test pod
        Cluster-->>Helm: pass
    end
```

---

### `test:k8s:kms-image`

**Description:** KMS server Docker image smoke test in a live Minikube pod (`test-k8s-kms-pod` job in `.github/workflows/packaging-docker.yml` across `{fips, non-fips} × {amd64, arm64}`). Regression guard for issue `#1132` (missing `/etc` files when running under the Helm chart's non-root security context).

- **Flags & env:** `-v --variant <fips|non-fips>` (default `fips`); requires `DOCKER_IMAGE_NAME` (an image already loaded in the host Docker daemon, saved to a tarball and loaded into Minikube).
- **Checks:** (1) one-shot `/etc` validation pod asserting `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, `/etc/ssl/certs/ca-bundle.crt` and `/etc/cosmian` exist; (2) full `charts/cosmian-kms` deployment with `runAsNonRoot` (UID `1000`) and `readOnlyRootFilesystem`; (3) HTTP `/version` probe over `kubectl port-forward`.

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Task as test:k8s:kms-image
    participant Cluster as Minikube cluster
    participant Pod as Check + Helm KMS Pod

    Task->>Cluster: docker save + minikube image load
    Task->>Pod: run kms-etc-check pod (/etc files)
    Pod-->>Task: Succeeded
    Task->>Cluster: helm upgrade --install charts/cosmian-kms
    Cluster->>Pod: start non-root KMS pod
    Task->>Pod: port-forward + GET /version
    Pod-->>Task: HTTP 200
    Task->>Cluster: delete check pod + k8s_teardown
```

---

### `test:k8s:operator-image` and `test:k8s:csi-provider-image`

**Description:** Standalone Minikube pod smoke tests for the Nix-built Kubernetes Operator (`result-k8s-operator-image` → `cosmian-kms-operator`, CI job `k8s-operator-image`) and Secrets Store CSI Provider (`result-k8s-csi-provider-image` → `cosmian-kms-csi-provider`, CI job `k8s-csi-provider-image`) images in `.github/workflows/packaging-docker.yml` (`amd64` and `arm64`). Each task builds its Nix image tarball when `result-k8s-*-image` is absent, loads it into Minikube with `imagePullPolicy=Never`, runs a one-shot pod invoking `--help`, asserts clean container termination, and deletes the pod.

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Task as k8s:*-image task
    participant Nix as build:k8s-*-image
    participant Cluster as Minikube cluster
    participant Pod as Smoke-test Pod

    alt result-k8s-*-image absent
        Task->>Nix: build Nix image tarball
    end
    Task->>Cluster: minikube image load tarball
    Task->>Pod: kubectl run --image-pull-policy=Never -- --help
    Pod-->>Task: phase Succeeded
    Task->>Cluster: kubectl delete pod
```

---

### `test:pkg:musl-openssl-prebuild`

Prerequisite of `test:pkg:musl-crosscheck`. Downloads the OpenSSL source named in `crate/crypto/openssl_versions.json`, checks its SHA-256, and builds a minimal non-FIPS OpenSSL (`no-shared no-fips no-tests`) with `musl-gcc` into `--out-dir` (env `OUT_DIR`, default `/tmp/musl-openssl-crosscheck`), copying the Linux UAPI headers into the musl sysroot and using `-mno-outline-atomics` on aarch64. It also writes `ssl/openssl.cnf` and `lib/ossl-modules/` so that `crate/crypto/build.rs` treats the directory as an external OpenSSL and skips its own glibc build. A previous build in the directory is reused. Not FIPS-validated, never shipped.

```mermaid
sequenceDiagram
    participant Task as test:pkg:musl-openssl-prebuild
    participant Net as OpenSSL source tarball
    participant Musl as musl-gcc build
    Task->>Net: download
    Task->>Task: verify SHA-256
    Task->>Musl: Configure, make, install_sw
    Task->>Task: write openssl.cnf and ossl-modules markers
```

### `test:pkg:musl-crosscheck`

Reproducibility cross-check of the Alpine apk packages: builds `cosmian_kms_server` for the musl target with plain `cargo` and `musl-gcc` (no Nix), against the OpenSSL from `OPENSSL_DIR` (required; see the prebuild task). FIPS builds are dynamic musl, non-FIPS builds fully static. The task asserts the ELF matches the variant (no `INTERP` segment for non-FIPS, `/lib/ld-musl-<arch>.so.1` for FIPS) and runs `--version` only for the static binary. CI artifact only, never signed or published. Flag: `--variant`.

```mermaid
sequenceDiagram
    participant Task as test:pkg:musl-crosscheck
    participant Cargo as cargo with musl-gcc
    participant Elf as readelf
    Task->>Cargo: build cosmian_kms_server for the musl target
    Cargo-->>Task: binary
    Task->>Elf: read the program headers
    Task->>Task: assert linkage for the variant
    Task->>Task: run --version if static
```

### `test:pkg:alpine-native-build`

Third independent validation of the Alpine packages: builds `cosmian_kms_server` and `ckms` natively inside a real Alpine container (the task refuses to run without `/etc/alpine-release`; the header of the task shows a `docker run` example), with no cross-compilation. FIPS builds use `-crt-static` off (dynamic musl); non-FIPS builds are static. Asserts the same ELF invariant as the Nix derivations for both binaries and runs `--version` on each. Flag: `--variant`.

```mermaid
sequenceDiagram
    participant Task as test:pkg:alpine-native-build
    participant Cargo as cargo (Alpine)
    participant Elf as readelf
    Task->>Task: check /etc/alpine-release
    Task->>Cargo: build cosmian_kms and ckms
    Task->>Elf: inspect both binaries
    Task->>Task: assert linkage for the variant
    Task->>Task: run --version on both
```

---

## 14. Miscellaneous

### `dev:vectors-rekey`

**Description:** Generate ReKey and ReKeyKeyPair test vectors into `test_vectors/`.

#### Architecture Overview

```mermaid
graph LR
    Task["dev:vectors-rekey"] --> Gen["generate_rekey_vectors.sh"]
    Gen --> Scratch["scratch dir<br/>mktemp"]
    Scratch --> |"add only vectors that do not exist yet"| Vectors["test_vectors"]
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Task as vectors-rekey task
    participant Gen as generate_rekey_vectors.sh
    participant Scratch as scratch dir
    participant Vectors as test_vectors

    Task->>Gen: execute
    Gen->>Scratch: write ReKey and ReKeyKeyPair vectors
    loop each generated vector
        Gen->>Vectors: exists?
        alt missing
            Gen->>Vectors: copy the new vector
        else present
            Gen-->>Gen: keep the curated vector untouched
        end
    end
    Gen-->>Task: N added, M existing left untouched
```

---

### `test:authz:opa-rbac`

**Description:** OPA RBAC end-to-end tests (non-FIPS only; skipped without Docker; listed in `test:authz`). The task first builds `auth_verifier` from the `authentication` submodule with the host toolchain, before entering the nix shell, whose rustc is older than the one the submodule needs. `.mise/scripts/test/authz/test_opa_rbac.sh` starts an OPA container loading `test_configs/opa/kms.rego` and runs the policy checks that pin its rules (Phase 1), starts a KMS from the fixture `test_configs/server/rbac/opa_rbac_integration.toml` and checks KMIP requests against OPA (Phase 2), then starts the Authentication Verifier from the fixture `test_configs/auth_verifier/opa_rbac_integration.toml`, provisions its users and realms with `test_configs/auth_verifier/provision_opa_users.sh` and runs the `test_vectors/opa/*` vectors (hand-written tests in `crate/test_kms_server/src/vector_runner.rs`, `custom_test = true`) (Phase 3). Phase 3 is skipped with a warning when the `auth_verifier` binary cannot be built.

```mermaid
sequenceDiagram
    participant Task as test:authz:opa-rbac
    participant Script as test_opa_rbac.sh
    participant Opa as OPA container
    participant Kms as KMS (cargo run)
    participant Verifier as Auth Verifier
    Task->>Task: build auth_verifier (host toolchain)
    Task->>Script: run in the nix shell
    Script->>Opa: docker run with kms.rego
    Script->>Opa: Phase 1, policy queries per role and domain
    Script->>Kms: start with opa_rbac_integration.toml (enforcing)
    Script->>Kms: Phase 2, KMIP requests with crafted JWTs
    Kms->>Opa: allow or deny per request
    Script->>Verifier: start with its opa_rbac_integration.toml
    Script->>Verifier: provision users, collect JWTs
    Script->>Kms: Phase 3, cargo test test_vec_opa_ (vector_runner.rs)
    Script->>Script: summary, exit 1 on any failure
    Script->>Opa: cleanup (container, KMS, verifier)
```

---

### `test:authz:keycloak-opa`

**Description:** Keycloak + OPA + KMS RBAC end-to-end test (both variants; Linux only, because on macOS the native-tls client of the KMS reads the keychain, ignores `SSL_CERT_FILE` and rejects the 3000-day `keycloak.localhost` certificate (Apple caps TLS server certificates at 398 days); the compose logs are kept in `target/keycloak-opa-compose.log`; skipped without Docker or `jq`; listed in `test:authz`). It starts the `keycloak` and `opa` services of `deploy/rbac_rego/docker-compose.yml` with the demo values of its `.env.example`, builds the KMS from source and starts it from the fixture `test_configs/server/rbac/keycloak_opa.toml` (only the port, `opa_url`, `sqlite_path` and `root_data_path` are substituted, and `SSL_CERT_FILE` trusts the test CA of the Keycloak certificate), then runs `deploy/rbac_rego/verify.sh`: every sample user gets a real Keycloak token, and the KMIP outcome of each operation must match both the documented role matrix and a direct OPA query. `keycloak.localhost` must resolve to the loopback address, because the token issuer is pinned to `https://keycloak.localhost:8443`; ports 8443 and 8181 must be free.

```mermaid
sequenceDiagram
    participant Task as test:authz:keycloak-opa
    participant Compose as docker compose
    participant Kms as KMS (host)
    participant Verify as verify.sh
    Task->>Compose: up --wait keycloak opa
    Task->>Kms: start with keycloak_opa.toml (per-run port and paths)
    Task->>Verify: run with KMS_URL and DEMO_USER_PASSWORD
    Verify->>Compose: Keycloak password grant per sample user
    Verify->>Kms: KMIP requests with each bearer token
    Kms->>Compose: JWKS from Keycloak, decision from OPA
    Verify->>Compose: direct OPA query per case
    Verify-->>Task: OK when KMS, role matrix and OPA agree
    Task->>Compose: down -v
```

---

### `test:pkg:load-balancer`

**Description:** nginx load-balancer graceful shutdown test. Runs three KMS containers (`kms1`..`kms3`, sharing one PostgreSQL) behind `nginx-load-balancer` from `.mise/scripts/docker-compose.yml` and checks that `/health` through nginx stays 200 while at least one backend is up, answers 502/504 with none, and recovers to 200 once the backends are restored. The same script runs at the end of `test:pkg:docker`, which is how CI runs it; the task is `#CI local-only` to replay that step alone.

#### Architecture Overview

```mermaid
graph TB
    subgraph Compose2["docker compose<br/>.mise/scripts/docker-compose.yml"]
        Nginx["nginx-load-balancer"]
        KMS_1["kms1"]
        KMS_2["kms2"]
        KMS_3["kms3"]
        PG[("postgres")]
    end

    Nginx --> |upstream| KMS_1
    Nginx --> |upstream| KMS_2
    Nginx --> |upstream| KMS_3
    KMS_1 --> PG
    KMS_2 --> PG
    KMS_3 --> PG
```

#### Sequence Diagram

```mermaid
sequenceDiagram
    participant Test as test_lb_kms_shutdown.sh
    participant Nginx as nginx-load-balancer
    participant KMS as kms1 / kms2 / kms3

    Test->>Nginx: recreate to pick up nginx.conf
    Test->>KMS: start postgres, kms1, kms2, kms3 (if not running)
    Test->>Nginx: GET /health
    Nginx-->>Test: 200 (baseline)
    Test->>KMS: docker compose stop kms3
    Test->>Nginx: GET /health
    Nginx-->>Test: 200
    Test->>KMS: docker compose stop kms2
    Test->>Nginx: GET /health
    Nginx-->>Test: 200
    Test->>KMS: docker compose stop kms1
    Test->>Nginx: GET /health
    Nginx-->>Test: 502 or 504 (no backend)
    Test->>KMS: start kms1, kms2, kms3
    Test->>Nginx: poll GET /health (up to 20 s)
    Nginx-->>Test: 200 (recovered)
```

---

### `test:db:upgrade`

**Description:** Live cross-version database upgrade, restart idempotence, and pre-upgrade backup restore verification, across SQLite, PostgreSQL, MySQL and (in `non-fips` mode) Redis-findex. One gate process per backend runs in parallel. Each database and KMS container publishes a random host port; a container whose port is already held by another process (`address already in use`) is removed and started again, up to 3 times.

- Default: every release >= 5.9.0 (Docker images `ghcr.io/cosmian/kms-fips:<ver>` in `fips` mode, `ghcr.io/cosmian/kms:<ver>` in `non-fips` mode) is upgraded to this branch's cargo-built server (`--old-version all`). `--old-version nightly` tests `5.9.0`, the latest release (`N-1`) and 2 deterministic round-robin middle releases.
- `--new-image` (or `DOCKER_IMAGE_NAME`) replaces the branch build by a candidate Docker image.
- `--old-kms <path>` replaces the release images by one local binary (>= 5.17.0); with `--new-kms` this is the SQLite upgrade/downgrade proof of `/kms-db-compat`.
- 4 phases per cell: seed the old server, verify on the candidate (plus mutation), verify after a candidate restart, verify the untouched cold backup with the old server. For old releases >= `MIN_COMPATIBLE_VERSION` (parsed from `crate/server_database/src/stores/migrate.rs`; currently 5.30.0), a `compatible-rollback` phase runs between the candidate restart and the restore: the old server starts on the candidate-written database and must serve it unchanged (patch rollback inside the compatibility window).
- With `ckms` (always, in the task), each cell also creates an AES-256 key encryption key (`upgrade-gate-kek`) on the old server, restarts it with that KEK configured (the `key_encryption_key` positional argument) and fills it again (`populate-kek`), so those objects are wrapped at rest. The candidate, its restart and the restore-phase old server all run with the same KEK, and verify those objects; the candidate also creates KEK-wrapped objects (`populate-new`). Exporting a wrapped private key in a requested format is refused by every release, so those Get/Export calls are recorded as SKIP.
- Release images before 5.17.0 only accept a PKCS#12 server identity; Redis releases before 5.29.0 may leave a Findex tag that the stored record lost, which `populate_db.sh verify --legacy-locate` tolerates.
- The candidate re-keys migrated keys (`populate-new`, and `mig_kek` after its restart); ReKey moves their user tags to the replacement, so `populate_db.sh` lists the re-keyed UIDs in the old state's `rekeyed.txt` and its verify accepts their absence from Locate once they no longer carry the tag, and `verify_db_upgrade.py` expects in the `compatible-rollback` phase the tags `mig_kek` kept after the ReKey.
- Redis-findex databases written before 5.12.0 are refused by design and skipped.
- `.mise/scripts/test/db/populate_db.sh` (bash + `ckms` + curl) fills each old DB with every object kind and operation and re-verifies it; per-version coverage lands in `coverage-<backend>[-new].tsv`.
- `verify_db_upgrade.py` and `generate_db_migration_fixtures.sh` (bulk and Redis junk seeding) send their KMIP JSON-TTLV through the shared stdlib helper `.mise/scripts/lib/kmip_json.py` (transport, response search, payload builders, cross-version attribute normalization); the task first runs its self-check `python3 .mise/scripts/lib/test_kmip_json.py`.
- CI: the `db:upgrade` leg (`ci-paths.toml`) runs every release on schedule, tag and dispatch only, never on PRs; the `packaging-docker.yml` image gate runs `--new-image ... --old-version nightly`.

Each cell seeds the database through `/kmip/2_1` and `/access/grant` over mTLS. `verify_db_upgrade.py seed` uses the same recipes for the deterministic `mig_*`/`bulk_*` set and seeded-random `rnd_*` layer, validates the old server, and writes one snapshot containing attributes, user tags, material digests, grants, Locate results, ciphertexts, signatures, and explicit optional-feature skips. `verify` checks the candidate and its restart; post-upgrade canary data is added to that snapshot without changing the pre-upgrade expectations. The old server then checks the untouched cold backup, including the canary's absence.

`--seed` and `--random-count` retain reproducible population. A missing response field, malformed tag, transport failure, or HTTP 500 fails the gate rather than reducing coverage. The serial-tag API assertion remains SQL-only; Redis serial-tag backfills are covered by the Redis migration fixture tests in the following stack layer.

---

*End of document.*
