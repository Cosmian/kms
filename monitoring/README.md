# KMS Observability Stack

Complete monitoring and observability stack for Cosmian KMS, with automatic collection of traces and metrics.

> **⚡ Minimal configuration:** Only one `.env` file to edit — all other files are pre-configured.

---

## Table of Contents

- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Configuration `.env`](#configuration-env)
- [Deployment Modes](#deployment-modes)
- [Multi-region monitoring](#multi-region-monitoring)
- [Services and Ports](#services-and-ports)
- [Useful Commands](#useful-commands)
- [Troubleshooting](#troubleshooting)

---

## Architecture

The stack consists of 4 main services:

```text
KMS (local or external) → OTel Collector → VictoriaMetrics → Grafana
```

### Services

- **KMS**: Key Management Service (optional in local mode)
- **OTel Collector**: Reception and processing of OTLP traces/metrics
- **VictoriaMetrics**: Time series database (metrics storage)
- **Grafana**: Web interface for dashboard visualization

### Telemetry Pipeline

```text
KMS (Traces + Metrics)
    ↓ OTLP (gRPC :4317 / HTTP :4318)
OTel Collector
    • Memory limiter
    • Batch processor
    • Spanmetrics connector (generates RED metrics)
    • Resource processor
    ↓ remote_write + Prometheus scrape
VictoriaMetrics (:8428)
    ↓ PromQL
Grafana (:3000)
```

**RED metrics** (Rate, Errors, Duration) are automatically derived from traces via the `spanmetrics` connector.

---

## Prerequisites

- [Docker](https://docs.docker.com/get-docker/) ≥ 20.10
- [Docker Compose](https://docs.docker.com/compose/) ≥ 2.x
- `openssl` available in `PATH` (for TLS certificate generation in local mode)

Verify installation:

```bash
docker --version
docker compose version
which openssl
```

---

## Configuration `.env`

All variables must be defined in the `.env` file. Here is the complete reference:

| Variable | Type | Default | Description |
|---|---|---|---|
| `COMPOSE_PROFILES` | string | `kms-local` | `kms-local` to include the KMS container, empty for external mode |
| `KMS_MODE` | string | `local` | `local` or `external` |
| `KMS_CLUSTER` | string | `cosmian-kms-local` | Logical cluster name (label in metrics) |
| `KMS_VERSION` | string | `5.29.0` | Docker image tag for KMS |
| `ENVIRONMENT` | string | `demo` | Deployment environment (`demo`, `staging`, `production`, etc.) |
| `GRAFANA_ADMIN_PASSWORD` | string | none (required) | Grafana admin password; `start-monitoring.sh` refuses to start without it |
| `KMS_P12_PASSWORD` | string | none (required in local mode) | Password of the demo PKCS#12 file; passed to the KMS container through `KMS_TLS_P12_PASSWORD`, not on its command line |
| `METRICS_RETENTION_MONTHS` | int | `12` | Metrics retention in months (VictoriaMetrics) |
| `PG_NODE_1_URI`, `PG_NODE_2_URI` | string | none (required with `replication`) | The two Spock nodes, as `host:port/database?sslmode=...` (see [Multi-region monitoring](#multi-region-monitoring)) |
| `PG_MONITOR_USER`, `PG_MONITOR_PASSWORD` | string | none (required with `replication`) | PostgreSQL role of the exporters, member of `pg_monitor` |
| `GALERA_NODE_1_ADDR`, `GALERA_NODE_2_ADDR` | string | none (required with `galera`) | The two Galera nodes, as `host:port` |
| `MYSQL_MONITOR_USER`, `MYSQL_MONITOR_PASSWORD` | string | none (required with `galera`) | MySQL account of the exporters (`PROCESS`, `REPLICATION CLIENT`, `SELECT`) |
| `PROMSCRAPE_EXTRA` | path | `./scrape.d/none.yml` | Extra scrape configs; `start-monitoring.sh` sets `./scrape.d/<profile>.yml` for a multi-region profile. A path starts with `./` or `/` |
| `KMS_HEALTH_TARGETS` | path | `./kms-health-targets.yml` | List of the regions to probe (`/health?strict=true`) |

### Example `.env`

```env
# Mode
COMPOSE_PROFILES=kms-local
KMS_MODE=local

# Telemetry metadata
KMS_CLUSTER=cosmian-kms-local
KMS_VERSION=5.29.0
ENVIRONMENT=demo

# Grafana (required, no default: choose a strong password)
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=<choose-a-strong-password>

# VictoriaMetrics
METRICS_RETENTION_MONTHS=12

# KMS (required, no default: choose a strong password)
KMS_P12_PASSWORD=<choose-a-strong-password>
```

---

## Deployment Modes

### `kms-local` Mode

- ✅ KMS container included in the stack
- ✅ Persistent SQLite database (volume `kms-data`)
- ✅ TLS enabled via self-signed certificate (`.certs/kms.p12`)
- ✅ Automatic OTLP export to `http://otel-collector:4317`
- ✅ Automatic metering enabled

**Required configuration:**

```env
COMPOSE_PROFILES=kms-local
KMS_MODE=local
```

### `external` Mode

- ✅ Only OTel Collector, VictoriaMetrics, and Grafana start
- ✅ Your external KMS must send traces/metrics to `:4317` (gRPC) or `:4318` (HTTP)

**Required configuration:**

```env
COMPOSE_PROFILES=
KMS_MODE=external
```

---

## Quick Start

### Local Mode (KMS included in the stack)

```bash
# 1. Copy or create .env (variables pre-configured by default)
cp .env.example .env 2>/dev/null || true

# 2. Generate the demo TLS certificate
bash generate-demo-cert.sh
# → creates .certs/kms.p12 (RSA 4096, self-signed, valid 10 years)

# 3. Start the stack
docker compose up -d

# 4. Check status
docker compose ps
docker compose logs -f otel-collector  # Follow startup logs

# 5. Access Grafana
open http://localhost:3000
# login: admin
# password: (value of GRAFANA_ADMIN_PASSWORD in .env)
```

### External Mode (existing KMS)

```bash
# 1. Edit .env
# COMPOSE_PROFILES= (leave empty)
# KMS_MODE=external

# 2. Start the stack
docker compose up -d

# 3. Access Grafana
open http://localhost:3000
```

---

## Dashboard

The dashboard *Cosmian KMS* starts with an overview row (regions up, nodes up, error rate, average latency, active keys,
keys expiring within 7 days, firing alerts, replication lag), then one section per question:

| Section | Shows |
|---|---|
| KMIP operations | rate, outcome and average duration, by operation |
| Users and permissions | active users, most active users, permissions granted |
| Keys and objects | inventory by algorithm, length, type and state, keys expiring within 7, 30 and 90 days, automatic rotation |
| Errors | errors per second and, for each operation with errors, the number of failed calls, the number of calls and the failure ratio |
| Performance | HTTP, database and process metrics |
| Multi-region | see [below](#multi-region-monitoring); the Spock and Galera rows are collapsed |
| Details | operations per user and operation |

The *Region* and *Node* variables filter every panel fed by KMS metrics (a node is selectable only when its metrics carry
`host.name`, for example `OTEL_RESOURCE_ATTRIBUTES=host.name=kms-1`); the firing alerts and the Spock and Galera panels are
not filtered, their metrics carry neither label. Notes on what is shown:

- Latencies are averages, not percentiles: the server duration histograms use the OpenTelemetry default bucket boundaries
  (0, 5, 10, ... 10000) for values in seconds, so every call falls in the first bucket.
- The user is the first 16 hex characters of the SHA-256 of the identity, the metrics never carry the name itself.
- Nodes that share a database, and regions that replicate it, report the same key inventory: the largest view is shown, not the sum.
- Errors caused by the client (unknown key, missing permission) are counted like the others.

---

## Multi-region monitoring

For a [multi-region deployment](../documentation/docs/configuration/database/multi_region.md), two compose
profiles add the replication metrics, a health probe of every region and alert rules to the stack. They are
mutually exclusive and need `KMS_MODE=external`: the KMS regions run elsewhere.

| Profile | Database | Services it adds |
|---|---|---|
| `replication` | PostgreSQL with Spock | `postgres-exporter-1`, `postgres-exporter-2`, `blackbox-exporter`, `vmalert` |
| `galera` | MySQL Galera (Percona XtraDB Cluster) | `mysqld-exporter-1`, `mysqld-exporter-2`, `blackbox-exporter`, `vmalert` |

The default stack is unchanged: without one of these profiles no extra service runs and no extra target is scraped.

### What is monitored

The dashboard *Cosmian KMS* gets a *Multi-region* section: region health, KMS nodes seen by each region, firing alerts, and a
row per profile (Spock lag in bytes and in seconds and link state, Galera size, state and flow control).

| Signal | Source | Alert in [`alert-rules.yml`](alert-rules.yml) |
|---|---|---|
| Strict health of each region | `GET /health?strict=true` through the blackbox exporter (`probe_success`) | `KmsRegionUnhealthy` |
| KMS nodes seen by each region | KMS metric `kms.cluster.nodes` (`kms_cluster_nodes`) | `KmsClusterNodeLost` |
| PostgreSQL node reachable | `pg_up` | `PostgresNodeDown` |
| Spock link: the slot has a consumer | `pg_replication_slots_active`, on the provider node | `SpockReplicationLinkDown` |
| Spock lag in bytes | `pg_replication_slots_pg_wal_lsn_diff` | `SpockReplicationLagBytesHigh` |
| Spock lag in seconds | `pg_walsender_replay_lag_seconds`, from [`postgres-exporter-queries.yaml`](postgres-exporter-queries.yaml) | `SpockReplicationLagSecondsHigh` |
| Spock apply errors: a replicated transaction dropped (`transdiscard`) | `pg_spock_exception_log_last_error_timestamp_seconds`, from [`postgres-exporter-queries.yaml`](postgres-exporter-queries.yaml) | `SpockApplyError` |
| Spock replication set: tables whose writes never leave the node | `pg_spock_replication_set_missing_tables`, from [`postgres-exporter-queries.yaml`](postgres-exporter-queries.yaml) | `SpockReplicationSetIncomplete` |
| Galera node reachable | `mysql_up` | `GaleraNodeDown` |
| Galera node state | `mysql_global_status_wsrep_local_state` (4 is Synced) | `GaleraNodeNotSynced` |
| Galera cluster size | `mysql_global_status_wsrep_cluster_size` | `GaleraClusterSizeDropped` |
| Galera flow control | `mysql_global_status_wsrep_flow_control_paused_ns` | `GaleraFlowControlPaused` |

Each node of a replication link exports what it provides: the slots of Spock live on the provider node, so one
exporter per node covers both directions of a two-region pair.

The last two rows catch failures in which the slot stays active and the lag stays low while rows are missing in
the other region (see "Health is not convergence" in the multi-region page). They read `spock.exception_log` and
`spock.replication_set_table`, which `pg_monitor` cannot read: grant them to the exporter role on each node (see below).

### Run it against the pgedge pair

The two Spock nodes of the repository's `docker-compose.yml` (profile `pgedge`) are enough for a demo.

```bash
# 1. From the repository root: start the two nodes (profile pgedge), then wire Spock between
#    them as described in the multi-region page above (node, replication set, one subscription
#    in each direction); `mise run test:db:multi-region-guards` checks the wiring
docker compose --profile pgedge up -d pgedge-1 pgedge-2

# 2. In monitoring/: configure the profile in .env
cd monitoring
cp .env.example .env   # then edit it
```

```env
COMPOSE_PROFILES=replication
KMS_MODE=external
KMS_CLUSTER=region-a
GRAFANA_ADMIN_PASSWORD=<choose-a-strong-password>
PG_NODE_1_URI=pgedge1:5432/kms?sslmode=disable
PG_NODE_2_URI=pgedge2:5432/kms?sslmode=disable
PG_MONITOR_USER=<role member of pg_monitor>
PG_MONITOR_PASSWORD=<password>
```

On the demo nodes the `kms` superuser works. Elsewhere, create a dedicated role on each node (roles are not
replicated):

```sql
CREATE ROLE exporter LOGIN PASSWORD '<password>' IN ROLE pg_monitor;
-- Spock apply errors and replication-set completeness (not readable by pg_monitor)
GRANT USAGE ON SCHEMA spock TO exporter;
GRANT SELECT ON spock.exception_log, spock.replication_set_table TO exporter;
```

Without these grants, postgres_exporter logs a permission error for the two Spock queries, the alerts
`SpockApplyError` and `SpockReplicationSetIncomplete` cannot fire, and `PostgresExporterScrapeError` warns
after 10 minutes.

```bash
# 3. Start the stack: the script connects the containers named in PG_NODE_n_URI to the
#    kms-observability network, then waits for the services and for vmalert
./start-monitoring.sh
```

Open Grafana (`http://localhost:3000`): the *PostgreSQL replication (Spock)* row of the dashboard shows the lag and the link state.

For a real deployment, point `PG_NODE_n_URI` at the nodes (they only need to be reachable from the monitoring
host) and use a role that is a member of `pg_monitor`: a plain role does not see the lag columns of
`pg_stat_replication`. For Galera, create an account with `PROCESS`, `REPLICATION CLIENT` and `SELECT`, and set
`COMPOSE_PROFILES=galera` with `GALERA_NODE_n_ADDR`, `MYSQL_MONITOR_USER` and `MYSQL_MONITOR_PASSWORD`.

### Regions to probe

[`kms-health-targets.yml`](kms-health-targets.yml) lists the `/health?strict=true` URL of each region (file service
discovery, reread every minute). Put each URL between double quotes: without them the `?` makes the list invalid YAML,
and VictoriaMetrics skips the whole file and logs `did not find expected ',' or ']'`. The `kms_cluster` label of an
entry must match the `KMS_CLUSTER` of that region's
OTel collector: the dashboard shows the health and the node count of a region side by side. Without the file filled,
the region health panels and `KmsRegionUnhealthy` have no data.

### Alerts

`vmalert` evaluates [`alert-rules.yml`](alert-rules.yml) every 15 s. No notifier is configured
(`-notifier.blackhole`): the alerts are listed at <http://localhost:8880/vmalert/> and stored as the `ALERTS` series,
which the dashboard displays. To send them to an Alertmanager, replace `-notifier.blackhole` by
`-notifier.url=http://<alertmanager>:9093` in `docker-compose.yml`.

To check an alert on the pgedge pair, disable a subscription on its subscriber node, then enable it again
(`SELECT sub_name FROM spock.subscription;` gives the names):

```sql
SELECT spock.sub_disable('<subscription>');
SELECT spock.sub_enable('<subscription>', true);
```

`SpockReplicationLinkDown` fires on the provider node about 2 minutes after the first statement (the exporter scrape
and the 1-minute `for`) and resolves about a minute after the second. Cutting the network between the nodes instead
takes about 3 minutes, because PostgreSQL notices the dead consumer after `wal_sender_timeout` (60 s by default).
The rules are unit-tested without the stack by `mise run test:obs:alert-rules`.

### Limits

- **No leader panel.** No OpenTelemetry metric tells which node is the leader. The authenticated `GET /cluster/status`
  returns it, but it is not a metric and the stack does not call it.
- **`spock.lag_tracker` is not used.** Its `replication_lag` column is the time since the last applied commit: it grows
  on an idle cluster and stays at 0 bytes while a link is cut. The lag comes from the provider side instead.
- **Two-node Galera without arbitrator.** After an ungraceful stop of one node the other loses the quorum, refuses
  queries and its exporter reports `mysql_up 0` and no `wsrep_*` metric: `GaleraNodeDown` fires for the surviving node.
  Run an arbitrator (`garbd`) in a third site, as the multi-region page recommends.
- **One scrape config per profile.** `replication` and `galera` do not run together in one stack.
- **One OTel collector per region.** The region of a metric is the `kms_cluster` label, set by the `KMS_CLUSTER`
  variable of the collector that received it.
- **With Galera, every region counts the nodes of all regions.** `cluster_nodes` is replicated on Galera, so
  `kms.cluster.nodes` is the same in each region and a node lost anywhere lowers it everywhere. With Spock each region
  counts its own nodes. Checked on two KMS servers, one on each node of a Galera pair: both see 2 nodes and a single
  leader.
- **Custom query.** `--extend.query-path` of `postgres_exporter` is deprecated upstream; the image is pinned in
  `docker-compose.yml`, and the built-in collectors alone still provide the link state and the lag in bytes.
- **Demo transport.** The pgedge image serves PostgreSQL without TLS (`sslmode=disable` above) and the health probe
  does not verify the KMS certificate (`blackbox.yml`): set `sslmode`, `ca_file` and, when the KMS requires it, a
  client certificate outside a demo.

---

## Services and Ports

| Service | Port | Protocol | Description |
|---|---|---|---|
| KMS | `9998` | HTTPS | KMS API (local mode only) |
| OTel Collector | `4317` | gRPC | OTLP traces/metrics reception |
| OTel Collector | `4318` | HTTP | OTLP traces/metrics reception |
| OTel Collector | `8888` | HTTP | Internal metrics (Prometheus exposition) |
| OTel Collector | `13133` | HTTP | Health check endpoint |
| VictoriaMetrics | `8428` (published on `127.0.0.1` only) | HTTP | PromQL API + `remote_write` endpoint |
| Grafana | `3000` | HTTP | Dashboard web interface |
| vmalert | `8880` (published on `127.0.0.1` only) | HTTP | Alert rules state and UI at `/vmalert/` (multi-region profiles only) |

---

## Useful Commands

```bash
# Start the stack (detached)
docker compose up -d

# Stop the stack (data preserved)
docker compose down

# Stop and remove volumes (full reset)
docker compose down -v

# Display container status
docker compose ps

# Follow logs
docker compose logs -f                    # All services
docker compose logs -f otel-collector     # Specific service
docker compose logs -f kms
docker compose logs -f grafana

# Restart a service
docker compose restart otel-collector

# Regenerate TLS certificate
bash generate-demo-cert.sh

# Access Grafana
open http://localhost:3000

# Check OTel Collector health
curl http://localhost:13133

# Check VictoriaMetrics
curl http://localhost:8428/health
```

---

## Troubleshooting

### Grafana Inaccessible

```bash
# Verify the container is running
docker compose ps grafana

# Check logs
docker compose logs grafana

# Check connectivity
curl http://localhost:3000
```

**Solutions**:

- Wait a few seconds on initial startup
- Verify available disk space
- Verify port 3000 is not in use by another service

---

### No Metrics in Grafana

```bash
# Verify OTel Collector
curl http://localhost:13133

# Verify VictoriaMetrics
curl http://localhost:8428/health

# Display OTel Collector logs
docker compose logs otel-collector -n 50
```

**Solutions**:

- Verify that KMS is sending traces to `:4317` (gRPC) or `:4318` (HTTP)
- Verify network connectivity between services
- Wait a few minutes for initial data to arrive

---

### Local KMS Won't Start (`kms-local` mode)

```bash
# Verify certificate exists
ls -la .certs/kms.p12

# If missing, regenerate
bash generate-demo-cert.sh

# Check KMS logs
docker compose logs kms -n 100
```

**Solutions**:

- Ensure `generate-demo-cert.sh` executed without errors
- Verify the `.certs/` folder exists
- Remove volumes and restart: `docker compose down -v && bash generate-demo-cert.sh && docker compose up -d`

---

### Missing Metrics from External KMS

```bash
# Verify KMS points to correct OTLP endpoint
# (host:4317 in gRPC or host:4318 in HTTP)

# Test connectivity with curl (HTTP)
curl -X POST http://localhost:4318/v1/metrics \
  -H "Content-Type: application/json" \
  -d '{}'
```

**Solutions**:

- Verify external KMS OTLP export configuration
- Ensure KMS can reach the host on port 4317/4318
- Check network firewalls and Docker network configurations

---

### Expired or Missing Data

```bash
# Verify retention in .env
echo $METRICS_RETENTION_MONTHS

# Increase retention if needed
# METRICS_RETENTION_MONTHS=24

# Restart to apply changes
docker compose restart victoria-metrics
```

**Note**: Default retention is 12 months. Increasing this value consumes more disk space.
**Note2**: You can freely edit/adapt the dashboard on grafana

---

## Support

For any questions or issues:

1. Consult the [Troubleshooting](#troubleshooting) section above
2. Check logs: `docker compose logs -f`
3. Verify connectivity: `docker compose ps`

---

**Last updated:** February 2026
