# Monitoring Stack — Setup Guide

> This guide walks you through deploying the KMS observability stack step by step.
> For a full reference of OTLP options and metrics, see → [Metrics & Traces (OTLP)](./otlp-telemetry.md)

![Metrics pipeline from the KMS server to Grafana](diagrams/monitoring-setup_metrics-pipeline.svg)

---

## Table of contents

1. [Download](#download)
2. [Prerequisites](#prerequisites)
3. [Local mode — KMS included](#local-mode--kms-included)
4. [External mode — existing KMS](#external-mode--existing-kms)
5. [Explore Grafana](#explore-grafana)
6. [Multi-region monitoring](#multi-region-monitoring)
7. [Proven integrations](#proven-integrations)
8. [Troubleshooting](#troubleshooting)

---

## Architecture overview

The collector bridges KMS OTLP push to VictoriaMetrics remote-write. Grafana
queries VictoriaMetrics directly — it never contacts the KMS server.

---

## Download

The monitoring stack is distributed as a standalone archive containing the Docker Compose file,
configuration templates, and helper scripts.

Download the archive from the [KMS GitHub Releases page](https://github.com/Cosmian/kms/releases/latest)
(`cosmian-kms-monitoring.zip`), or use `wget` with the version you are deploying:

```bash
wget https://package.cosmian.com/kms/<version>/monitoring/cosmian-kms-monitoring.zip
unzip cosmian-kms-monitoring.zip
cd monitoring/
```

Replace `<version>` with the KMS version you are deploying (e.g. `5.31.0`).
The list of available versions is at <https://package.cosmian.com/kms/>.

Alternatively, clone the [KMS repository](https://github.com/Cosmian/kms) and navigate to the
`monitoring/` directory.

---

## Prerequisites

Before getting started, make sure the following tools are installed on your machine.

### Required

- **[Docker Engine](https://docs.docker.com/get-docker/) ≥ 20.10**
  Compose profiles (`COMPOSE_PROFILES`) require Docker Compose **v2** and Docker Engine **20.10+**.
  Verify your version:

  ```bash
  docker --version
  docker compose version
  ```

- **[Docker Compose V2](https://docs.docker.com/compose/)** (included in Docker Desktop 3.4+)
  The stack uses the `docker compose` command (with a space), not the legacy `docker-compose`.

### Local mode only

- **`openssl`** — used by `generate-demo-cert.sh` to generate the demo TLS certificate.
  Verify it is available:

  ```bash
  openssl version
  ```

  > On macOS it is pre-installed. On Linux: `apt install openssl` or `dnf install openssl`.

### External mode only

- Your existing KMS must be configured to export telemetry via OTLP to the collector:

  ```bash
  # gRPC (recommended)
  KMS_OTLP_URL=http://<collector-host>:4317
  # or HTTP
  KMS_OTLP_URL=http://<collector-host>:4318
  ```

  See → [Metrics & Traces (OTLP) — configuration](./otlp-telemetry.md)

### Ports availability

The following ports must be free on the host before starting the stack:

| Port | Service |
|---|---|
| `3000` | Grafana |
| `4317` | OTel Collector (gRPC) |
| `4318` | OTel Collector (HTTP) |
| `8428` | VictoriaMetrics |
| `9998` | KMS *(local mode only)* |

---

## Local mode — KMS included

In this mode, the full stack starts together: KMS, OTel Collector, VictoriaMetrics, and Grafana.
Use this mode for local development or to evaluate the stack end-to-end.

All files referenced below (`docker-compose.yml`, `.env`, `generate-demo-cert.sh`) are located in the
`monitoring/` directory of the KMS repository. Navigate there first:

```bash
cd monitoring/
```

### 1. Configure `.env`

Open the `.env` file — this is the **only file you need to edit**.

Make sure the following values are set:

```ini
# ── KMS Mode / Docker profiles ───────────────────────────────────
COMPOSE_PROFILES=kms-local
KMS_MODE=local

# ── TLS certificate password (required in local mode; used by generate-demo-cert.sh) ─
KMS_P12_PASSWORD=<choose-a-strong-password>

# ── KMS topology metadata ────────────────────────────────────────
KMS_CLUSTER=cosmian-kms-local

# ── Metadata for metrics/traces ──────────────────────────────────
KMS_VERSION=5.29.0
ENVIRONMENT=demo

# ── Grafana ──────────────────────────────────────────────────────
# Required: the stack refuses to start without a Grafana password
GRAFANA_ADMIN_USER=demo
GRAFANA_ADMIN_PASSWORD=<choose-a-strong-password>

# ── Metrics retention (VictoriaMetrics, in months) ───────────────
METRICS_RETENTION_MONTHS=12
```

> ✏️ **Screenshot placeholder** — `.env` file open in editor, `COMPOSE_PROFILES` and `KMS_MODE` highlighted.

### 2. Generate the demo TLS certificate

The KMS container requires a PKCS#12 certificate to serve its API over TLS.
The provided script generates a self-signed certificate valid for 10 years,
using the password defined in `KMS_P12_PASSWORD`:

```bash
bash generate-demo-cert.sh
```

Expected output:

```text
Generating a 4096 bit RSA private key
.............................................++++
.............................................++++
.............................................++++
writing new private key to './certs/kms-demo.key'
-----
PKCS#12 demo certificate generated at: ./certs/kms.p12
Password: <value of KMS_P12_PASSWORD>
```

> ⚠️ This certificate is for **demo purposes only**. Do not use it in production.

### 3. Start the stack

```bash
docker compose up -d
```

Docker will pull the required images and start all containers.
On first run, this may take a minute depending on your network speed.

```text
[+] Running 8/8
 ✔ Network kms-observability           Created
 ✔ Volume monitoring_victoria-data     Created
 ✔ Volume monitoring_grafana-data      Created
 ✔ Volume monitoring_kms-data          Created
 ✔ Container otel-collector            Started
 ✔ Container cosmian-kms               Started
 ✔ Container victoria-metrics          Started
 ✔ Container grafana                   Started
```

### 4. Verify the stack is healthy

```bash
docker compose ps
```

All containers should show `Up` or `Up (healthy)`:

```text
NAME                STATUS
kms                 Up (healthy)
otel-collector      Up
victoria-metrics    Up
grafana             Up (healthy)
```

You can also check the OTel Collector health endpoint:

```bash
curl http://localhost:13133
```

Expected response: `{"status":"Server available"}`

---

## External mode — existing KMS

Use this mode when you already have a running KMS instance and only want to attach
the observability stack to it.

All files referenced below are located in the `monitoring/` directory of the KMS repository.
Navigate there first:

```bash
cd monitoring/
```

### 1. Configure `.env`

Only a few lines change compared to local mode:

```diff
-COMPOSE_PROFILES=kms-local
-KMS_MODE=local
+COMPOSE_PROFILES=
+KMS_MODE=external

-# KMS_P12_PASSWORD is not needed in external mode
-KMS_P12_PASSWORD=<choose-a-strong-password>

 KMS_CLUSTER=cosmian-kms-local
 KMS_VERSION=5.29.0
-ENVIRONMENT=demo
+ENVIRONMENT=production

 GRAFANA_ADMIN_USER=demo
 GRAFANA_ADMIN_PASSWORD=<choose-a-strong-password>
 METRICS_RETENTION_MONTHS=12
```

The complete file is `monitoring/.env.example`.

### 2. Point your KMS to the collector

On your existing KMS, enable OTLP export toward the collector host:

```bash
# via environment variable
KMS_OTLP_URL=http://<collector-host>:4317

# or via CLI argument
./cosmian_kms_server --otlp http://<collector-host>:4317 --enable-metering
```

> If the KMS runs on the same machine as the stack, use `http://localhost:4317`.

### 3. Start the stack (without KMS)

```bash
docker compose up -d
```

With `COMPOSE_PROFILES` left empty, Docker Compose will start only
OTel Collector, VictoriaMetrics, and Grafana — the KMS container is skipped.

### 4. Verify the stack is healthy

```bash
docker compose ps
```

Expected output (no `kms` container):

```text
NAME                STATUS
otel-collector      Up
victoria-metrics    Up
grafana             Up (healthy)
```

Verify the collector is receiving data from your KMS:

```bash
# Check that otelcol_receiver_accepted_spans is incrementing
curl -s http://localhost:8888/metrics | grep otelcol_receiver_accepted_spans
```

Or open `http://localhost:8888/metrics` in a browser; the output contains lines such as:

```text
# HELP otel_traces_span_metrics_calls_total
# TYPE otel_traces_span_metrics_calls_total counter
# HELP otel_traces_span_metrics_duration_milliseconds
# TYPE otel_traces_span_metrics_duration_milliseconds histogram
```

---

## Explore Grafana

Once the stack is running, open Grafana in your browser:

```text
http://localhost:3000
```

Login with:

| Field | Value |
|---|---|
| Username | value of `GRAFANA_ADMIN_USER` in `.env` (default: `demo`) |
| Password | value of `GRAFANA_ADMIN_PASSWORD` in `.env` (required, no default) |

![monitor05](images/monitor-05.png)

Pre-provisioned dashboards are available under **Dashboards → Browse**:

![monitor06](images/monitor-06.png)

After few seconds metrics will be available

![monitor07](images/monitor-07.png)

The dashboard *Cosmian KMS* starts with an overview (regions up, nodes up, error rate, average latency, active keys, keys
expiring within 7 days, firing alerts, replication lag), then one section per question: KMIP operations, users and
permissions, keys and objects, errors, performance, multi-region and details. The *Region* and *Node* variables filter
every panel fed by KMS metrics. See the
[stack README](https://github.com/Cosmian/kms/blob/develop/monitoring/README.md#dashboard) for the panels and the points
to know (latencies are averages, users are shown as a hash, client errors are counted).

---

## Multi-region monitoring

For a [multi-region deployment](database/multi_region.md), the stack can also watch the database
replication and the health of every region. Run it in [external mode](#external-mode--existing-kms) and
enable one compose profile in `.env`:

| `COMPOSE_PROFILES` | Database | Added to the stack |
|---|---|---|
| `replication` | PostgreSQL with Spock | one `postgres_exporter` per node, a blackbox health probe, `vmalert` |
| `galera` | MySQL Galera | one `mysqld_exporter` per node, a blackbox health probe, `vmalert` |

The two profiles are mutually exclusive, and without one of them the stack is unchanged.

```env
COMPOSE_PROFILES=replication
KMS_MODE=external
PG_NODE_1_URI=pg-region-a:5432/kms?sslmode=verify-full
PG_NODE_2_URI=pg-region-b:5432/kms?sslmode=verify-full
PG_MONITOR_USER=<role member of pg_monitor>
PG_MONITOR_PASSWORD=<password>
```

List the regions to probe in `kms-health-targets.yml`: the `/health?strict=true` URL of each one, with the
`kms_cluster` label equal to the `KMS_CLUSTER` of the OTel collector of that region.

The dashboard gets a *Multi-region* section (region health, KMS nodes seen by each region, firing alerts, replication
lag and link state) and these alerts are evaluated by `vmalert` every 15 seconds:

| Alert | Fires when |
|---|---|
| `KmsRegionUnhealthy` | the strict health probe of a region fails for 1 minute |
| `KmsClusterNodeLost` | a region reports fewer KMS nodes than its maximum over the last hour, for 2 minutes |
| `PostgresNodeDown` / `GaleraNodeDown` | a database node cannot be scraped for 1 minute |
| `SpockReplicationLinkDown` | the replication slot of a Spock link has no consumer for 1 minute |
| `SpockReplicationLagBytesHigh` / `SpockReplicationLagSecondsHigh` | the lag stays above 10 MB / 30 s for 5 minutes |
| `GaleraNodeNotSynced` | a node is not in state *Synced* for 5 minutes |
| `GaleraClusterSizeDropped` | the cluster has fewer nodes than its maximum over the last hour, for 2 minutes |
| `GaleraFlowControlPaused` | flow control pauses replication more than 10 % of the time, for 5 minutes |

No notifier is configured: the alerts are listed at `http://localhost:8880/vmalert/`. The services, the
variables, the limits (no KMS leader metric yet, two-node Galera without arbitrator) and a way to test an alert are
in the [monitoring README](https://github.com/Cosmian/kms/blob/develop/monitoring/README.md#multi-region-monitoring).

---

## Proven integrations

All tests use the product's official Docker image and fail if no evidence is found. These
products consume KMS metrics, not audit events; see [SIEM integration](./siems.md) for audit
event integrations.

| Product | Role | What is proven |
|---|---|---|
| **OpenTelemetry Collector** | Metrics pipeline | KMS gRPC OTLP push received; KMS metric lines confirmed on Prometheus endpoint (count varies by version) |
| **VictoriaMetrics** | Metrics backend | Receives KMS metrics from OTel Collector via remote_write |
| **Grafana** | Dashboarding | Full monitoring stack operational; `/api/health` returns `database=ok` |
| **Prometheus** (`promtool`) | Alert rules | `alert-rules.yml` is valid and each multi-region alert fires, or stays silent, on its unit-test series (`mise run test:obs:alert-rules`) |

---

## Troubleshooting

### Containers not starting

```bash
docker compose logs -f otel-collector
docker compose logs -f kms          # local mode only
```

### No data in Grafana dashboards

1. Confirm the OTel Collector is up:

   ```bash
   curl http://localhost:13133
   ```

2. Confirm VictoriaMetrics is receiving data:

   ```bash
   curl http://localhost:8428/health
   ```

3. Check that your KMS is sending OTLP — look for incoming spans in collector logs:

   ```bash
   docker compose logs otel-collector | grep "traces"
   ```

### KMS container fails to start (local mode)

Verify the certificate was generated:

```bash
ls -la .certs/kms.p12
```

If missing, re-run:

```bash
bash generate-demo-cert.sh
```

### Port conflict

If a port is already in use, identify the process:

```bash
# macOS / Linux
lsof -i :<port>

# Windows
netstat -ano | findstr :<port>
```

Then either stop the conflicting process or edit the port mapping in `docker-compose.yml`.

---

> For a complete reference of all OTLP options, log levels, and pipeline internals,
> see → [Metrics & Traces (OTLP)](./otlp-telemetry.md)
