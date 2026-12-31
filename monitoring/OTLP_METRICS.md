# OTLP Metrics Integration

Cosmian KMS exports metrics via OpenTelemetry Protocol (OTLP) over gRPC. This allows you to send metrics directly to any OTLP-compatible backend without exposing an HTTP endpoint.

## Architecture

```mermaid
flowchart LR
    kms["KMS Server"]
    collector["OTLP Collector"]
    jaeger["Jaeger"]
    cloud["Cloud Provider"]
    custom["Custom Backend"]
    kms -->|"OTLP/gRPC (port 4317)"| collector
    collector --> jaeger
    collector --> cloud
    collector --> custom
```

## Configuration

### Enable OTLP Metrics in KMS

Configure the OTLP endpoint in your `kms.toml`:

```toml
[logging]
# OTLP endpoint for metrics export
otlp = "http://localhost:4317"
```

Or via environment variable:

```bash
export KMS_OTLP_URL="http://localhost:4317"
export KMS_ENABLE_METERING="true"
```

Or via command-line flag:

```bash
cosmian_kms --otlp http://localhost:4317 --enable-metering
```

### Metrics Export Behavior

- **Automatic**: Metrics are automatically sent when `otlp` URL is configured
- **Interval**: Metrics are pushed every 30 seconds
- **Protocol**: gRPC transport (OTLP/gRPC)
- **No HTTP endpoint**: KMS does not expose any HTTP `/metrics` endpoint

## Quick Start with Docker

### 1. Start the OTLP Stack

```bash
# Start OTLP Collector and Jaeger
docker compose --profile otel-test up -d otel-collector jaeger
```

This starts:

- **OTLP Collector** on host ports 14317 (gRPC) and 14318 (HTTP)
- **Collector Prometheus export** on <http://localhost:18889/metrics>
- **Jaeger UI** on <http://localhost:16686>

### 2. Start KMS with OTLP

```bash
# Configure KMS to send metrics to OTLP Collector
cosmian_kms --otlp-url http://localhost:4317 \
            --database-type sqlite \
            --sqlite-path /tmp/kms-data
```

### 3. View Metrics

- **Jaeger UI**: <http://localhost:16686> (metrics and traces)
- **Collector /metrics**: <http://localhost:18889/metrics>

## Available Metrics

The server exposes the following instruments via OTLP, as implemented in `crate/server/src/core/otel_metrics.rs`.

### KMIP Operations

| Metric                               | Type          | Labels              |
| ------------------------------------ | ------------- | ------------------- |
| `kms.kmip.operations.total`          | counter       | `operation`, `outcome` |
| `kms.kmip.operations.per_user.total` | counter       | `operation`, `user` |
| `kms.kmip.operation.duration`        | histogram (s) | `operation`         |

`outcome`: `success` · `error`

> **Note:** The `user` label in `kms.kmip.operations.per_user.total` and `kms.permissions.granted.per_user.total` is a truncated SHA-256 hash of the identity string extracted by the authentication middleware (e.g. an OAuth subject, email address, or service-account identifier), not the raw value. The hash is deterministic (the same user always produces the same label, so per-user trend/cardinality analysis still works) but non-reversible, so it cannot be used to identify a real user from the OTLP backend alone. The authoritative record of which user performed which operation is the audit log, not OTEL metrics.

### Users & Permissions

| Metric                                   | Type            | Labels                    |
| ---------------------------------------- | --------------- | ------------------------- |
| `kms.active.users`                       | up-down counter | —                         |
| `kms.permissions.granted.per_user.total` | counter         | `user`, `permission_type` |
| `kms.permissions.granted.total`          | counter         | —                         |

### Database Metrics

| Metric                            | Type          | Labels                            |
| --------------------------------- | ------------- | --------------------------------- |
| `kms.database.operations.total`   | counter       | `operation`, `backend`, `outcome` |
| `kms.database.operation.duration` | histogram (s) | `operation`, `backend`, `outcome` |

`backend`: `sqlite` · `postgresql` · `mysql` · `redis` — `outcome`: `success` · `error`

### HTTP Metrics

| Metric                      | Type          | Labels                     |
| --------------------------- | ------------- | -------------------------- |
| `kms.http.requests.total`   | counter       | `method`, `path`, `status` |
| `kms.http.request.duration` | histogram (s) | `method`, `path`, `status` |

### Server Health

| Metric                   | Type                   | Labels       |
| ------------------------ | ---------------------- | ------------ |
| `kms.server.uptime`      | counter (monotonic, s) | —            |
| `kms.server.start_time`  | up-down counter        | —            |
| `kms.active.connections` | up-down counter        | —            |
| `kms.errors.total`       | counter                | `error_type` |

### Objects & Keys

| Metric                         | Type  | Labels                                         |
| ------------------------------ | ----- | ---------------------------------------------- |
| `kms.objects.total`            | gauge | —                                              |
| `kms.keys.active.count`        | gauge | `object_type`, `algorithm`, `key_length`, `state` |
| `kms.keys.expiring_soon.count` | gauge | `days_until_expiry` (`7` · `30` · `90`)        |

`kms.keys.active.count` counts the **non-destroyed** key objects (SymmetricKey, PrivateKey,
PublicKey, SplitKey) in every non-terminal state: PreActive, Active, Deactivated, Compromised.
One series is emitted per combination of:

- `object_type`: `SymmetricKey` · `PrivateKey` · `PublicKey` · `SplitKey`
- `algorithm`: the KMIP `CryptographicAlgorithm` (`AES`, `RSA`, `ECDSA`, …)
- `key_length`: the KMIP `CryptographicLength` in bits
- `state`: the KMIP `State`

A dimension that is not set on the object is labelled `unknown`. HSM keys report only
`object_type` and `algorithm` (AES, RSA, EC); other HSM objects are labelled `Unknown`.
Beyond 1000 distinct combinations, the remaining keys are folded into one series whose labels
are all `__overflow__`, so the total stays exact. A combination that disappears (for example
when its last key is destroyed) is set to `0` instead of keeping its last value.

Use `sum(kms_keys_active_count)` for the total, and `sum by (algorithm)` (or any label) for a
breakdown.

`kms.keys.expiring_soon.count` counts the PreActive and Active keys whose `DeactivationDate`
falls within the next 7, 30 or 90 days (`days_until_expiry` label). The windows are
cumulative: a key expiring in 3 days is counted in all three series. Keys stored in an HSM are
not counted.

Both key gauges are refreshed by the metrics cron (`metrics_count_interval_secs`) and seeded at
server startup. With the Redis-findex backend they are computed from a full scan cached by the
5-minute reconcile, so they can lag by up to 5 minutes.

`kms.keys.active.count` has no series until the first key exists; use
`sum(kms_keys_active_count) or vector(0)` to display 0 on an empty KMS.

### Tagging keys for reporting

Metric labels are restricted to enumerated KMIP values to keep the number of series bounded.
Organisational metadata (ticket number, environment, team, application) belongs on the keys
themselves, as KMIP vendor attributes, where reporting and inventory tools can filter on it:

```bash
# Value is hex-encoded: 70726f64756374696f6e = "production"
ckms attributes set --id <KEY_ID> \
  --vendor-identification acme \
  --attribute-name environment \
  --attribute-value 70726f64756374696f6e
ckms attributes get --id <KEY_ID>
```

These attributes are never exported as metric labels.

### Cluster

| Metric                                | Type    | Labels |
| ------------------------------------- | ------- | ------ |
| `kms.cluster.nodes`                   | gauge   | —      |
| `kms.cluster.is_leader`               | gauge   | —      |
| `kms.region.is_leader`                | gauge   | —      |
| `kms.region.creation_conflicts.total` | counter | —      |

`kms.cluster.nodes` is the number of nodes with a heartbeat in the last 15 s, refreshed every 5 s.

`kms.cluster.is_leader` is `1` on the node that `GET /cluster/status` shows as leader and `0` on the others, refreshed
every 5 s. That leader is for display only: no job and no request depends on it. It is `0` with Redis with Findex,
which has no heartbeat.

`kms.region.is_leader` is `1` when the server runs in the leader region (`region_role = leader`, the default) and `0`
in a follower region. Only the leader region generates CRLs, activates or revokes Crypto Officer ceremonies, and runs
key auto-rotation. It is set when the server starts.

`kms.region.creation_conflicts.total` counts the objects created with the same UID in two regions (for example by two
leaders rotating the same key) whose discarded row the server published as a Deactivated copy (PostgreSQL with Spock
only). Any increase means a split brain: the error log names the contested and copy UIDs, and the data encrypted with
the copy must be re-encrypted (see [multi_region.md](../documentation/docs/configuration/database/multi_region.md#objects-created-with-the-same-uid-in-two-regions)).

### Cache

| Metric                       | Type    | Labels                |
| ---------------------------- | ------- | --------------------- |
| `kms.cache.operations.total` | counter | `operation`, `result` |

### HSM

| Metric                     | Type    | Labels                   |
| -------------------------- | ------- | ------------------------ |
| `kms.hsm.operations.total` | counter | `operation`, `hsm_model`, `outcome` |

## OTLP Collector Configuration

The `otel-collector-config.yaml` receives metrics from KMS and forwards to backends:

```yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317

exporters:
  otlp:
    endpoint: ${env:OTLP_ENDPOINT} # Forward to Jaeger, etc.

service:
  pipelines:
    metrics:
      receivers: [otlp]
      processors: [resource, batch]
      exporters: [otlp, debug]
```

## Cloud Provider Integration

### Send to Datadog

```bash
# Configure OTLP Collector to export to Datadog
export DD_SITE="datadoghq.com"
export DD_API_KEY="your-api-key"

# Update otel-collector-config.yaml
exporters:
  datadog:
    api:
      key: ${env:DD_API_KEY}
      site: ${env:DD_SITE}
```

### Send to New Relic

```bash
export NEW_RELIC_LICENSE_KEY="your-license-key"

# Update otel-collector-config.yaml
exporters:
  otlp:
    endpoint: otlp.nr-data.net:4317
    headers:
      api-key: ${env:NEW_RELIC_LICENSE_KEY}
```

### Send to Grafana Cloud

```bash
export GRAFANA_INSTANCE_ID="your-instance-id"
export GRAFANA_API_KEY="your-api-key"

# Update otel-collector-config.yaml
exporters:
  otlp:
    endpoint: otlp-gateway-${GRAFANA_INSTANCE_ID}.grafana.net:4317
    headers:
      authorization: "Bearer ${GRAFANA_API_KEY}"
```

## Production Deployment

### Security Best Practices

1. **Forward over TLS from a local collector**: the server has no OTLP TLS transport (`https://` endpoints are
   rejected at startup), so point it at a collector on the same host or pod and let the collector export over TLS:

```toml
[logging]
otlp = "http://localhost:4317"
otlp_allow_insecure = true
```

1. **Authentication**: Configure API keys in OTLP Collector:

```yaml
exporters:
  otlp:
    headers:
      authorization: "Bearer ${API_TOKEN}"
```

1. **Network isolation**: Run OTLP Collector in private network

### High Availability

Deploy multiple OTLP Collectors with load balancing:

```toml
[logging]
otlp = "http://otlp-lb.internal:4317" # private network only; requires otlp_allow_insecure = true
otlp_allow_insecure = true
```

## Troubleshooting

### No metrics appearing

1. **Check KMS logs** for OTLP connection errors:

   ```bash
   cosmian_kms --log-level debug
   ```

2. **Check Collector logs**:

```bash
docker compose --profile otel-test logs -f otel-collector
```

### Metrics export errors

- Ensure `otlp` URL is correct in configuration
- Check network connectivity to OTLP Collector
- Verify Collector has correct exporters configured

## Files Reference

| File                                    | Purpose                                           |
| --------------------------------------- | ------------------------------------------------- |
| `otel-collector-config.yaml`            | OTLP Collector configuration                      |
| `docker-compose.yml`                    | Local development stack (use profile `otel-test`) |
| `crate/server/src/core/otel_metrics.rs` | Metrics instruments and recording helpers         |

## Differences from HTTP /metrics Endpoint

**Previous Architecture** (Removed):

- KMS exposed HTTP `/metrics` endpoint
- External scrapers pulled metrics
- Security concerns with exposed endpoint

**Current Architecture**:

- KMS pushes metrics via OTLP
- No HTTP endpoint exposure
- More secure and flexible
- Cloud-native standard

## Additional Resources

- [OpenTelemetry documentation](https://opentelemetry.io/docs/)
- [OTLP specification](https://opentelemetry.io/docs/specs/otlp/)
- [Jaeger documentation](https://www.jaegertracing.io/docs/)
- [Grafana documentation](https://grafana.com/docs/)
- [Cosmian KMS metrics reference](https://docs.cosmian.com/key_management_system/configuration/otlp-telemetry.html)
- [Cosmian KMS monitoring documentation](https://docs.cosmian.com/key_management_system/configuration/monitoring-setup.html)
