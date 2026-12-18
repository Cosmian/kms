# Kubernetes — Helm Chart Deployment

Eviden KMS can be deployed on Kubernetes using the bundled Helm chart
(`charts/cosmian-kms/`). The chart supports both FIPS and non-FIPS images, multiple
database backends, and production-grade features such as TLS, autoscaling, network
policies, and pod disruption budgets.

Once the KMS server is running on Kubernetes you can enable the other integrations:

- [KMS Provider Plugin](kms-provider-plugin.md) — etcd Secret encryption
- [Secrets Store CSI Driver Provider](csi-provider.md) — pod-mounted secrets
- [Kubernetes Operator](operator.md) — `KMSSecret` CRD sync

![Helm chart deploys the KMS pod, its database and web UI access on Kubernetes](diagrams/helm_overview.svg)

## Prerequisites

- Kubernetes 1.24+
- Helm 3.8+
- An external PostgreSQL or MySQL database for production/HA deployments

!!! warning
    The default `sqlite` backend is suitable for **single-replica, non-HA** use only.
    For production and high-availability deployments, use `postgresql` or `mysql` with
    an external database. Refer to the [High Availability guide](../../installation/high_availability_mode.md)
    for architecture details.

!!! warning "Audit logging and multiple replicas"
    If you enable audit logging, do not point multiple replicas at the same audit file (e.g. a
    shared PVC). The file backend is not safe for concurrent writers from different pods: only
    one replica will actually log events. Keep audit files per-pod (the chart default) and ship
    them off with a sidecar/log agent, or use the
    [PostgreSQL audit backend](../../configuration/audit-postgresql-backend.md) for a
    single consolidated trail.

## Container images

The KMS container images are published to the GitHub Container Registry (GHCR),
multi-arch (amd64 + arm64), and signed with [Cosign](https://docs.sigstore.dev/):

| Image | Description |
|-------|-------------|
| `ghcr.io/cosmian/kms-fips` | FIPS 140-3 compliant (default) |
| `ghcr.io/cosmian/kms` | Non-FIPS — additional algorithms (Covercrypt, Redis-findex, …) |

## Installing

### Add the Helm repository

The chart is published to GitHub Pages. Add it once and keep it up to date:

```bash
helm repo add cosmian https://cosmian.github.io/kms
helm repo update
```

### Minimal install

```bash
helm install my-kms cosmian/cosmian-kms \
  --set kms.database.type=postgresql \
  --set kms.database.url="postgresql://kms:kms@postgres:5432/kms" \
  --set kms.insecureAllowUnauthenticated=true   # development only
```

The chart binds `0.0.0.0` and the server refuses to start without an authentication method
unless `kms.insecureAllowUnauthenticated=true`. For production, configure authentication
instead (see [Authentication](../../configuration/authentication.md)).

### Choosing the image variant

The chart defaults to the **FIPS** image (`ghcr.io/cosmian/kms-fips`). To use the
non-FIPS image instead:

```bash
helm install my-kms cosmian/cosmian-kms \
  --set image.repository=ghcr.io/cosmian/kms
```

### HSM

The official KMS images (FIPS and non-FIPS) load the vendor PKCS#11 client library of the HSM at
runtime. The vendor HSM models are built for Linux x86_64 only: pin the pod to `amd64` nodes. Keep
the image unmodified and add the HSM through the chart's extension values:

- an **init container** copies the vendor client library from a small image you build from the
  vendor package into an `emptyDir` volume, and the KMS loads it from there through the model's
  library-path environment variable;
- the vendor **configuration and credentials** come from Kubernetes Secrets, mounted with
  `extraVolumes` / `extraVolumeMounts`;
- `extraArgs` sets `--hsm-model`, `--hsm-slot` and `--hsm-admin`, and `extraEnv` passes the slot
  password from a Secret as `KMS_HSM_PASSWORD`.
- with the FIPS image, `command: [env, -u, OPENSSL_CONF, cosmian_kms]` for a vendor library that
  embeds its own OpenSSL and cannot load the image's FIPS `OPENSSL_CONF` (Trustway Proteccio).

The vendor library is upgraded independently of the KMS image, no image holds a secret, and the
chart's default hardening (UID 1000, read-only root filesystem) is kept. The image ships the C++
runtime (`libstdc++.so.6`, `libgcc_s.so.1`) in `/usr/local/cosmian/lib/hsm`, which is on
`LD_LIBRARY_PATH`. If the vendor library needs other libraries outside glibc, copy them next to it
and append that directory to `LD_LIBRARY_PATH`.

| HSM | `--hsm-model` | Library path variable | Vendor configuration | Guide |
| --- | --- | --- | --- | --- |
| Thales Luna | `luna` | `LUNA_PKCS11_LIB` | `Chrystoki.conf` in the directory set by `ChrystokiConfigurationPath` | [Luna on Kubernetes](../../hsm_support/luna.md#kubernetes-helm-chart) |
| Trustway Proteccio | `proteccio` | `PROTECCIO_PKCS11_LIB` | `/etc/proteccio` (read-only); FIPS image: `command` override | [Proteccio on Kubernetes](../../hsm_support/proteccio.md#kubernetes-helm-chart) |
| Trustway Crypt2pay | `crypt2pay` | `CRYPT2PAY_PKCS11_LIB` | `c2p.xml` set by `C2P_CONF`, in a writable, persistent directory | [Crypt2pay on Kubernetes](../../hsm_support/crypt2pay.md#kubernetes-helm-chart) |

### Database configuration

By default the chart deploys with the `sqlite` backend, backed by a
`PersistentVolumeClaim`. For production, set the database type and connection string:

```bash
# PostgreSQL
helm install my-kms cosmian/cosmian-kms \
  --set kms.database.type=postgresql \
  --set kms.database.url="postgresql://kms:kms@postgres:5432/kms"

# MySQL
helm install my-kms cosmian/cosmian-kms \
  --set kms.database.type=mysql \
  --set kms.database.url="mysql://kms:kms@mysql:3306/kms"
```

!!! warning
    Never use `--set kms.database.clearDatabase=true` in production. It wipes the
    database on every pod restart.

### Referencing an existing Secret

To avoid storing database credentials in `values.yaml`, reference an existing
Kubernetes Secret:

```bash
helm install my-kms cosmian/cosmian-kms \
  --set kms.database.type=postgresql \
  --set kms.database.existingSecret=my-db-secret
```

The Secret must contain a `database-url` key. For `redis-findex` backends, a
`redis-master-password` key is also expected.

### Multi-region (active-active)

Run one release per region, each in its own Kubernetes cluster and against that region's
PostgreSQL node, with logical multi-master replication (Spock) between the nodes: see
[Multi-region active-active deployment](../../configuration/database/multi_region.md). Set
`kms.regionRole` to `leader` in one region and `follower` in every other one; the chart renders it
as `KMS_REGION_ROLE`. A follower answers CRL generation and Crypto Officer ceremony activation and
revocation with HTTP 422: send them to the leader region. Every other operation runs locally in
each region, with the exceptions listed in
[Scheduled jobs and cluster coordination](../../configuration/database/multi_region.md#scheduled-jobs-and-cluster-coordination).

Set `kms.multiRegion: true` in every region (the example values do): the chart then refuses an empty
`kms.regionRole`, because a region installed without a role runs as a leader and two leaders both
generate CRLs and activate ceremonies. Neither the chart nor the server can see the other regions, so
nothing else detects a second leader. The chart also refuses a `kms.regionRole` other than `leader` or
`follower`, and `follower` on the `sqlite` and `redis-findex` backends.

The chart ships example values in
[`examples/multi-region/`](https://github.com/Cosmian/kms/tree/develop/charts/cosmian-kms/examples/multi-region)
(`helm pull cosmian/cosmian-kms --untar` also fetches them): `values-leader.yaml` and
`values-follower.yaml` set the role, the PostgreSQL URL from a Secret named `kms-db` (key
`database-url`), two replicas, a `PodDisruptionBudget` with `minAvailable: 1` and a soft
`topologySpreadConstraints` over `topology.kubernetes.io/zone`. The budget keeps one pod up during a
node drain; it does not cover an upgrade, because the default `Recreate` update strategy stops every
pod at once (see `strategy` in [Configuration](#configuration)).

```bash
helm install my-kms cosmian/cosmian-kms -f values-leader.yaml     # leader region
helm install my-kms cosmian/cosmian-kms -f values-follower.yaml   # every other region
```

Authentication, TLS and an identical ceremony secret in every region are configured as for a
single-region release.

## Accessing the web UI

The KMS container serves the bundled web UI on the same port as the KMIP/REST API
(default `9998`), at the application root and its client-side routes (`/login`,
`/sym`, `/rsa`, `/certificates`, etc.). No separate Service or port is required.

The UI is enabled by default (`kms.uiEnabled: true`).

### Local access via port-forward

```bash
kubectl port-forward svc/my-kms-cosmian-kms 9998:9998
# then open http://127.0.0.1:9998
```

### External access

Enable the Ingress or set the Service type to `LoadBalancer`:

```bash
# Ingress
helm install my-kms cosmian/cosmian-kms \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=kms.example.com \
  --set ingress.hosts[0].paths[0].path=/ \
  --set ingress.hosts[0].paths[0].pathType=Prefix

# LoadBalancer
helm install my-kms cosmian/cosmian-kms \
  --set service.type=LoadBalancer
```

!!! tip
    If the KMS is reachable at a hostname other than `localhost`/`127.0.0.1`, add
    that origin to `kms.corsAllowedOrigins` — the browser sends an `Origin` header
    on every API request, and the server rejects requests from origins not in the
    list.

## Configuration

See [`values.yaml`](https://github.com/Cosmian/kms/blob/develop/charts/cosmian-kms/values.yaml)
for the full list of configurable parameters. Key settings:

| Key | Description |
|-----|-------------|
| `image.repository` / `image.tag` | KMS container image; tag defaults to the chart `appVersion` |
| `kms.database.type` | `sqlite`, `postgresql`, `mysql`, or `redis-findex` (non-FIPS only) |
| `kms.database.url` / `kms.database.existingSecret` | Connection string or existing Secret for non-sqlite backends |
| `kms.uiEnabled` | Serve the bundled web UI (default `true`) |
| `kms.multiRegion` | `true` on every release of a multi-region deployment: the chart then requires `kms.regionRole`; default `false` |
| `kms.regionRole` | Role of the region in a multi-region deployment: `leader` or `follower`, rendered as `KMS_REGION_ROLE`; empty (default) for a single region. See [Multi-region](#multi-region-active-active) |
| `kms.tls.enabled` / `kms.tls.existingSecret` | Terminate TLS on the KMS listener using a `kubernetes.io/tls` Secret |
| `kms.corsAllowedOrigins` | Comma-separated CORS allowed origins (required for UI with non-localhost access) |
| `persistence.*` | PVC settings for the `sqlite` backend |
| `ingress.*` | Optional `Ingress` in front of the `Service` |
| `autoscaling.*` | Optional `HorizontalPodAutoscaler` |
| `strategy` | Deployment update strategy; default `type: Recreate` (no two KMS versions at once). Set `type: RollingUpdate` only when the release notes allow mixed versions |
| `podDisruptionBudget.*` | Optional `PodDisruptionBudget` |
| `networkPolicy.*` | Optional `NetworkPolicy` restricting ingress to the KMS port |
| `resources` | CPU/memory requests and limits |
| `extraEnv` / `extraEnvFrom` / `extraArgs` | Escape hatches for settings not covered by a dedicated value (e.g. `--hsm-model`) |
| `initContainers` / `extraVolumes` / `extraVolumeMounts` | Extra init containers and volumes (e.g. HSM client runtime and configuration) |
| `command` | Replaces the image entrypoint; the chart-built args are passed to it (e.g. Proteccio with the FIPS image) |

Every `kms.*` value maps to a `KMS_*` environment variable or CLI flag consumed
directly by the `cosmian_kms` binary. See
[`crate/server/src/config/command_line/`](https://github.com/Cosmian/kms/tree/main/crate/server/src/config/command_line)
in the main repository for the authoritative list.

## Upgrading

```bash
helm repo update
helm upgrade my-kms cosmian/cosmian-kms \
  --set kms.database.type=postgresql \
  --set kms.database.url="postgresql://kms:kms@postgres:5432/kms"
```

The chart stops the running pods before starting the new ones (`strategy.type=Recreate`, the default): upgrading from 5.29.x or earlier to 5.30 does not support mixed versions, whatever the replica count. With `--reuse-values` Helm keeps the previous chart's defaults, so add `--set strategy.type=Recreate` (or scale the Deployment to 0 first). With `Recreate` the chart clears the `rollingUpdate` block Kubernetes defaulted on the existing Deployment, which the API would otherwise reject. See [Upgrading to 5.30](../../installation/upgrading/upgrade_to_5_30.md#before-you-upgrade).

## Uninstalling

```bash
helm uninstall my-kms
```

Uninstalling does not delete the PVC created for the `sqlite` backend. Delete it
manually if the data is no longer needed:

```bash
kubectl delete pvc my-kms-cosmian-kms
```

## Implementation notes

- The chart always passes explicit `--database-type` / `--hostname` / `--port`
  arguments, because the Docker image's entrypoint script only reads
  `$COSMIAN_KMS_CONF` or environment-only configuration when invoked with **zero**
  arguments.
- The container runs as the image's built-in `kms` user (uid/gid `1000`); this is
  pinned explicitly via `podSecurityContext.runAsUser`/`runAsGroup` because the
  image has no `USER` directive of its own (it defaults to root), which Kubernetes
  rejects when `runAsNonRoot: true` is set without a matching UID.
- `KMS_ROOT_DATA_PATH` is pinned to a dedicated `emptyDir` volume
  (`/var/lib/cosmian-kms/workspace`). Its server-side default is a relative path
  resolved against `$HOME`, which is not writable for the container's non-root user.

---

## How the Helm chart is published

On every KMS release tag (`v*`), a GitHub Actions workflow packages the chart with
[`helm/chart-releaser-action`](https://github.com/helm/chart-releaser-action) and
pushes it to a GitHub Pages–hosted Helm repository at
`https://cosmian.github.io/kms`. No manual action is required.
