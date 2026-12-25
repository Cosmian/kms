# cosmian-kms

Helm chart for deploying [Eviden KMS](https://github.com/Cosmian/kms) — a FIPS 140-3
compliant Key Management System implementing KMIP 2.1/1.4 — on Kubernetes.

## Documentation

Full installation guide, configuration reference, and publishing instructions are
available in the [Kubernetes (Helm) documentation](https://docs.cosmian.com/key_management_system/integrations/kubernetes/helm.html).

## Quick start

```bash
# Default: FIPS image with sqlite backend
helm install my-kms ./charts/cosmian-kms

# Production: PostgreSQL backend
helm install my-kms ./charts/cosmian-kms \
  --set kms.database.type=postgresql \
  --set kms.database.url="postgresql://kms:kms@postgres:5432/kms"

# Non-FIPS image
helm install my-kms ./charts/cosmian-kms \
  --set image.repository=ghcr.io/cosmian/kms
```

The chart defaults to `kms.insecureAllowUnauthenticated=false` and refuses to start on its non-loopback bind without authentication. Configure authentication for production; only for development, pass `--set kms.insecureAllowUnauthenticated=true` to the examples above.

HSM: for Thales Luna (Luna Client from an init container, configuration from Secrets), see the
[Luna HSM documentation](../../documentation/docs/hsm_support/luna.md#kubernetes-helm-chart).

Multi-region active-active: [`examples/multi-region/`](examples/multi-region/) holds the values of a
leader and of a follower region (`kms.regionRole`); see the
[Helm documentation](https://docs.cosmian.com/key_management_system/integrations/kubernetes/helm.html).

## Source files

- [`values.yaml`](values.yaml) — all configurable parameters and defaults
- [`templates/`](templates/) — Kubernetes resource templates
- [`Chart.yaml`](Chart.yaml) — chart metadata
