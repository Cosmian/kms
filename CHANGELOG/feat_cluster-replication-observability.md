## Features

- Monitoring: multi-region profiles `replication` (PostgreSQL/Spock) and `galera` (MySQL Galera) for the monitoring stack — database exporters, a strict health probe of every KMS region, `vmalert` and 10 alert rules (region unhealthy, node lost, replication link down, replication lag, Galera node/cluster state, flow control), plus a *Multi-region* section in the Grafana dashboard ([#1665](https://github.com/Cosmian/kms/issues/1665)). The default stack is unchanged.

## CI

- Add `test:obs:alert-rules`: validates the alert rules and runs their `promtool` unit tests with the official Prometheus image.
