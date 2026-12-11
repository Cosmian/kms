## Features

- Metrics: new OpenTelemetry gauges `kms.cluster.is_leader` (1 on the node shown as leader by `GET /cluster/status`, refreshed every 5 s) and `kms.region.is_leader` (1 when `region_role = leader`), so a dashboard or an alert can tell which node and which region is the leader ([#1708](https://github.com/Cosmian/kms/issues/1708)).
