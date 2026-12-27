## Features

- Monitoring: redesign of the Grafana dashboard *Cosmian KMS* ([#1709](https://github.com/Cosmian/kms/issues/1709)). An overview row (regions, nodes, error rate, latency, active keys, expiring keys, alerts, replication lag) and one section per question: KMIP operations, users and permissions, keys and objects (inventory, expiry, automatic rotation), errors (failed calls, calls and failure ratio by operation), performance and multi-region. The *Region* and *Node* variables filter every panel fed by KMS metrics. It shows the 12 metric families that no panel displayed before.

## Bug Fixes

- Monitoring: the *Active keys* panel no longer counts a key once per node and per replicating region: the largest view of each region is shown instead of the sum.
