## Features

- Helm chart: optional `strategy` value rendered as the Deployment update strategy (default unchanged, Kubernetes `RollingUpdate`); use `strategy.type=Recreate` for upgrades that cannot run two KMS versions at once ([#1548](https://github.com/Cosmian/kms/issues/1548)).

## Documentation

- Upgrade guides: failed 5.30 starts on PostgreSQL leave lifecycle triggers behind, restoring a backup after live traffic resurrects revoked/destroyed keys (replay the audit log, keep audit in a dedicated database), and Helm multi-replica upgrades need `Recreate` ([#1548](https://github.com/Cosmian/kms/issues/1548)).
