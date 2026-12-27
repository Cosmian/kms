## Documentation

- Multi-region: document that two KMS servers starting at the same time on two Galera nodes can stop with `ERROR 1213` at startup, and that a supervisor restart (systemd, Kubernetes) recovers it.
