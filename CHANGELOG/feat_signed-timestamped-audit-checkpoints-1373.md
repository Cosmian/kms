## Features

### Configuration

- `cosmian_kms configure` now has an audit step (inside step 8, "Logging and audit configuration"): it enables the audit log, selects the file or PostgreSQL backend, and configures signed checkpoints (signing key UID, event and time intervals, optional RFC 3161 TSA URL, validated like the server does).
