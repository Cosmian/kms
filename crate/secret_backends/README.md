# cosmian_kms_secret_backends

Resolves `secret://` URIs found in a TOML configuration (HashiCorp Vault, AWS SSM, Azure Key Vault or
another Eviden KMS). Shared by the KMS server (`kms.toml`) and the clients (`ckms.toml`).

See the [secret backends documentation](../../documentation/docs/configuration/secret_backends.md).
