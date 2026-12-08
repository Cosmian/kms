# Kryoptic

The Kryoptic integration is supported on **Linux (x86_64, aarch64)** and **macOS**.

Kryoptic is a modern PKCS#11 v3.0 software token implementation from Red Hat's latchset project, providing support for OASIS Cryptoki v3.0 features including EdDSA, HKDF key derivation, and message-based authenticated encryption (AEAD).

![The KMS loads the Kryoptic PKCS#11 library, which stores its token in SQLite](diagrams/kryoptic_overview.svg)

## Runtime setup

To use Kryoptic with the KMS, the PKCS#11 shared library and a token configuration file must be provided.

1. Set the library path via the `KRYOPTIC_PKCS11_LIB` environment variable (defaults to `libkryoptic_pkcs11.so` on Linux or `libkryoptic_pkcs11.dylib` on macOS).
2. Set `KRYOPTIC_CONF` to point to a Kryoptic TOML configuration file defining the token slot and SQLite storage:

```toml
[[slots]]
slot = 1
dbtype = "sqlite"
dbargs = "/var/lib/kryoptic/token.sql"
```

## Testing and Out-of-tree Build

Kryoptic 1.5.2 pins `rusqlite = 0.38.0`, which conflicts with the workspace's `libsqlite3-sys` dependency graph. Therefore, the library is built out-of-tree for testing and verification.

To run the complete Kryoptic test suite:

```shell
mise run test:hsm:kryoptic
```

## KMS configuration

At least one slot and its corresponding PIN must be configured.

### Configuration via config file

When using the [TOML configuration file](../configuration/server_configuration_file.md#toml-configuration-file), enable Kryoptic HSM support by setting:

```toml
hsm_model = "kryoptic"
hsm_admin = ["admin"]
hsm_slot = [1]
hsm_password = ["12345678"]
```

### Configuration via command-line

```shell
--hsm-model "kryoptic" \
--hsm-admin "admin" \
--hsm-slot 1 --hsm-password "12345678"
```

## Verify with ckms

Once the KMS runs with the configuration above, prove the integration end to end with the `ckms` CLI: create a sensitive AES-256 key in slot 1, encrypt and decrypt a small file with it, then destroy it. The caller must be listed in `hsm_admin` to create and destroy the key (see [HSM operations](hsm_operations.md#hsm-admin)).

```shell
echo 'ckms HSM check' > verify.txt
ckms sym keys create --sensitive true --algorithm aes --number-of-bits 256 hsm::1::verify
ckms sym encrypt --key-id hsm::1::verify -o verify.enc verify.txt
ckms sym decrypt --key-id hsm::1::verify -o verify.out verify.enc
diff verify.txt verify.out
ckms sym keys destroy --key-id hsm::1::verify
```
