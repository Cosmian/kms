## Features

### Clients
- `secret://` URIs work in `ckms.toml` for `ckms`, the PKCS#11 library and the CNG KSP. The backend is selected with `CKMS_SECRET_BACKEND` (`vault | aws-ssm | azure-kv | cosmian-kms`), with the same credential environment variables as the server. Values are resolved in memory and never written back to the file.
- PKCS#11: the `C_Login` PIN accepts `<user>:<password>` when `[http_config.cosmian_conf]` is set; the library logs in to the Auth Verifier and uses the JWT it issues (Oracle TDE `IDENTIFIED BY "user:password"`). A PIN without `:` is still a JWT.

### Server
- The `secret://` resolver moves to the new crate `cosmian_kms_secret_backends`, shared with the clients. Server flags and environment variables are unchanged.

## Testing

- Server: Locate by KMIP `Name` for an RSA key pair and an AES key created as the EKM SQL Server provider does.
- `ckms`: unit tests of secret resolution, end-to-end tests with the `cosmian-kms` backend (`ckms` and `ckms pkcs11 verify`), provider tests of the PIN modes, and an Auth Verifier login test run by `mise run test:ui:auth`.

## Documentation

- Secret backends: client configuration section. Oracle TDE: Auth Verifier login/password. MS SQL Server EKM: credential modes and key names (provider 0.2.0).
