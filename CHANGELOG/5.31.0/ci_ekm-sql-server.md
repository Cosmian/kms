## CI

- New CI unit `windows-ekm-sql-server`: the integration suite of [Cosmian/ekm_sql_server](https://github.com/Cosmian/ekm_sql_server) (SQL Server EKM provider DLL, TDE, `ENCRYPTBYKEY`) runs on `windows-2022` against the freshly built KMS over mTLS, with a SQL Server 2022 Developer installed on the runner. It runs when KMIP routes, operations, middlewares, TLS configuration, `kmip`, `crypto`, `access`, `interfaces`, SQLite `server_database` store or `test_data` change; the provider is pinned to a commit (`$EkmRef` in `.mise/scripts/windows/test_ekm_sql_server.ps1`).

## Bug Fixes

### Windows installers
- The Windows server and `ckms` installers no longer replace the system or user `PATH` with their own directory when it is longer than 1024 characters (an NSIS string limit made `ReadRegStr` return an empty value). The new `add_path_entry.ps1` appends the install directory to the raw registry value.
