## CI

- New CI unit `windows-ekm-sql-server`: the integration suite of [Cosmian/ekm_sql_server](https://github.com/Cosmian/ekm_sql_server) (SQL Server EKM provider DLL, TDE, `ENCRYPTBYKEY`) runs on `windows-2022` against the freshly built KMS over mTLS, with a SQL Server 2022 Developer installed on the runner. It runs when KMIP routes, operations, middlewares, TLS configuration, `kmip`, `crypto`, `access`, `interfaces`, SQLite `server_database` store or `test_data` change; the provider is tracked at `main` (`$EkmRef` in `.mise/scripts/windows/test_ekm_sql_server.ps1`).
