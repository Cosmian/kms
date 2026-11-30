# PostgreSQL

![KMS connecting to a dedicated PostgreSQL database and user](diagrams/postgresql_overview.svg)

=== "kms.toml"

    ```toml
    [db]
    database_type = "postgresql"
    database_url = "postgres://kms_user:kms_password@pgsql-server:5432/kms"
    ```

=== "Command line arguments"

    ```sh
    --database-type=postgresql \
    --database-url=postgres://kms_user:kms_password@pgsql-server:5432/kms
    ```

!!!info "Setting up a PostgreSQL database"
    Before running the server, a dedicated database with a dedicated user should be created on the PostgreSQL instance.
    These sample instructions create a database called `kms` owned by a user `kms_user` with password `kms_password`:

    1. Connect to psql under user `postgres`

        ```sh
        sudo -u postgres psql  # or `psql -U postgres`
        ```

    2. Create user `kms_user` with password `kms_password`

        ```psql
        create user kms_user with encrypted password 'kms_password';
        ```

    3. Create database `kms` under owner `kms_user`

        ```psql
        create database kms owner=kms_user;
        ```

## See also

- [Databases overview](./configuration.md)
- [PostgreSQL high availability](./postgresql_ha.md)
- [Multi-region active-active PostgreSQL](./postgresql_multi_region.md)
- [TLS / mTLS](./tls_mtls.md#postgresql-tls--mtls)
