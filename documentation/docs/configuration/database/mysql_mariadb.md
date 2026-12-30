# MySQL, MariaDB, or Percona XtraDB Cluster

The KMS supports MySQL-compatible databases including MySQL, MariaDB, and Percona XtraDB Cluster.
All use the same configuration with `database-type=mysql`.

The server must be MySQL 8.0.4 or later, or MariaDB 10.6 or later: every object write uses `JSON_TABLE`. On an older server the KMS starts but every object write fails.

![MySQL, MariaDB and Percona XtraDB Cluster as the KMS database](diagrams/mysql_mariadb_overview.svg)

!!! note Clustering Support
    As of version 5.13.0, the KMS schema includes PRIMARY KEY constraints on all tables,
    making it fully compatible with:

    - **Percona XtraDB Cluster** (with `pxc_strict_mode=ENFORCING`)
    - **MariaDB Galera Cluster**
    - Any MySQL clustering solution requiring PRIMARY KEYs for replication

=== "kms.toml"

    ```toml
    [db]
    database_type = "mysql"
    database_url = "mysql://kms_user:kms_password@mysql-server:3306/kms"
    ```

=== "Command line arguments"

    ```sh
    --database-type=mysql \
    --database-url=mysql://kms_user:kms_password@mysql-server:3306/kms
    ```

For certificate authentication, see [MySQL / MariaDB TLS / mTLS](./tls_mtls.md#mysql--mariadb-tls--mtls).

## See also

- [Databases overview](./configuration.md)
- [TLS / mTLS](./tls_mtls.md#mysql--mariadb-tls--mtls)
- [MySQL with Galera](./multi_region.md#mysql-with-galera)
