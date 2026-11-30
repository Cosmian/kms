# Databases

By default, the server runs using a [SQLite](https://www.sqlite.org/) database, but it can be configured to use a choice
of databases: SQLite encrypted, [PostgreSQL](https://www.postgresql.org/), [MariaDB](https://mariadb.org/),
[MySQL](https://www.mysql.com/), and [Percona XtraDB Cluster](https://www.percona.com/software/mysql-database/percona-xtradb-cluster),
as well as [Redis](https://redis.io/), using the [Redis-with-Findex](./redis.md) configuration.

![KMS server and the database backends it can use](diagrams/configuration_overview.svg)

## Selecting the database

All databases, except SQLite, can be used in a high-availability setup.

The **SQLite** database can serve high loads and millions of objects, and is very suitable
for scenarios that do not demand high availability.

## Connection Workflow

The following sequence diagram illustrates how the Eviden KMS connects to its backing database backend, initializes pools and schema verification, and processes client requests end-to-end:

![SQL connection pool: server startup and an end-to-end operation](diagrams/configuration_pool-lifecycle.svg)

## Configuring the database

The database parameters may be configured either:

- the [TOML configuration file](../server_configuration_file.md)
- or the [arguments passed to the server](../server_cli.md) on the command line.

## Database pages

| Page | Content |
| ---- | ------- |
| [SQLite](./sqlite.md) | Default backend configuration |
| [PostgreSQL](./postgresql.md) | Connection settings and database setup |
| [PostgreSQL high availability](./postgresql_ha.md) | Multi-host URLs, standby behaviour, HA managers, failover retry |
| [Multi-region active-active PostgreSQL](./postgresql_multi_region.md) | `region_role`, leader-only operations, conflict resolution, extension requirements |
| [CRL and Crypto Officer ceremony across regions](./multi_region_crl_ceremony.md) | CRL endpoints and ceremonies in a multi-region deployment |
| [Multi-region active-active deployment](./multi_region.md) | Architecture, replication set, convergence, Galera variant |
| [MySQL, MariaDB, or Percona XtraDB Cluster](./mysql_mariadb.md) | MySQL-compatible backends |
| [Redis with Findex](./redis.md) | Encrypted Redis backend (non-FIPS only) |
| [TLS / mTLS](./tls_mtls.md) | Securing PostgreSQL and MySQL connections |
| [Database maintenance](./maintenance.md) | Clearing the database, schema migration |
| [The Unwrapped Objects Cache](./unwrapped_objects_cache.md) | In-memory cache of unwrapped objects |
| [Database tables](./tables.md) | Schema reference |
