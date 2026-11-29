# SQLite

This is the default configuration. To use SQLite, no additional configuration is needed.

=== "kms.toml"

    ```toml
    [db]
    database_type = "sqlite"
    sqlite_path = "./sqlite-data"
    ```

=== "Command line arguments"

    ```sh
    --database-type=sqlite \
    --sqlite-path="./sqlite-data"
    ```

![SQLite default backend: the KMS server stores its data in a local file](diagrams/sqlite_overview.svg)

## See also

- [Databases overview](./configuration.md)
- [Database maintenance](./maintenance.md)
