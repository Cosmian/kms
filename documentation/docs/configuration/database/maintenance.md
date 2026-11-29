# Database maintenance

<!-- diagrams: none: two short operator procedures (clear flag, startup migration), no architecture or interaction flow to draw -->

## Clearing the database

The KMS server can be configured to clear the database on restart automatically.

!!! warning "Warning: this operation is irreversible"
    The cleanup operation will delete all objects and keys stored in the database.

=== "kms.toml"

    ```toml
    [db]
    clear_database = true
    ```

=== "Command line arguments"

    ```sh
    --clear-database
    ```

## Database migration

When the KMS server starts against an existing database, it checks the recorded database version and runs any pending schema or data updates before opening its HTTP and KMIP ports.

For supported source versions, multi-instance startup behavior, and recovery steps, see [Database Migrations](../../installation/upgrading/database_migrations.md) and [Upgrading to 5.30](../../installation/upgrading/upgrade_to_5_30.md).

## See also

- [Databases overview](./configuration.md)
- [Database Migrations](../../installation/upgrading/database_migrations.md)
