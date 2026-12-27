# Upgrading the KMS

Every release page lists what changes by area and what to do on an existing installation. The procedure below applies to every release.

![Upgrade procedure: backup, stop, upgrade, verify, roll back](diagrams/index_overview.svg)

## Upgrade procedure

1. Read the release page for your target version and apply its **What to do** column.
2. Check that your source version is supported: see [supported source versions](./database_migrations.md#supported-source-versions).
3. Take a cold backup with the server stopped. For SQLite, copy the whole `sqlite_path` directory (`cp -a`). For the other backends, use the backend's own dump tool.
4. Stop every node: do not run two versions of the server against one database.
5. Upgrade the server, `ckms` and the packages together, then start the server. The database migrates at startup; see [Database Migrations](./database_migrations.md).
6. Run the "Verify the upgrade" list of the release page.
7. To go back, restore the pre-upgrade backup and the pre-upgrade `kms.toml`, and start the old binary.

## Automatic upgrade

On a Linux server installed from a Cosmian `.deb` or `.rpm` package and managed by systemd, `cosmian_kms upgrade` performs steps 3 to 5 and the rollback of step 7 for you, with signature verification. See [Upgrading with `cosmian_kms upgrade`](./automatic_upgrade.md). On Windows, run the new installer over the existing installation; see [Silent install, upgrade and uninstall](../installation_getting_started.md#silent-install-upgrade-and-uninstall).

## Release pages

| Release | Page | Highlights |
|---|---|---|
| 5.31 | [Upgrading to 5.31](./upgrade_to_5_31.md) | Key-encryption-key re-wrapping and HSM transport key, KMIP version-gated responses, support bundle and rolling logs, in-place `cosmian_kms upgrade` |
| 5.30 | [Upgrading to 5.30](./upgrade_to_5_30.md) | Secure-by-default configuration and identities, KMIP 2.1 conformance, versioned database migrations, multi-node cluster support |

Releases earlier than 5.30 are documented in the changelog (`CHANGELOG.md` in the repository root).
