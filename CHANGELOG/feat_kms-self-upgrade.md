## Features

- Server: new `cosmian_kms upgrade` command upgrades a Linux deb/rpm installation managed by systemd from `https://package.cosmian.com/kms/` (latest release, or `--to X.Y.Z`). Packages are verified against the embedded Cosmian GPG key; `/etc/cosmian`, `/usr/local/cosmian`, the database (SQLite copy, `pg_dump`, `mysqldump`) and the service state are backed up and fully restored if any step fails; `--rollback <session>` recovers an interrupted upgrade.
