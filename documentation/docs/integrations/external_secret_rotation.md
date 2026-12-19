# External secret rotation

Use Eviden KMS to generate a password for an external system and store it in the [Vault-compatible KV v2 secret store](../configuration/secret_backends.md#vault-compatible-kv-secret-store). Your rotation orchestrator changes the credential in the external system and publishes the new value to KV. The KMS does not change the credential or publish it automatically.

![An orchestrator rotates an external credential and publishes it to KMS](diagrams/external_secret_rotation_overview.svg)

## Prerequisites

- An authenticated KMS identity with `Create` permission to generate passwords.
- An enabled KV v2 mount and a token authorized to write to the target path.
- Administrative access to the external system over a TLS-verified connection.
- A directory on encrypted storage with access controls to protect the pending password during rotation and recovery. Do not log the password in the rotation scripts.

## Generate a password for an external rotation

`POST /v1/secrets/password` returns a fresh 32-character alphanumeric value in `data.password`. The KMS neither stores nor logs the generated value.

```bash
ckms password
```

## Rotate an external credential and publish it to KV

The procedure has four steps. Only step 2 depends on the system being rotated; the KMS is involved in steps 1 and 3 only.

1. Generate the password and keep a pending copy in a permission-restricted file.
2. Change the credential in the external system.
3. Publish the same password to a KV v2 path.
4. Remove the pending file.

The pending copy lets the same credential be published again if the KV write fails after the external system has changed. The examples run `ckms` with two configuration files: `KMS_CONF` authenticates the identity allowed to generate passwords (`[http_config]` with `server_url` and `access_token`), and `KV_CONF` authenticates the KV writer (`server_url` and `vault_token`). Set those two paths in the environment, plus the connection details of the system being rotated (the examples use `DATABASE_URL`, `DB_HOST`, `DB_ADMIN_USER` and `DB_ADMIN_PASSWORD`).

![Rotating a secret with a pending file](diagrams/external_secret_rotation_rotation-sequence.svg)

First generate the password and write it to the pending file without printing it:

```bash
set -euo pipefail
umask 077
pending_file=$(mktemp "${TMPDIR:-/tmp}/kms-rotation.XXXXXX")
password=$(
  ckms --conf-path "$KMS_CONF" password
)
printf '%s' "$password" > "$pending_file"
unset password
```

Change the credential in the external system before publishing to KV. This is the only step that depends on what you rotate: whatever the system, give it the new password without placing it on a command line or in logs. Two examples follow.

**PostgreSQL** uses `psql`'s environment-variable and SQL-literal interpolation:

```bash
export NEW_DB_PASSWORD
NEW_DB_PASSWORD=$(<"$pending_file")
PGPASSWORD="$DB_ADMIN_PASSWORD" psql "$DATABASE_URL" \
  --no-psqlrc -v ON_ERROR_STOP=1 <<'SQL'
\getenv new_password NEW_DB_PASSWORD
ALTER ROLE app_user PASSWORD :'new_password';
SQL
unset NEW_DB_PASSWORD
```

**MySQL** reads the statement from standard input; `printf` is a shell builtin, so the new password appears in no process argument list. The administrator credentials go in a temporary option file readable only by the current user, not on the command line and not in the `MYSQL_PWD` environment variable (which MySQL documents as insecure). The generated password is alphanumeric, so single-quoting it in SQL is safe. MariaDB accepts the same statement:

```bash
admin_cnf=$(mktemp "${TMPDIR:-/tmp}/kms-mysql-admin.XXXXXX")   # created with mode 0600
printf '[client]\nuser=%s\npassword=%s\n' "$DB_ADMIN_USER" "$DB_ADMIN_PASSWORD" > "$admin_cnf"
printf "ALTER USER 'app_user'@'%%' IDENTIFIED BY '%s';" "$(<"$pending_file")" \
  | mysql --defaults-extra-file="$admin_cnf" --host "$DB_HOST" --ssl-mode=VERIFY_IDENTITY
rm -f "$admin_cnf"
```

Publish the same password to the KV v2 path. The path and the token in `KV_CONF` must be authorized by the KMS KV configuration:

```bash
pending_secret_file=$(mktemp "${TMPDIR:-/tmp}/kms-rotation-secret.XXXXXX")
jq -n --rawfile password "$pending_file" '{password:$password}' > "$pending_secret_file"
ckms --conf-path "$KV_CONF" kv put --from-file "$pending_secret_file" database/app
rm -f "$pending_secret_file"
```

After the KV write succeeds, remove the pending file:

```bash
rm -f "$pending_file"
```

Failure handling, in order of what has already happened:

![Failure handling when rotating a secret](diagrams/external_secret_rotation_failure-handling.svg)

If the external system accepted the new password but the KV write failed, do not generate another password or change the external system again. Keep the pending file protected and retry only the KV publication step with that same file. Alert the operator and remove the file only after the secret is available to consumers. If the pending copy is lost, use the system's approved recovery procedure to set and publish a new password before resuming consumers.

If the change in the external system itself fails, do not publish the pending value; confirm the system's state, then remove the pending file once the value is no longer needed.

This pattern demonstrates recovery from a failed KV publication; it is not an atomic transaction across the external system and the KMS. Adapt the update step and the retry/alerting logic to the deployment, and ensure the process can securely retain the pending value across the expected recovery window.

## Automated checks

`mise run test:interop:ssh-secrets` runs `test_secret_rotation.sh` against PostgreSQL and MySQL (`--db postgres|mysql` selects one when running the script directly). The scenario rotates a database password, checks that the new one works and the old one fails, and verifies that a failed KV write can be retried. A KV consumer with its own identity can read the new value only after the rotator grants it `get` on the path's metadata object; it still cannot overwrite or delete the secret. Only the database helpers differ between the two runs.

## Limits

- The KMS does not store generated passwords automatically or provide a rotation connector for a specific system.
- The [Vault-compatible KV reference](../configuration/secret_backends.md#vault-compatible-kv-secret-store) lists the supported KV v2 operations.
