# Support bundle

A support bundle is a single `.tar.gz` archive that Eviden support uses to diagnose a problem. It contains a manifest (KMS version, FIPS mode, OpenSSL version, operating system, how the bundle was generated), the server configuration, the health, cluster and HSM status, and the three newest rolling log files (the last 16 MiB of each). The audit log, the database content and key material are never included.

![Two ways to obtain a support bundle](diagrams/support_bundle_overview.svg)

## Redaction

Passwords, PINs, tokens, keys and connection credentials are removed. User names, e-mail addresses and IP addresses are replaced by pseudonyms derived from a random salt that is discarded once the bundle is built, so the same value has the same pseudonym within one bundle only. Redaction is heuristic: review the archive before sending it.

## Download it from a running server

An active Crypto Officer (see [Role Management and Key Ceremony](../configuration/authorization/key_ceremony.md)) can download the bundle with any of:

- the **Support Bundle** page of the Web UI,
- `ckms server support-bundle --output kms-support-bundle.tar.gz`,
- `GET /support/bundle`.

Other users get HTTP 401.

The CLI writes the archive readable by its owner only (mode `0600` on Unix), an existing file included.

## Build it on the KMS host

When the server does not start, or no Crypto Officer is available, build the bundle on the KMS host with the server binary:

```sh
# default configuration file (/etc/cosmian/kms.toml on Linux)
sudo cosmian_kms --support-bundle
# explicit configuration file
cosmian_kms -c /path/to/kms.toml --support-bundle
```

The command writes `kms-support-bundle-<UTC timestamp>.tar.gz` in the current directory, readable by its owner only (mode `0600` on Unix) and never over an existing file or symlink, prints `Support bundle written to <path>` and exits. It needs read access to the configuration file and the log directory; it requires no login and no Crypto Officer. It starts no server and never opens the database, the HSMs, the audit store or telemetry, so `health.json` and `cluster-status.json` only say "not collected": download a bundle from a running server for live status. HSM status comes from the configuration.

**On Windows**, run it from an elevated PowerShell: `kms.toml` and the `logs` directory are readable only by SYSTEM and Administrators. An elevated shell starts in `C:\Windows\System32`, where the bundle would be written, so change directory first:

```powershell
cd $env:USERPROFILE
& "C:\Program Files\Cosmian KMS Server\cosmian_kms.exe" -c "C:\Program Files\Cosmian KMS Server\kms.toml" --support-bundle
```

On a FIPS install, use the launcher that sets the OpenSSL FIPS environment: `& "C:\Program Files\Cosmian KMS Server\openssl\cosmian_kms_fips.cmd" -c "C:\Program Files\Cosmian KMS Server\kms.toml" --support-bundle`.

## Log files

Log files are only included when [rolling log files](../configuration/logging.md#rolling-log-files) are enabled (the default). When file logging is disabled, the manifest says so: attach the service logs (`journalctl -u cosmian_kms`, `docker logs <container>`) to the support request separately. On Windows, run the server from an elevated console (`cosmian_kms.exe -c <kms.toml>`) to capture its output, and attach it with the System event log entries of the `CosmianKMS` service.
