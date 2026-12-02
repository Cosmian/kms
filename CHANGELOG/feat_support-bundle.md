## Features

### Support

- New `GET /support/bundle` endpoint, `ckms server support-bundle [-o FILE]` command and Web UI page "Support Bundle" (Crypto Officers only): download a `.tar.gz` for Eviden support with a manifest, the server configuration, health, cluster and HSM status, and the newest rolling log files. Passwords, PINs, tokens, keys and connection credentials are removed; user names, e-mail addresses and IP addresses are replaced by pseudonyms derived from a per-bundle random salt. Without `--rolling-log-dir`, the manifest says so and the service logs must be attached separately.
