## Features

### Monitoring

- Expiry alert: a background job logs one `WARN` line per object about to expire, in a `key=value` format any log tool (ELK, Splunk, Loki, rsyslog, journald, Vector, Fluent Bit) can parse. It covers every object with a Deactivation Date and, for certificates, the X.509 `notAfter` (the earliest of the two is reported). Each check logs every object expiring within `expiry_alert_horizon_days` (default 30), then an `INFO` summary line with `event="expiry_check"`. The first check runs at startup. The job keeps no state, so a restart or a cluster needs no setup; each node logs once per interval, so deduplicate on `uid`. Follower regions of a multi-region deployment do not run it.

  ```text
  WARN ... event="object_expiring" uid="63dba88e-…" object_type="SymmetricKey" expiry_source="deactivation_date" expires_at="2026-12-16T09:35:42Z" days_left=2 [expiry-alert] SymmetricKey 63dba88e-… expires in 2 day(s) at 2026-12-16T09:35:42Z (deactivation_date)
  ```

  When audit is enabled, each `WARN` line is also recorded in the audit trail as an `expiry:object-expiring` event (`user` `"server"`, `object_uid` set, the same fields in `details`).

  New server settings: `expiry_alert_check_interval_secs` (`--expiry-alert-check-interval-secs`, default 86400; `0` disables the job, otherwise at least 60) and `expiry_alert_horizon_days` (`--expiry-alert-horizon-days`, default 30). **Note:** the job is enabled by default; set `expiry_alert_check_interval_secs = 0` to turn it off.
