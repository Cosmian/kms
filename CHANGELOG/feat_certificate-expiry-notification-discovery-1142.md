## Features

### Certificate expiry notification and discovery (#1142)

- Warn before a certificate expires: when `--events-enable` is set, a scan (`--events-certificate-expiry-scan-hours`, default 24, 0 disables it) publishes one `expiring` event per active or pre-active certificate and warning threshold (`--events-certificate-expiry-warning-days`, default `30,7,1`; `[events]` keys `certificate_expiry_warning_days` and `certificate_expiry_scan_hours` in `kms.toml`). The events reuse the webhooks, subscriptions, retries and dead letters of the [key lifecycle event notifications](documentation/docs/configuration/event-notifications.md) and carry `subject`, `expiry`, `days_remaining`, `threshold_days` and `issuer_uid`, never key material. A `certificate.expiry.warning` log line is written for the SIEM export.
- Each threshold fires once per certificate, across restarts and on every node of a cluster (leader region only in a multi-region deployment): the only state is the time of the previous scan. A certificate issued or imported since the previous scan is warned about at the next scan for the window it is already in; a certificate past its Deactivation Date gets no warning.
- New endpoint `GET /certificates` lists the certificates the caller owns or holds a grant on (all of them for a Crypto Officer), soonest expiry first, filtered by `expiring_before`, `issuer` and `subject_contains`, paged by `page` and `page_size`. It does not need `--events-enable`.
- New command `ckms certificates list-expiring --days N [--issuer UID] [--subject-contains TEXT]`.
- Web UI: new page **Certificates > Expiry**, a table sorted by expiry with red, orange and yellow colour coding.
- Database: one new row in the existing `parameters` table (`certificate_expiry_last_scan`). No schema change; an older server ignores it (downgrade safe).

---

Refs #1142
