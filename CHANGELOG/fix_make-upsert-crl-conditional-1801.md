## Security

- Store a CRL only when its CRL Number is higher than the stored one for that issuer (PostgreSQL, MySQL/MariaDB, SQLite, Redis-with-Findex), so concurrent CRL generations on KMS instances sharing a database can no longer lower the published CRL Number (RFC 5280 §5.2.3); a node whose CRL was not stored serves the stored one on the CDP endpoint ([#1801](https://github.com/Cosmian/kms/issues/1801)) (COSMIAN-2026-089).

---

Fixes #1801
