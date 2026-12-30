## Bug Fixes

- CRL (multi-region): a CRL published by a second leader region, or by a leader that restarted on a database that had not caught up, could drop a revocation from the published CRL for up to `crl_refresh_check_hours` (1 h by default). In a multi-region deployment (`region_id` set or `region_role = "follower"`), the CRL scheduler now checks every `crl_revocation_check_minutes` (new setting, default 5 there) that each stored CRL lists exactly the revoked certificates and republishes one that does not, and its first run comes one such period after startup instead of at startup. Single-region servers keep their schedule (the setting defaults to 0 there and can be set to opt in); set it to 0 in a multi-region deployment for the previous schedule. The same check also publishes a revocation served by a follower region within 5 minutes instead of up to an hour ([#1904](https://github.com/Cosmian/kms/issues/1904), part of [#1764](https://github.com/Cosmian/kms/issues/1764)).

---

Fixes #1904
