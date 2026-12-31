## Testing

- Multi-region (PostgreSQL + Spock): `test_db_pgedge_active_active` now checks that the whole `objects` row, attributes included, and the `object_attributes` index rows end identical on both nodes after a concurrent lifecycle conflict. The checks cover S1–S3 and a new scenario S17 (four orderings of Destroyed, Deactivated and Compromised), which writes the Destroy and Revoke payloads of the server (zeroized object with its embedded attributes, dates, revocation reason, then the state, in one transaction) with different attributes in each region, and first asserts that both comparisons detect the partitioned difference. The field test of 5.30.0 had seen the raw `attributes` differ between regions after such a conflict; it does not reproduce on develop ([#1908](https://github.com/Cosmian/kms/issues/1908), part of [#1764](https://github.com/Cosmian/kms/issues/1764)).

---

Closes #1908
