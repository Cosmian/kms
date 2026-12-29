## Testing

- Multi-region (PostgreSQL + Spock): `test_db_pgedge_active_active` now checks that the whole `objects` row, attributes included, ends identical on both nodes after a concurrent lifecycle conflict. The checks cover S1–S3 and a new scenario S17, which writes the conflict the way the server's Destroy and Revoke do (object, attributes and state in one transaction, with different attributes in each region). The field test of 5.30.0 had seen the raw `attributes` differ after such a conflict; it does not reproduce on develop ([#1908](https://github.com/Cosmian/kms/issues/1908), part of [#1764](https://github.com/Cosmian/kms/issues/1764)).

---

Closes #1908
