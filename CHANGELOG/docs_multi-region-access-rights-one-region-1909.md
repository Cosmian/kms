## Documentation

- Multi-region on PostgreSQL: state that concurrent access-right changes in two regions drop one side, even for different operations, and that `grant` and `revoke` must be sent through one region only until access rights are stored one row per operation ([#1909](https://github.com/Cosmian/kms/issues/1909), part of [#1764](https://github.com/Cosmian/kms/issues/1764)).

---

Refs #1909
