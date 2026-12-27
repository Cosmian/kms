## Security

- Number each CRL at least one above the highest CRL Number stored in the database, so it no longer decreases when several KMS instances share a database or after a multi-region leader change (RFC 5280 §5.2.3); previously a node started earlier could publish a lower number than another node had already issued ([#1760](https://github.com/Cosmian/kms/issues/1760)) (COSMIAN-2026-089).

---

Closes #1760
