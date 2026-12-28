## Bug Fixes

### Google CSE

- `unwrap`, `privilegedunwrap`, `digest` and `rewrap` unwrap again the Data Encryption Keys wrapped by KMS 4.18 and
  earlier (RFC 5649 AES key wrap with padding under the `google_cse` key, 48 bytes for a Google DEK). Since 4.19 these
  keys failed with 422 `Cryptographic_Failure`, so Google retried `rewrap` forever and raised "Client-side encryption
  service unavailable" alerts. AES-256-GCM is still tried first; the RFC 5649 unwrap runs only after an AES-GCM
  authentication failure on a wrapped key whose length is a multiple of 8, and when it fails too the error ends with
  `it is not a KMS <= 4.18 RFC 5649 wrapped key either`. Nothing is written in the old format: `rewrap` re-wraps such
  keys as AES-256-GCM bound to their `resource_name`. The private-key endpoints still accept AES-256-GCM wrapped keys
  only ([#1871](https://github.com/Cosmian/kms/issues/1871)).
- **Upgrade action:** a DEK in the old format is not bound to its `resource_name`; migrate (rewrap) the Drive content
  to re-wrap these keys. Each old-format unwrap logs `unwrapped a KMS <= 4.18 RFC 5649 wrapped key for resource_name
  "<name>"` at the `info` level ([#1871](https://github.com/Cosmian/kms/issues/1871)).

---

Fixes #1871
