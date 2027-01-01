## Bug Fixes

### Google CSE

- `privilegedunwrap`, `digest` and `rewrap` unwrap again the Data Encryption Keys wrapped by KMS 4.18 and earlier
  (RFC 5649 AES key wrap with padding under the `google_cse` key, 48 bytes for a Google DEK). Since 4.19 these keys
  failed with 422 `Cryptographic_Failure`, so Google retried `rewrap` forever and raised "Client-side encryption
  service unavailable" alerts. AES-256-GCM is still tried first; the RFC 5649 unwrap runs only after an AES-GCM
  authentication failure on a wrapped key whose length is a multiple of 8, and when it fails too the error ends with
  `it is not a KMS <= 4.18 RFC 5649 wrapped key either`. Nothing is written in the old format: `rewrap` re-wraps such
  keys as AES-256-GCM bound to their `resource_name`. `unwrap` and the private-key endpoints still accept AES-256-GCM
  wrapped keys only: an old-format DEK is not bound to its `resource_name`, so a user allowed to open one document
  could otherwise unwrap the DEK of another ([#1871](https://github.com/Cosmian/kms/issues/1871)).
- **Upgrade action:** users still cannot open a document whose DEK is in the old format (as since 4.19): run a Google
  CSE key-service migration, to another KACLS (whitelist it in `google_cse_incoming_url_whitelist`) or to this same
  KMS, so that `rewrap` re-wraps these keys as AES-256-GCM; `unwrap` then opens them (see "Keys wrapped by KMS 4.18 and
  earlier" in the Google CSE migration guide). Each old-format unwrap logs `unwrapped a KMS <= 4.18 RFC 5649 wrapped
  key for resource_name "<name>"` at the `info` level ([#1871](https://github.com/Cosmian/kms/issues/1871)).

---

Fixes #1871
