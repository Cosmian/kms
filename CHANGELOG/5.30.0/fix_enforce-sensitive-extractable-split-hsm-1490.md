## Bug Fixes

### Hardening

- `CreateSplitKey` refuses a source key that is `Sensitive` or not extractable (`Extractable=false` or `NeverExtractable=true`) with the KMIP `Sensitive` / `Not_Extractable` error, instead of returning its plaintext in shares ([#1490](https://github.com/Cosmian/kms/issues/1490))
- Keys and key pairs created on an HSM without an explicit `Sensitive` attribute are created with `Sensitive=false` (see [fix_pre-release-review-findings](fix_pre-release-review-findings.md)); clients that need a non-exportable HSM key send `Sensitive=true` (`ckms ... --sensitive`) ([#1490](https://github.com/Cosmian/kms/issues/1490))

### CLI

- `--sensitive` of `ckms sym keys create`, `ckms rsa keys create` and `ckms ec keys create` accepts an optional value: `--sensitive` and `--sensitive true` keep the key non-exportable, `--sensitive false` sends `Sensitive=false` explicitly

## Documentation

- HSM, Luna and key ceremony pages describe the HSM key `Sensitive` attribute (not set unless the client sends it) and that sensitive keys cannot be split

---

Closes #1490
