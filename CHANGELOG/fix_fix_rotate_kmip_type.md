## Bug Fixes

### KMIP
- Encode and decode the KMIP 2.1 `Rotate Name` (`0x42016F`) attribute as its §4.53 `Structure` (`RotateNameValue` + `RotateNameType`) on TTLV wire interfaces while preserving legacy `TextString` input and flat `$.RotateName` database JSON storage; reject `RotateNameType::URI` writes across object-creation and attribute operations with `Feature Not Supported` until structured storage lands in [#1650](https://github.com/Cosmian/kms/issues/1650). **Upgrade action:** upgrade `ckms` and the `cosmian.kms` Ansible collection alongside the KMS server when calling `GetAttributes`, `Get`, or `Export` on rotated keys ([#1645](https://github.com/Cosmian/kms/issues/1645))
- Accept a `Rotate Name` `Locate` filter without `Rotate Name Value` (KMIP 2.1 §6.1.28): it matches every object that has a rotate name; a `Rotate Name` without value is refused on writes with `Invalid Attribute Value` ([#1645](https://github.com/Cosmian/kms/issues/1645))
- Honor the `Rotate Name` filter in `Locate` across SQL, HSM, and Redis-with-Findex `find_all` backends instead of ignoring the predicate ([#1645](https://github.com/Cosmian/kms/issues/1645))

### Integrations
- Update the Ansible `kms_rotation_policy` module to read and write KMIP 2.1 structured `RotateName` attributes while remaining idempotent against legacy scalar values ([#1645](https://github.com/Cosmian/kms/issues/1645))

## Documentation

- Document the `Rotate Name` `Locate` behavior: a `URI` filter matches no object, and on Redis-with-Findex a filter without `Rotate Name Value` must be combined with another attribute filter ([#1645](https://github.com/Cosmian/kms/issues/1645))

---

Closes #1645
