## Bug Fixes

### PKCS#11

- `C_SignInit` followed by `C_SignFinal` with no `C_SignUpdate` now signs the empty message, as `C_Sign` does, instead of returning `CKR_OPERATION_NOT_INITIALIZED`. The operation no longer stays active, so the next `C_SignInit` on the session no longer fails with `CKR_OPERATION_ACTIVE`. `C_VerifyInit` followed by `C_VerifyFinal` now verifies a signature of the empty message ([#1835](https://github.com/Cosmian/kms/issues/1835)).
- `C_Sign`, `C_SignUpdate`, `C_Verify` and `C_VerifyUpdate` accept a NULL data pointer with a zero length as the empty message instead of returning `CKR_ARGUMENTS_BAD`. A NULL pointer with a non-zero length is still rejected with `CKR_ARGUMENTS_BAD` ([#1835](https://github.com/Cosmian/kms/issues/1835)).
