## CI

- PKCS#11 `pam-pkcs11` test: `pamtester` runs under `gdb`, so a crash prints its backtrace. With the KMS stopped, the test no longer fails intermittently on a `pam_pkcs11` crash: `pam_pkcs11` ignores the failed certificate search reported by `libcosmian_pkcs11` and dereferences a NULL list. The test accepts only that crash, identified by its frame in `pam_pkcs11.so`, and checks that `libcosmian_pkcs11` reported the error ([#1786](https://github.com/Cosmian/kms/issues/1786)).

Closes #1786
