## Bug Fixes

- PKCS#11 provider: KMS requests no longer run on the calling application's thread. A host whose threads have a small stack (stunnel's connection threads: 64 KiB by default) crashed with `SIGSEGV` when a request had to open a new connection to the KMS, for example after the KMS restarted. The `test:pkcs11:stunnel` negative control now fails if stunnel dies.
