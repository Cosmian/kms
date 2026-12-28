## Bug Fixes

### Crypto

- `Signature Verify` of `Data` with RSASSA-PSS now checks the `Salt Length` of the request (else stored on the key); it was ignored and any salt length was accepted. Without a `Salt Length`, any salt length is still accepted. In non-FIPS builds, the retry with MGF1 over SHA-1 now runs only when neither the request nor the key sets a `Mask Generator Hashing Algorithm`, so an explicit MGF1 hash is binding ([#1834](https://github.com/Cosmian/kms/issues/1834))

---

Fixes #1834
