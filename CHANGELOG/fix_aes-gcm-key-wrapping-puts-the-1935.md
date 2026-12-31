## Bug Fixes

### KMIP

- AES-GCM key wrapping follows KMIP 2.1 §3.3: `Get` and `Export` with a Key Wrapping Specification of `Block Cipher Mode` `GCM` return the 12-byte IV in the `IV/Counter/Nonce` of the Key Wrapping Data and `ciphertext ‖ tag` as the wrapped Key Value, instead of `IV ‖ ciphertext ‖ tag` with no IV. `Register` and `Import` accept a key whose IV is in the Key Wrapping Data and the server unwraps it, which used to fail with `Cryptographic_Failure`; a Key Wrapping Data without `IV/Counter/Nonce` is still read as `IV ‖ ciphertext ‖ tag`, so keys wrapped by earlier releases keep unwrapping. An `IV/Counter/Nonce` that is not 12 bytes, or a wrapped Key Value too short to hold the tag, fails with `Cryptographic_Failure` when the key is unwrapped (a too short Key Value used to return a server error). This applies to software wrapping keys; HSM wrapping keys keep `IV ‖ ciphertext ‖ tag`. Objects the server wraps with its `key_encryption_key`, and keys that `ReKey` re-wraps, keep `IV ‖ ciphertext ‖ tag` at rest, so the previous release can still read them after a downgrade; a key registered or imported already wrapped with its IV in `IV/Counter/Nonce` is stored as received and cannot be unwrapped by the previous release ([#1935](https://github.com/Cosmian/kms/issues/1935)). **Upgrade action:** a client that reads the AES-GCM IV from the first 12 bytes of the wrapped Key Value reads it from `IV/Counter/Nonce` instead; `ckms` up to 5.31 loses the IV in its `raw` and `base64` exports and its `google key-pairs create` uploads a key Google cannot use, so upgrade `ckms` with the server.

### CLI

- `ckms … keys export --wrapping-algorithm aes-gcm` with `--key-format raw` or `base64`, and `ckms google key-pairs create`, still write `IV ‖ ciphertext ‖ tag`: these outputs cannot carry the Key Wrapping Data, so the IV goes in front of the wrapped bytes ([#1935](https://github.com/Cosmian/kms/issues/1935)).

### Web UI

- The Raw and Base64 exports of an AES-GCM wrapped key still write `IV ‖ ciphertext ‖ tag` ([#1935](https://github.com/Cosmian/kms/issues/1935)).

## Documentation

- The Cryptographic Algorithms page lists AES-GCM key wrapping (NIST SP 800-38D, KMIP 2.1 §3.3) and where its IV goes on the wire, at rest and in byte-only exports.

---

Fixes #1935
