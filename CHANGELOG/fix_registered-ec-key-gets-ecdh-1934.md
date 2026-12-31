## Bug Fixes

### KMIP

- `Register` and `Import` keep the Cryptographic Algorithm supplied for a NIST, SECG or Brainpool EC key (`EC` or `ECDSA`, from the request Attributes, else from the attributes in the Key Value, else from the Key Block; from the Attributes for a PKCS#12 container), for the private and the public key, instead of storing `ECDH` (KMIP 2.1 §4.13, KMIPKit D34). No value, or a value other than `EC`, `ECDSA` or `ECDH` (for example `RSA` or `ECMQV`), still gives `ECDH`; X25519 and X448 keys stay `ECDH`. In a FIPS build, `Re-key Key Pair` applies the `Create Key Pair` usage mask rules to the stored value, so it refuses a key registered as `ECDSA` whose mask includes Key Agreement or Derive Key ([#1934](https://github.com/Cosmian/kms/issues/1934)).
- `Get` and `Export` return the stored Cryptographic Algorithm of an EC key in the Key Block and its attributes, in every Key Format Type (a PKCS#12 container carries no algorithm in its Key Block) and when the key is wrapped on export, instead of `ECDH`. This also applies to keys made by `Create Key Pair` with `EC` or `ECDSA` (for example `ckms ec keys create`, which creates `EC` keys by default). Keys already imported or registered as `ECDH` stay `ECDH` ([#1934](https://github.com/Cosmian/kms/issues/1934)). **Upgrade action:** a client that expects `ECDH` for the EC keys returned by `Get` and `Export` must also accept `EC` and `ECDSA`.

---

Fixes #1934
