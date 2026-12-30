## Bug Fixes

### KMIP / Crypto

- ML-KEM, ML-DSA and SLH-DSA keys imported from PKCS#8 (private key) or SPKI (public key) keep their `Cryptographic Algorithm`. It was stored empty, so the imported keys were usable neither for Encrypt / Decrypt nor for Sign / Signature Verify. Keys stored without an algorithm by an earlier release are not repaired: import them again ([#1883](https://github.com/Cosmian/kms/issues/1883)).
