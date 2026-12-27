## Bug Fixes

### KMIP

- JSON TTLV requests accept mask Integers written as mask strings (KMIP Profiles 2.1 §5.5.1.6.4): `"Encrypt|Decrypt"`, `"CertificateSign|0x0000000C"`, for Cryptographic Usage Mask, Storage Status Mask and Protection Storage Mask. Previously they failed with `Invalid value for integer hex String`. XML TTLV also accepts `0x` hex mask components ([#1851](https://github.com/Cosmian/kms/issues/1851)).
- `/kmip` JSON responses return the X.509 Certificate Issuer and X.509 Certificate Subject Structures (KMIP 2.1 §4.62, §4.63) when `[kmip] json_spec_names = true`, the default. `/kmip/2_1`, and `/kmip` with `json_spec_names = false`, still leave them out for clients up to 5.31 ([#1851](https://github.com/Cosmian/kms/issues/1851)).
- Register sets the Last Change Date of every registered object, including Opaque Objects, which were stored without it (KMIP 2.1 §4.29) ([#1851](https://github.com/Cosmian/kms/issues/1851)).

## Features

### KMIP

- Query Capabilities returns a Capability Information structure (KMIP 2.1 §7.5): streaming, Batch Undo and Batch Continue supported; asynchronous operations and attestation not supported. KMIP 1.0 to 1.2 clients, such as PyKMIP, get no Capability Information: the structure was added in KMIP 1.3 ([#1851](https://github.com/Cosmian/kms/issues/1851)).
- Hash supports SHA-512/224 and SHA-512/256 (FIPS 180-4). SHA-1, MD5 and RIPEMD-160 stay refused ([#1851](https://github.com/Cosmian/kms/issues/1851)).
