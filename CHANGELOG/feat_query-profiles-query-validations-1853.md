## Features

- KMIP Query: `Query Profiles` now returns one Profile Information, Baseline Server (KMIP 2.0 and 2.1; KMIP 1.3/1.4 clients get the vendor profile name `KMIP21`; KMIP 1.0–1.2 clients, such as Synology DSM, get no Profile or Validation Information, which those versions do not define). `Query Validations` returns, in FIPS builds, the NIST CMVP certificate #5586 of the OpenSSL FIPS Provider 3.5.9 (FIPS 140-3, level 1, software); non-FIPS builds return no Validation Information ([#1853](https://github.com/Cosmian/kms/issues/1853)).

## Bug Fixes

- HSM: exporting an EC public key from a PKCS#11 token that returns `CKA_EC_POINT` as a bare point no longer corrupts the point when its first coordinate byte happens to read as a DER length (about 1 key in 256); this made the Crypt2pay simulator test fail intermittently.

## Documentation

- FIPS 140-3 page: cite CMVP certificate #5586 of the OpenSSL FIPS Provider 3.5.9 that the FIPS build loads, instead of the Ubuntu and RHEL vendor certificates.
