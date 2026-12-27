## Documentation

### Integrations

- Document SOPS encryption with the KMS Vault Transit and OpenPGP key sources, including the
  existing GnuPG/PKCS#11 setup and the dependency on Transit encrypt/decrypt support ([#1385](https://github.com/Cosmian/kms/issues/1385)).
- Document how to register a `gnupg-pkcs11-scd` key non-interactively with `gpg --generate-key`
  and a `Key-Grip` parameter.

## Testing

### Interoperability

- Add a non-FIPS CI interoperability task covering SOPS Vault Transit and OpenPGP
  encryption, decryption, and key rotation.

## Bug Fixes

### PKCS#11

- The Cosmian PKCS#11 provider no longer writes its "logging to file" notice on stdout but on
  stderr, so hosts that speak a protocol on stdout (such as `gnupg-pkcs11-scd` behind
  `gpg-agent`) no longer reject the module with `Invalid IPC response`.
