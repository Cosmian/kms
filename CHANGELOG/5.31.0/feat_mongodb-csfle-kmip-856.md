## Testing

- MongoDB CSFLE with the KMIP provider: `mise run test:interop:mongodb` (non-FIPS, Docker, Python 3.12) runs `pymongo[encryption]` explicit encryption against a MongoDB Community container and the KMS over mutual TLS. It checks that the data encryption key references a Secret Data object held by the KMS, that a field is encrypted and decrypted, that a KMIP client without a TLS client certificate is refused, and that decryption fails once the key is destroyed on the KMS. The Python dependencies are hash-pinned in `requirements-mongodb-csfle.txt`.

## Documentation

- MongoDB integration page: new section on explicit encryption, which works on MongoDB Community (automatic encryption still requires Enterprise or Atlas), with the key-holding model, the TLS server-certificate SAN requirement and the automated test.
