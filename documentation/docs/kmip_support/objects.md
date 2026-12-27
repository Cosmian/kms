# Supported Objects

The KMIP 2.1 specification pre-defines a set of 9 cryptographic objects. Eviden supports the following objects:

<!-- diagrams: none: pure table of supported KMIP objects and primitives, no component or flow to draw -->

| Objects             | Cryptographic primitives                               |
|---------------------|--------------------------------------------------------|
| Certificate         | X509                                                   |
| Certificate Request | Register: not supported; send the PKCS#10 request inline in Certify |
| Opaque Object       | -                                                      |
| PGP Key             | RSA, Ed25519 (non-FIPS)                                |
| Private Key         | Covercrypt, X25519, Ed25519, X448, Ed448, NIST EC, RSA |
| Public Key          | Covercrypt, X25519, Ed25519, X448, Ed448, NIST EC, RSA |
| Secret Data         | -                                                      |
| Split Key           | XOR (n-of-n); Register: not supported                  |
| Symmetric key       | SSE, AES, FPE, Salsa20, XChacha20, Findex              |

**Notes**:

- Certificates can be
    - imported using the `Import` operation as X509 (PEM, DER) or PKCS12 (PFX) files.
    - created using the `Certify` operation from a PKCS#10 Certificate Request sent inline or from an existing public
      key. Certificate Requests cannot be registered.
- Split Keys are created by `Create Split Key` with the `XOR` method only; polynomial sharing returns
  `Feature_Not_Supported` ([#1362](https://github.com/Cosmian/kms/issues/1362)).
- PGP Keys can be created (RFC 9580 v4 secret key), imported, exported (secret or public armor), and used for KMIP `Encrypt`, `Decrypt`, `Sign`, and `SignatureVerify` in non-FIPS mode.
- For the supported algorithms for key wrapping, encryption and decryption, see the [supported algorithms](../certifications_and_compliance/cryptographic_algorithms/algorithms.md) page.
- For the supported formats, see the [supported formats](./formats.md) page.
