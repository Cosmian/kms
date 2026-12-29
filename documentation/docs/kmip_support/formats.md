# Supported Formats

KMIP Objects may be manipulated in various standardized formats.

![Key formats: KMIP Import/Export formats and the formats stored by the KMS](diagrams/formats_overview.svg)

## Import - Export

The KMIP 2.1 specification states that keys have a default Key Format Type that SHALL be produced by KMIP servers.
When requesting the export of an Object without specifying the Key Format Type, a default Key Format Type by object
(and algorithm) should be used as listed in the following table:

| Type                | Default Key Format Type     | Available Key Format Types Import/Export                  |
|---------------------|-----------------------------|-----------------------------------------------------------|
| Certificate         | X.509                       | X.509                                                     |
| Certificate Request | PKCS#10                     | PKCS#10 (Register: not supported; send the request inline in Certify) |
| Opaque Object       | Opaque                      |                                                           |
| PGP Key             | Raw                         | Raw, OpenPgpSecretKey, OpenPgpPublicKey                   |
| Secret Data         | Raw                         |                                                           |
| Symmetric Key       | Raw                         | Raw                                                       |
| Split Key           | Raw                         |                                                           |
| RSA Private Key     | PKCS#1                      | PKCS#1, PKCS#8, Transparent RSA Private Key               |
| RSA Public Key      | PKCS#1                      | PKCS#1, PKCS#8/X.509 (SPKI), Transparent RSA Public Key   |
| EC Private Key      | Transparent EC Private Key  | Transparent EC Private Key, PKCS#8, EC Private Key (SEC1) |
| EC Public Key       | Transparent EC Public Key   | Transparent EC Public Key, PKCS#8/X.509 (SPKI)            |
| DSA Private Key     | Transparent DSA Private Key | Transparent DSA Private Key, PKCS#8 (key pairs made by Create Key Pair, non-FIPS) |
| DSA Public Key      | Transparent DSA Public Key  | Transparent DSA Public Key, PKCS#8/X.509 (SPKI)           |
| DH Private Key      | Transparent DH Private Key  | Transparent DH Private Key, PKCS#8 (non-FIPS only)        |
| DH Public Key       | Transparent DH Public Key   | Transparent DH Public Key, PKCS#8/X.509 (SPKI) (non-FIPS only) |

![Export of an object: default Key Format Type and stored format](diagrams/formats_export-flow.svg)

- All ASN.1 based formats are available as `PEM` or `DER` encoded
- `SPKI` is denoted `PKCS8` (or `X509`) for public keys in KMIP
- `SEC1` (called `ECPrivateKey` in KMIP) is only available for NIST curves (i.e. not for curve 25519 and curve 448)
  private keys.
- The `D` field of the `Transparent EC Private Key` is:
    - the (absolute) value of the Big Integer of the scalar for NIST curves
    - the Big Integer value of the private key raw bytes (as big endian) for Curve 25519 and Curve 448
- The `Q String` field of the `Transparent EC Public Key` is:
    - the uncompressed point octet form as defined in RFC5480 and used in certificates and TLS records for NIST curves.
    - the raw bytes of the public key for Curve 25519 and Curve 448
- In a Transparent DH key, `Q` is optional on input. `Get` returns `Q` only for ANSI X9.42 (DHX) keys, such as keys
  on the RFC 5114 groups; keys on a safe-prime group (RFC 3526, the groups of Create Key Pair) are PKCS #3 keys
  without `Q`. `J` (the cofactor, (P-1)/Q) is accepted on input, ignored, and never returned.
- Register of a Transparent DH or DSA key checks only that P, Q, G, X and Y are positive, that P is at most 10000
  bits long, and that X < P (DH) or Q < P and X < Q (DSA). It does not check that P or Q is prime or that the
  domain parameters are sound: DeriveKey validates the peer public key before use.
- A Key Compression Type other than `EC Public Key Type Uncompressed` gives `Key_Compression_Type_Not_Supported`.
- Export of a Destroyed object succeeds without key material, while Get fails with `Object_Destroyed`.

### CLI Key Formats

The `ckms` command-line tool supports the following format flags for OpenPGP:

- Export: `--key-format pgp-secret` (exports ASCII-armored secret key block) and `--key-format pgp-public` (exports ASCII-armored public key block).
- Import: `--key-format pgp` (imports binary or ASCII-armored OpenPGP key material, secret or public).

## Internal storage

The IETF now recommends using PKCS#8 and Subject Public Key Info (SPKI) as default formats for inter-operability.
This server enforces the KMIP 2.1 default export formats above but the storage formats used in the database are:

- `PKCS#8 DER` for RSA and EC private Keys (RFC 5208 and 5958), and for DH and Create Key Pair DSA private keys.
- `SPKI DER` (RFC 5480) for RSA, EC, DSA and DH public keys, using the Key Format Type PKCS#8, since SPKI is not listed.
- `X509 DER` for certificates (RFC 5280).
- `PKCS#10 DER` for certificate requests (RFC 2986).
- `TransparentSymmetricKey` for symmetric keys
- `Raw` for opaque objects and Secret Data
- `OpenPgpSecretKey` / `OpenPgpPublicKey` (ASCII-armored UTF-8 bytes) for PGP keys

Users requesting keys are therefore encouraged to request them in these storage formats to avoid conversions and match
recent RFCs.
