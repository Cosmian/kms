# Sign

![Sign and SignatureVerify: key check, then signature generation or verification](diagrams/signature_overview.svg)

## Specification

The Sign operation requests the server to generate a digital signature for the provided data using a specified Managed Object.

The request contains the unique identifier of the signing key, data to be signed (or already digested data), and cryptographic parameters. The signature is computed using the specified signing key and cryptographic parameters.

The SignatureVerify operation validates a digital signature against provided data using a specified verification key.

## Implementation

The Eviden KMS server supports signing with RSA, EC and (non-FIPS mode) DSA private keys, as well as OpenPGP keys (`PGPKey`, non-FIPS mode). The signature algorithms supported include:

- RSA-PKCS#1 v1.5 with SHA-256, SHA-384, SHA-512
- RSA-PSS with SHA-256, SHA-384, SHA-512
- ECDSA with SHA-256, SHA-384, SHA-512 (the Brainpool r1 curves in non-FIPS mode)
- DSA with SHA-224, SHA-256, SHA-384, SHA-512 (non-FIPS mode)
- Ed25519 (signature verification only for imported keys)
- OpenPGP detached signatures (SHA-256, RSA or Ed25519)

### Signature scheme selection

KMIP 2.1 §4.16 lets a client name the scheme either with a `Digital Signature Algorithm` or with a `Cryptographic
Algorithm` and `Hashing Algorithm` combination; the `Padding Method` (§11.37) selects RSASSA-PKCS1-v1_5 or
RSASSA-PSS. Sign and Signature Verify resolve the scheme from the request parameters as follows:

| Key | Request sets | Scheme |
|-----|--------------|--------|
| RSA or EC | `Digital Signature Algorithm` | The algorithm decides. A `Padding Method` or `Hashing Algorithm` that contradicts it returns `Bad_Cryptographic_Parameters` (for example `PSS` with `SHA256WithRSAEncryption`). |
| RSA | `Padding Method` `PSS`, or no padding | RSASSA-PSS |
| RSA | `Padding Method` `PKCS1v15` | RSASSA-PKCS1-v1_5 |
| RSA | any other `Padding Method` | `Bad_Cryptographic_Parameters` |
| EC | no `Digital Signature Algorithm` | ECDSA; the `Padding Method` is ignored |

The hash is the `Hashing Algorithm`, else, for `Digested Data`, the one matching the digest length (20, 28, 32, 48
or 64 bytes: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512), else SHA-256. A `Hashing Algorithm` whose output length
differs from the `Digested Data` length returns `Bad_Cryptographic_Parameters`. A hash the server cannot sign with
returns `Unsupported_Cryptographic_Parameters` (ECDSA accepts SHA-256, SHA-384 and SHA-512; FIPS builds refuse SHA-1
RSA signatures). RSASSA-PSS uses the `Mask Generator Hashing Algorithm` (default: the signature hash) and the
`Salt Length`. Sign, and Signature Verify of `Digested Data`, default the `Salt Length` to the digest length.
Signature Verify of `Data` checks exactly the `Salt Length` set by the request (else stored on the key); without
one, it accepts any salt length (recovered from the signature). In non-FIPS builds, an RSASSA-PSS signature that
fails verification is checked again with MGF1 over SHA-1 (the KMIP default) only when neither the request nor the
key sets a `Mask Generator Hashing Algorithm`.

When the request sets none of `Digital Signature Algorithm`, `Padding Method` and `Hashing Algorithm`, the key's
stored Cryptographic Parameters supply them; when the request sets any of them, none of the three stored values is
used. With no parameters at all, the server signs RSASSA-PSS SHA-256 (RSA) or ECDSA SHA-256 (EC) where KMIP 2.1
§6.1.55 expects a failure (see the deviations in the support matrix). Keys on an HSM take the same parameters and
refuse the same contradictions with `Bad_Cryptographic_Parameters`, with one difference: an RSA request without a
`Padding Method` or `Digital Signature Algorithm` (no parameters, or a `Hashing Algorithm` only) signs
RSASSA-PKCS1-v1_5 on an HSM; with no parameters, an HSM EC key signs ECDSA with the curve's hash.

A DSA key (non-FIPS) hashes `Data` with the digest of the `Digital Signature Algorithm` (`DSAWithSHA224`,
`DSAWithSHA256`), else of the `Hashing Algorithm` (SHA-224, SHA-256, SHA-384 or SHA-512), else SHA-256; SHA-1
(`DSAWithSHA1` or `Hashing Algorithm` SHA-1) returns `Unsupported_Cryptographic_Parameters`. `Digested Data` is signed
as given. The signature is the DER `Dss-Sig-Value` of [RFC 3279](https://www.rfc-editor.org/rfc/rfc3279), Section
2.2.2, "DSA Signature Algorithm", and Signature Verify expects the same encoding.

A request `Cryptographic Algorithm` must name the key's own family, otherwise Sign and Signature Verify return
`Bad_Cryptographic_Parameters`:

| Key | Accepted request `Cryptographic Algorithm` |
|-----|--------------------------------------------|
| RSA | `RSA` |
| EC (NIST, Brainpool, secp256k1) | `EC`, `ECDSA`, `ECDH` |
| Ed25519 / Ed448 | `Ed25519` / `Ed448`, or `EC` |
| ML-DSA / SLH-DSA | the key's own parameter set (for example `MLDSA_44` on an ML-DSA-44 key) |

Ed25519, Ed448, ML-DSA and SLH-DSA are pure schemes: any `Digital Signature Algorithm` on these keys returns
`Bad_Cryptographic_Parameters`, and a `Hashing Algorithm` or `Padding Method` is ignored. Only the request's
parameters are checked, not those stored on the key. Keys on an HSM follow the same rule when the server stores their
metadata.

An RSA key used with a non-RSA `Digital Signature Algorithm` returns `Unsupported_Cryptographic_Parameters`. A key
whose Cryptographic Usage Mask lacks `Sign` returns `Incompatible_Cryptographic_Usage_Mask`, an object of the wrong
type `Invalid_Object_Type`, and a key that is not Active `Wrong_Key_Lifecycle_State`. Signature Verify also accepts
Deactivated and Compromised keys, and the unique identifier of an X.509 certificate (KMIP 2.1 §2.1, a Managed
Cryptographic Object): the signature is checked with the certificate's public key, without any chain or trust validation.

## Example - Sign with RSA Private Key

Sign data using an RSA private key with SHA-256.

**Note**: Sign and SignatureVerify operations are available through the KMIP JSON API endpoint but not directly exposed through CLI subcommands. Use direct HTTP requests to the `/kmip/2_1` endpoint.

=== "Sign Request"

    ```json
    {
      "tag": "Sign",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "9382bfec-bd6c-46ed-8f00-90b467f77a15"
        },
        {
          "tag": "CryptographicParameters",
          "type": "Structure",
          "value": [
            {
              "tag": "DigitalSignatureAlgorithm",
              "type": "Enumeration",
              "value": "SHA256WithRSAEncryption"
            }
          ]
        },
        {
          "tag": "Data",
          "type": "ByteString",
          "value": "48656C6C6F2C207369676E61747572652074657374"
        },
        {
          "tag": "InitIndicator",
          "type": "Boolean",
          "value": true
        },
        {
          "tag": "FinalIndicator",
          "type": "Boolean",
          "value": true
        }
      ]
    }
    ```

=== "Sign Response"

    ```json
    {
      "tag": "SignResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "9382bfec-bd6c-46ed-8f00-90b467f77a15"
        },
        {
          "tag": "SignatureData",
          "type": "ByteString",
          "value": "3A4B5C6D7E8F901234567890ABCDEF1234567890ABCDEF1234567890ABCDEF12"
        }
      ]
    }
    ```

## Example - Signature Verification

Verify a signature using the corresponding public key.

=== "SignatureVerify Request"

    ```json
    {
      "tag": "SignatureVerify",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "9382bfec-bd6c-46ed-8f00-90b467f77a15_pk"
        },
        {
          "tag": "CryptographicParameters",
          "type": "Structure",
          "value": [
            {
              "tag": "DigitalSignatureAlgorithm",
              "type": "Enumeration",
              "value": "SHA256WithRSAEncryption"
            }
          ]
        },
        {
          "tag": "Data",
          "type": "ByteString",
          "value": "48656C6C6F2C207369676E61747572652074657374"
        },
        {
          "tag": "SignatureData",
          "type": "ByteString",
          "value": "3A4B5C6D7E8F901234567890ABCDEF1234567890ABCDEF1234567890ABCDEF12"
        },
        {
          "tag": "InitIndicator",
          "type": "Boolean",
          "value": true
        },
        {
          "tag": "FinalIndicator",
          "type": "Boolean",
          "value": true
        }
      ]
    }
    ```

=== "SignatureVerify Response"

    ```json
    {
      "tag": "SignatureVerifyResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "9382bfec-bd6c-46ed-8f00-90b467f77a15_pk"
        },
        {
          "tag": "ValidityIndicator",
          "type": "Enumeration",
          "value": "Valid"
        }
      ]
    }
    ```

## Usage via HTTP API

To use Sign and SignatureVerify operations, send HTTP POST requests to the `/kmip/2_1` endpoint:

```bash
# Sign operation example
curl -X POST -H "Content-Type: application/json" \
      -d '{
        "tag": "RequestMessage",
        "value": [
          {
            "tag": "RequestHeader",
            "value": [
              {
                "tag": "ProtocolVersion",
                "value": [
                  {"tag": "ProtocolVersionMajor", "type": "Integer", "value": 2},
                  {"tag": "ProtocolVersionMinor", "type": "Integer", "value": 1}
                ]
              },
              {"tag": "BatchCount", "type": "Integer", "value": 1}
            ]
          },
          {
            "tag": "BatchItem",
            "value": [
              {"tag": "Operation", "type": "Enumeration", "value": "Sign"},
              {
                "tag": "RequestPayload",
                "value": [
                  {"tag": "UniqueIdentifier", "type": "TextString", "value": "your-key-id"},
                  {"tag": "Data", "type": "ByteString", "value": "48656C6C6F"}
                ]
              }
            ]
          }
        ]
      }' \
      http://localhost:9998/kmip/2_1
```

## Streaming Support

Both Sign and SignatureVerify operations support multi-part requests for large data:

- The `InitIndicator: true` request returns a 16-byte `CorrelationValue`; send it back unchanged with every later part,
  and set `FinalIndicator: true` on the last one.
- `InitIndicator` and `FinalIndicator` together without a `CorrelationValue` make a single-part request.
- Multi-part requests take `Data`, not `DigestedData` (`Invalid_Field`).
- The input is buffered, up to 16 MiB per operation, 64 MiB per user and 256 MiB in total
  (`Server_Limit_Exceeded`).
- For Signature Verify, `SignatureData` may be sent on the Init or the Final part; if it is still missing at the end
  the request fails with `Invalid_Field`.
- An unknown or foreign `CorrelationValue` returns `Invalid_Correlation_Value`.
- HSM keys and OpenPGP (`PGPKey`) keys do not support multi-part requests (`Feature_Not_Supported`).

![Sign multi-part: Init, middle and Final parts with a Correlation Value](diagrams/signature_streaming.svg)
