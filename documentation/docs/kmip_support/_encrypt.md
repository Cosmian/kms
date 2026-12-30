# Encrypt

![Encrypt: key lookup, key checks and encryption](diagrams/encrypt_overview.svg)

## Specification

This operation requests the server to perform an encryption operation on the provided data using a Managed Cryptographic
Object as the key for the encryption operation.

The request contains information about the cryptographic parameters (mode and padding method), the data to be encrypted,
and the IV/Counter/Nonce to use. The cryptographic parameters MAY be omitted from the request as they can be specified
as associated attributes of the Managed Cryptographic Object. The IV/Counter/Nonce MAY also be omitted from the request
if the cryptographic parameters indicate that the server shall generate a Random IV on behalf of the client or the
encryption algorithm does not need an IV/Counter/Nonce. The server does not store or otherwise manage the
IV/Counter/Nonce.

If the Managed Cryptographic Object referenced has a Usage Limits attribute, then the server SHALL obtain an allocation
from the current Usage Limits value prior to performing the encryption operation. If the allocation is unable to be
obtained, the operation SHALL return with a result status of Operation Failed and result reason of Permission Denied.

The response contains the Unique Identifier of the Managed Cryptographic Object used as the key and the result of the
encryption operation.

The success or failure of the operation is indicated by the Result Status (and, if failure, the Result Reason) in the
response header.

## Implementation

Encryption is supported for symmetric keys, public keys, certificates, and OpenPGP keys (`PGPKey`, non-FIPS mode). To see the list of supported cryptographic algorithms, please refer to [Supported Algorithms](../certifications_and_compliance/cryptographic_algorithms/algorithms.md).

3DES encryption is refused (NIST SP 800-131A): an Encrypt with a 3DES key returns `Unsupported_Cryptographic_Parameters`.

A symmetric key is bound to its Cryptographic Algorithm: an Encrypt or Decrypt whose request `Cryptographic Algorithm`
differs from the key's returns `Bad_Cryptographic_Parameters` (for example AES under an HMAC key, or ChaCha20-Poly1305
under an AES key). A `ChaCha20` key also serves ChaCha20-Poly1305. A key with no recorded algorithm is not bound.

Non-FIPS builds also encrypt with Camellia, ARIA and SM4 keys (see [Create](./_create.md)), single-part only:

| Key      | Block Cipher Mode            | IV/Counter/Nonce | Tag      |
|----------|------------------------------|------------------|----------|
| Camellia | `CBC` (default)              | 16 bytes         | none     |
| ARIA     | `GCM` (default), `CBC`       | 12 bytes (GCM), 16 bytes (CBC) | 16 bytes (GCM) |
| SM4      | `CBC` (default)              | 16 bytes         | none     |

CBC uses PKCS#5 padding unless the `Padding Method` is `None`, as for AES-CBC. ARIA-GCM takes `Authenticated
Encryption Additional Data`. SM4 has no GCM mode. Any other mode returns `Unsupported Cryptographic Parameters`, and a
multi-part request returns `Feature Not Supported`. The algorithms and their standards are listed in
[Camellia, ARIA and SM4](../certifications_and_compliance/cryptographic_algorithms/algorithms.md#camellia-aria-and-sm4).

Symmetric encryption can be split into parts (`Init Indicator`, `Correlation Value`, `Final Indicator`); see
[multi-part decryption](./_decrypt.md#multi-part-decryption) for the rules and limits. Each part returns its own
ciphertext; a server-generated IV comes with the first part and the authentication tag with the final part. Only
symmetric keys can be used for multi-part encryption (`Feature Not Supported` otherwise). Bulk encryption of several
items always uses a fresh random IV per item: a request that supplies an IV for several items is rejected with
`Invalid Field`.

Covercrypt (non-FIPS) uses the same bulk format. When the plaintext that follows the encryption policy in the
request data is a serialized `BulkData`, the server encapsulates once for the whole request and returns a `BulkData`
of ciphertexts, each made of the shared encapsulation followed by its own encrypted payload, so every ciphertext
can also be decrypted on its own. Decrypting a `BulkData` of such ciphertexts opens the shared encapsulation once
instead of once per item.

![Multi-part encryption: init, correlation value and final part](diagrams/encrypt_multi-part.svg)

IV and tag rules:

- `IV Length` sizes a server-generated IV and is ignored when the request carries an IV. It is in bits: a multiple of 8,
  at most 1024, and equal to the cipher's nonce size except for GCM; otherwise the request fails with
  `Bad Cryptographic Parameters`. A length in bytes equal to the nonce size (for example `12`) is also accepted. A
  server-generated GCM IV is at least 96 bits long.
- A FIPS build always generates the AES-GCM IV inside the OpenSSL FIPS provider (NIST SP 800-38D §9.1, FIPS 140-3
  IG C.H) and returns it in `IV/Counter/Nonce`: a request that carries an IV for an AES-GCM encryption is refused,
  and `Tag Length` must be 16 bytes. Decryption accepts the 96-bit IV the server generated. A non-FIPS build still
  accepts an IV chosen by the client, which must then be unique under one key.
- The server counts the server-generated AES-GCM IVs of each key (one per single-part request, per multi-part
  stream and per bulk item) and fails `Encrypt` with `Permission Denied` once a key has made 2^32 of them
  (SP 800-38D §8.3); decryption is not affected. See the [`gcm_invocations` table](../configuration/database/tables.md#gcm_invocations).
- Pure ChaCha20 (non-FIPS builds only) takes an 8-byte nonce (the original variant used by the KMIP test vectors) or
  a 12-byte nonce (RFC 8439 §2.4); the block counter starts at 0 and one nonce encrypts at most 2^32 blocks of
  64 bytes. Other nonce lengths fail with `Invalid Field`. It needs a key whose Cryptographic Algorithm is ChaCha20
  (or, for a legacy key, unset); any other key fails with `Bad Cryptographic Parameters` ("ChaCha20 requires a
  ChaCha20 key"). Encrypt and Decrypt apply the same rules:
    - The key's stored `IV Length` (in its Cryptographic Parameters) pins the nonce: `64` accepts only 8-byte nonces,
    `96` only 12-byte nonces. Create, Register, Import, Re-Key and Derive Key refuse any other value with
    `Invalid Attribute Value`, and a key stored with one before this check fails Encrypt and Decrypt with
    `Invalid Field`. The pin (or its absence)
    is fixed when the key is created, registered or imported: an Add, Set, Modify or Delete Attribute that would
    change it fails with `Invalid Attribute Value` ("the IV Length of a ChaCha20 key is fixed at creation"; a
    [deviation](./support.md#deviations-from-the-kmip-specification) from KMIP 2.1 §4.16); other Cryptographic
    Parameters fields can still change. An Import with `Replace Existing` (allowed to the key owner only) replaces
    the key material and all its attributes, the pin included. Re-Key gives the replacement key (new key material,
    so a new keystream) the `IV Length` of the Re-Key request's Cryptographic Parameters, else the old key's.
    - On a key without that pin, a 12-byte nonce whose first 4 bytes are zero fails with `Invalid Field`: it would
    reuse the keystream of the 8-byte nonce made of its last 8 bytes. A key pinned to `96` accepts it.
    - A request `IV Length` must be `64` or `96`, match the key's pin and match the length of a supplied nonce;
    otherwise the request fails with `Invalid Field`.
    - With no nonce in the request, the server generates 12 bytes with a non-zero prefix when the request or key
    `IV Length` is `96`, else 8 bytes. Bulk encryption prefixes each item with a nonce of that length (a nonce
    supplied for a single bulk item must have it), and bulk decryption reads a prefix of that length.
- AES-CTR, AES-CFB (CFB-128) and AES-OFB (non-FIPS builds only, NIST SP 800-38A) take a 16-byte IV, which is the
  whole initial counter block for CTR; AES-CCM (non-FIPS builds only, NIST SP 800-38C) takes a 12-byte nonce and
  produces a 16-byte tag. A supplied IV or nonce of another length fails with `Invalid Field`. These four modes are
  single-part only, ignore `Padding Method`, and CTR, CFB and OFB ignore additional authenticated data. See
  [AES CTR, CFB and OFB](../certifications_and_compliance/cryptographic_algorithms/algorithms.md#aes-ctr-cfb-and-ofb)
  and [AES CCM](../certifications_and_compliance/cryptographic_algorithms/algorithms.md#aes-ccm).
- `Random IV` set to false with no IV in the request fails with `Missing Initialization Vector`.
- `Fixed Field Length`, `Invocation Field Length`, `Counter Length` and `Initial Counter Value` fail with
  `Unsupported Cryptographic Parameters`, for single, bulk and multi-part encryption.
- For GCM and ChaCha20-Poly1305, `Tag Length` must be 12 to 16 bytes, and for CCM exactly 16
  (`Bad Cryptographic Parameters` otherwise); a `Tag Length` on a non-AEAD mode fails with
  `Unsupported Cryptographic Parameters`.
- Unsupported block cipher modes and padding methods fail with `Unsupported Cryptographic Parameters`.

A key in the wrong state fails with `Wrong Key Lifecycle State`, a usable object of the wrong type with
`Invalid Object Type`, and a key whose Cryptographic Usage Mask lacks `Encrypt` with
`Incompatible Cryptographic Usage Mask`.

## Example - AES GCM encryption

Encrypting the text `Hello, world!` with symmetric key `027cced1-ff2b-4bd3-a200-db1041583bd` (go to [Create](./_create.md)
to see how to create the symmetric key).

Corresponding [KMS CLI](../kms_clients/index.md) command:

```shell
ckms sym encrypt -t "MySymmetricKey" /tmp/hello_world.txt
```

*Note*: the file `/tmp/hello_world.txt` contains the text `Hello, world!`.

Please note that the response contains:

- the encrypted data
- the nonce: 12 bytes
- the authentication tag: 16 bytes

=== "Request"

    ```json
    {
      "tag": "Encrypt",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "[\"MySymmetricKey\"]"
        },
        {
          "tag": "CryptographicParameters",
          "type": "Structure",
          "value": [
            {
              "tag": "BlockCipherMode",
              "type": "Enumeration",
              "value": "GCM"
            },
            {
              "tag": "CryptographicAlgorithm",
              "type": "Enumeration",
              "value": "AES"
            }
          ]
        },
        {
          "tag": "Data",
          "type": "ByteString",
          "value": "48656C6C6F2C20776F726C64210A"
        }
      ]
    }

    ```

=== "Response"

    ```json
    {
      "tag": "EncryptResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "027cced1-ff2b-4bd3-a200-db1041583bdc"
        },
        {
          "tag": "Data",
          "type": "ByteString",
          "value": "40D59A0735811135749A507FDEB3"
        },
        {
          "tag": "IVCounterNonce",
          "type": "ByteString",
          "value": "DBDD622A64F7D65E75894B1B"
        },
        {
          "tag": "AuthenticatedEncryptionTag",
          "type": "ByteString",
          "value": "50FCE680540BD3E96EFA9218A2F1009D"
        }
      ]
    }
    ```

## Example - Covercrypt

Encrypting the text `Hello, world!` with the Covercrypt master public key `0fd1f684-156c-4ca6-adc2-0a6f4b620463`
(go to  [Create Key Pair](./_create_key_pair.md) to see how to create the mater key pair) and attributes `Security Level::Confidential && Department::FIN`.

Corresponding [KMS CLI](../kms_clients/index.md) command:

```shell
ckms cc encrypt -k 0fd1f684-156c-4ca6-adc2-0a6f4b620463 \
 /tmp/hello_world.txt "Security Level::Confidential && Department::FIN"
```

*Note*: the file `/tmp/hello_world.txt` contains the text `Hello, world!`.

In the request, please note that the `Data` parameter contains:

- the length of the bytes of the attributes: `47 = 2F` in hexadecimal
- the attributes as bytes: `Security Level::Confidential && Department::FIN`
- the bytes to encrypt: `Hello, world!` as UTF-8 bytes

=== "Request"

    ```json
    {
      "tag": "Encrypt",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "0fd1f684-156c-4ca6-adc2-0a6f4b620463"
        },
        {
          "tag": "CryptographicParameters",
          "type": "Structure",
          "value": [
            {
              "tag": "CryptographicAlgorithm",
              "type": "Enumeration",
              "value": "CoverCrypt"
            }
          ]
        },
        {
          "tag": "Data",
          "type": "ByteString",
          "value": "2F5365637572697479204C6576656C3A3A436F6E666964656E7469616C202626204465706172746D656E743A3A46494E0048656C6C6F2C20776F726C64210A"
        }
      ]
    }
    ```

=== "Response"

    ```json
    {
      "tag": "EncryptResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "0fd1f684-156c-4ca6-adc2-0a6f4b620463"
        },
        {
          "tag": "Data",
          "type": "ByteString",
          "value": "AEA6CF824612448B8445CAF46F9D987161706DAD6E43DFD1A57DD0F39869DC39A68096657A3EDC03CBC619D563744D2CC9819B6A9AB9A3893FD27F452F49A244A8CAA42279C4705D4D3A9E04D2B7887F0100D947F27D27BBD1D06F5A65087F73B8AAB617568761273282D4C14770FFCBA47200D02DDB4C48E1028DC5C50DE860A10A26E35AC405EFE6405486B56E9968594471075687D7BF6935BD003D"
        },
        {
          "tag": "IVCounterNonce",
          "type": "ByteString",
          "value": "1A2B3C4D5E6F708192A3B4C5D6E7F801"
        },
        {
          "tag": "AuthenticatedEncryptionTag",
          "type": "ByteString",
          "value": "0DCB3857D841616BF7262193BC19CBC5"
        }
      ]
    }
    ```
