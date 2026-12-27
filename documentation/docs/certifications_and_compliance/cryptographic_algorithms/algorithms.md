# Cryptographic Algorithms

The Eviden server supports a large, and growing, list of cryptographic algorithms.
This page lists the supported algorithms, their details and their reference in various standards.
FIPS compliant algorithms are also listed with the corresponding NIST standard.

Keys and certificates for all the listed algorithms can be generated, imported, exported, wrapped,
unwrapped... using the Eviden KMS server [API](../../kmip_support/json_ttlv_api.md) or [KMS CLI](../../kms_clients/index.md)

Should you require a specific algorithm or standard to be supported, please directly open a ticket or pull request on the [Github repository](https://github.com/Cosmian/kms).

![Algorithm families of the Eviden KMS and the KMIP operations that expose them](diagrams/algorithms_overview.svg)

## Key-wrapping schemes

The Eviden server supports key-wrapping via the `Import`(unwrapping) and `Export` (wrapping) kmip operations.
The (un)wrapping key identifier may be that of a key or a certificate.
In the latter case, the public key (or the associated private key for unwrapping, if any) will be retrieved and used.

The supported key-wrapping algorithms are:

| Algorithm            | Wrap Key Type                        | FIPS mode           | Description                                                                                                     |
| -------------------- | ------------------------------------ | ------------------- | --------------------------------------------------------------------------------------------------------------- |
| AES-KW               | Symmetric key wrapping               | NIST SP 800-38F     | Symmetric key-wrapping without padding as defined in [RFC3394](https://tools.ietf.org/html/rfc3394).            |
| AES-KWP              | Symmetric key wrapping               | NIST SP 800-38F     | Symmetric key-wrapping with padding as defined in [RFC5649](https://tools.ietf.org/html/rfc5649).               |
| CKM_RSA_PKCS         | RSA PKCS#1 v1.5                      | Not anymore         | RSA WITH PKCS#1 v1.5 padding - removed by NIST approved algorithms for key wrapping in FIPS 140-3               |
| CKM_RSA_PKCS_OAEP    | RSA key wrapping                     | NIST 800-56B rev. 2 | RSA OAEP with NIST approved hashing functions for RSA key size 2048, 3072 or 4096 bits.                         |
| CKM_RSA_AES_KEY_WRAP | RSA-AES hybrid key wrapping          | NIST SP 800-38F     | RSA OAEP with NIST approved hashing functions and AES-KWP for RSA key size 2048, 3072 or 4096 bits.             |
| Salsa Sealed Box     | X25519, Ed25519 and Salsa20 Poly1305 | No                  | ECIES compatible with libsodium [Sealed Boxes](https://doc.libsodium.org/public-key_cryptography/sealed_boxes). |
| ECIES                | P-256, P-384, P-521                  | No                  | ECIES with a NIST curve: P-256 uses SHAKE128 + AES-128-GCM; P-384 and P-521 use SHAKE256 + AES-256-GCM.         |

Any encryption scheme below can be used for key-wrapping as well, except Camellia, ARIA and SM4.

## Encryption schemes

Encryption is supported via the `Encrypt` and `Decrypt` kmip operations.
For bulk operations (i.e. encrypting/decrypting multiple data with the same key),
please refer to [KMIP Messages](../../kmip_support/messages.md) that allow combining multiple operations in a
single request.

Encryption can be performed using a key or a certificate. Decryption can be performed using a key.

The supported encryption algorithms are:

| Algorithm         | Encryption Key Type                                     | FIPS mode           | Description                                                                                                              |
| ----------------- | ------------------------------------------------------- | ------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Covercrypt        | Covercrypt                                              | No                  | A fast post-quantum attribute based scheme: [Covercrypt](https://github.com/Cosmian/cover_crypt).                        |
| AES GCM           | Symmetric authenticated encryption with additional data | NIST FIPS 197       | The NIST standardized symmetric encryption in [FIPS 197](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf). |
| AES XTS           | Symmetric, not authenticated                            | NIST SP 800-38E     | Used in disk encryption. Requires 2 keys (e.g. a double-sized key)                                                       |
| AES GCM-SIV       | Symmetric, authenticated, synthetic IV                  | No                  | Used for deterministic encryption and encryption of very large data sets.                                                |
| FPE FF1           | Symmetric, format-preserving encryption                 | No                  | NIST SP 800-38G FF1 format-preserving encryption for text, integers, and floating-point values through KMIP Encrypt/Decrypt. |
| ChaCha20-Poly1305 | Symmetric authenticated encryption with additional data | No                  | A popular symmetric encryption algorithm standardized in [RFC-8439](https://www.rfc-editor.org/info/rfc8439/)              |
| ChaCha20          | Symmetric stream cipher, not authenticated              | No                  | The ChaCha20 stream cipher of [RFC-8439](https://www.rfc-editor.org/info/rfc8439/), with an 8-byte or 12-byte nonce.      |
| Camellia CBC      | Symmetric block cipher, not authenticated               | No                  | Camellia ([RFC 3713](https://www.rfc-editor.org/rfc/rfc3713)) in CBC mode (NIST SP 800-38A), 128, 192 or 256-bit keys. Non-FIPS only. |
| ARIA GCM, ARIA CBC | Symmetric block cipher; GCM is authenticated           | No                  | ARIA ([RFC 5794](https://www.rfc-editor.org/rfc/rfc5794)) in GCM (NIST SP 800-38D, the default) or CBC mode, 128, 192 or 256-bit keys. Non-FIPS only. |
| SM4 CBC           | Symmetric block cipher, not authenticated               | No                  | SM4 (GB/T 32907-2016, see [RFC 8998](https://www.rfc-editor.org/rfc/rfc8998)) in CBC mode, 128-bit keys. Non-FIPS only. |
| CKM_RSA_PKCS      | RSA PKCS#1 v1.5                                         | Not anymore         | RSA WITH PKCS#1 v1.5 padding - removed by NIST approved algorithms for encryption in FIPS 140-3                          |
| CKM_RSA_PKCS_OAEP | RSA encryption with OAEP padding                        | NIST 800-56B rev. 2 | RSA OAEP with NIST approved hashing functions for RSA key size 2048, 3072 or 4096 bits.                                  |
| Salsa Sealed Box  | X25519, Ed25519 and Salsa20 Poly1305                    | No                  | ECIES compatible with libsodium [Sealed Boxes](https://doc.libsodium.org/public-key_cryptography/sealed_boxes).          |
| ECIES             | P-256, P-384, P-521                                     | No                  | ECIES with a NIST curve: P-256 uses SHAKE128 + AES-128-GCM; P-384 and P-521 use SHAKE256 + AES-256-GCM.                  |

## Algorithms Details

### Covercrypt

[Covercrypt](https://github.com/Cosmian/cover_crypt) is a new post-quantum cryptographic algorithm,
being standardized at [ETSI](https://www.etsi.org/) that allows creating ciphertexts for a set of
attributes and issuing user keys with access policies over these attributes. User keys are traceable
with a unique fingerprint.

### AES GCM

AES is described in  [NIST FIPS 197](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf). In
Eviden KMS it is used as a data encryption mechanism (DEM) with the Galois Counter Mode of
operation ([GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)) with a 96 bits nonce, a 128 bits tag
with and key sizes of 128, 192 or 256 bits.

### FPE FF1

Eviden KMS supports [NIST SP 800-38G](https://csrc.nist.gov/pubs/sp/800/38/g/final) FF1
format-preserving encryption in non-FIPS mode through the KMIP `Encrypt` and `Decrypt`
operations when the `Cryptographic Algorithm` is set to `FPE_FF1`.

The server supports three data shapes:

- text values, using the alphabet name or a custom alphabet in `AuthenticatedEncryptionAdditionalData`
- integer values, using JSON metadata such as `{"type":"integer","alphabet":"numeric"}`
- floating-point values, using JSON metadata such as `{"type":"float"}`

The tweak is supplied through `IVCounterNonce`. The CLI exposes the same flow via `ckms fpe`
commands: `ckms fpe keys create`, `ckms fpe encrypt`, and `ckms fpe decrypt`.

### ChaCha20-Poly1305

ChaCha20-Poly1305 is a symmetric authenticated encryption algorithm that is described
in [RFC-8439](https://www.rfc-editor.org/info/rfc8439/). The algorithm is not standardized by NIST but
is a popular secure alternative to AES-GCM and is used in the same way, in particular by Google.

### ChaCha20

Pure ChaCha20 (non-FIPS, `Cryptographic Algorithm` = `ChaCha20`, no authentication tag) takes a
256-bit key and either:

- a 12-byte nonce, as in [RFC 8439](https://www.rfc-editor.org/info/rfc8439/): the 16-byte IV is a
  32-bit block counter starting at 0 followed by the 96-bit nonce;
- an 8-byte nonce, as in the KMIP test vectors: the IV is the 32-bit block counter, four zero bytes,
  then the 64-bit nonce.

Either way one nonce encrypts at most 2^32 blocks of 64 bytes.

A key's `IV Length` attribute (64 or 96 bits) pins the nonce length and is fixed at creation; Create,
Register, Import, Re-Key and Derive Key refuse any other value. On a key without `IV Length`, a
12-byte nonce whose first 4 bytes are zero is refused, because it would reuse the keystream of an
8-byte nonce. A nonce generated by the server is 12 bytes when the request or key `IV Length` is 96,
8 bytes otherwise.

### Camellia, ARIA and SM4

Non-FIPS builds create Camellia ([RFC 3713](https://www.rfc-editor.org/rfc/rfc3713)), ARIA
([RFC 5794](https://www.rfc-editor.org/rfc/rfc5794)) and SM4 (the Chinese national standard GB/T 32907-2016, described
in [RFC 8998](https://www.rfc-editor.org/rfc/rfc8998)) symmetric keys with `Create` or `DeriveKey`, and encrypt and
decrypt with them through the KMIP `Encrypt` and `Decrypt` operations. FIPS builds refuse these algorithms with `Feature_Not_Supported`.

| Algorithm | Key lengths (bits)              | Block Cipher Modes                          | Default mode |
| --------- | ------------------------------- | ------------------------------------------- | ------------ |
| Camellia  | 128, 192, 256 (default 256)     | CBC                                         | CBC          |
| ARIA      | 128, 192, 256 (default 256)     | GCM (12-byte nonce, 16-byte tag), CBC       | GCM          |
| SM4       | 128 (default 128)               | CBC                                         | CBC          |

- CBC ([NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final)) takes a 16-byte IV and uses PKCS#5 padding
  unless the `Padding Method` is `None`, as for AES-CBC.
- ARIA-GCM follows the Galois/Counter Mode of [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), as
  used with ARIA by [RFC 6209](https://www.rfc-editor.org/rfc/rfc6209); it takes additional authenticated data.
- SM4 is CBC only: the OpenSSL binding the KMS uses has no SM4-GCM cipher.
- Only single-part requests are supported; multi-part encryption or decryption returns `Feature_Not_Supported`.
- Any other key length returns `Invalid_Attribute_Value` on `Create` and `DeriveKey`; any other mode returns
  `Unsupported_Cryptographic_Parameters` on `Encrypt` and `Decrypt`.
- These keys are not key-encryption keys: key wrapping is AES only, so wrapping or unwrapping a key with a Camellia,
  ARIA or SM4 key returns `Unsupported_Cryptographic_Parameters`.

### DSA and Diffie-Hellman key pairs

Non-FIPS builds create DSA and Diffie-Hellman (DH) key pairs with `Create Key Pair`, and register Transparent DH keys.
FIPS builds refuse these key pairs with `Feature_Not_Supported`.

- **DSA** ([FIPS 186-4](https://csrc.nist.gov/pubs/fips/186-4/final)): 2048 or 3072-bit keys (default 3072). OpenSSL
  generates fresh domain parameters for each key pair. [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) no
  longer approves DSA for signature generation (it may still be used to verify signatures), which is why it is
  non-FIPS only. See [Signature schemes](#signature-schemes) for the DSA `Sign` and `Signature Verify` parameters.
- **DH** (PKCS #3 and ANSI X9.42 keys): key pairs are generated on the 2048, 3072 or 4096-bit MODP groups 14, 15 and
  16 of [RFC 3526](https://www.rfc-editor.org/rfc/rfc3526) (generator 2), selected by the Cryptographic Length
  (default 3072). [NIST SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final) Appendix D lists these
  safe-prime groups as approved FFC groups. Registered Transparent DH keys may use other groups, such as those of
  [RFC 5114](https://www.rfc-editor.org/rfc/rfc5114). See [Key derivation](#key-derivation-kmip-derivekey) for DH
  `Derive Key`.

### AES-KWP

Allows to symmetrically wrap keys using [RFC5649](https://tools.ietf.org/html/rfc5649) which is also
standardized as PKCS#11 CKM_AES_KEY_WRAP_PAD and described
in [NIST SP 800-38F](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38F.pdf).

### CKM_RSA_PKCS

A.k.a PKCS #1 v1.5 RSA as specified in
[PKCS#11 v2.40](https://docs.oasis-open.org/pkcs11/pkcs11-curr/v3.0/os/pkcs11-curr-v3.0-os.html#_Toc30061135).

The algorithm is not recommended by NIST for encryption or key wrapping in FIPS 140-3. It is still
supported for signature operations.

The maximum plaintext length is `k-11` where `k` is the length in octets of the RSA modulus
The output length is the same as the modulus length.

### CKM_RSA_PKCS_OAEP

A.k.a PKCS #1 RSA OAEP as specified
in [PKCS#11 v2.40](http://docs.oasis-open.org/pkcs11/pkcs11-curr/v2.40/cos01/pkcs11-curr-v2.40-cos01.html#_Toc408226895).
This scheme is part of
the [NIST 800-56B rev. 2 recommendation](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Br2.pdf)
available at section 7.2.2.

The maximum plaintext length is `k-2-2*hLen` where

- `k` is the length in octets of the RSA modulus
- `hLen` is the length in octets of the hash function output

The output length is the same as the modulus length.

The default hash function is SHA-256 but any NIST approved hash functions can be used for the OAEP
scheme as
listed in

- [NIST FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf): SHA-1, SHA-224,
  SHA-256, SHA-384,
  SHA-512
- [NIST FIPS 202](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf): SHA3-224, SHA3-256,
  SHA3-384,
  SHA3-512

Set the corresponding name of the hash function in the `Cryptographic Parameters` when performing a
KMIP operation.

To request this algorithm using the KMIP `Encrypt/Decrypt` operation, or key-wrapping as part of
the `Import/Export`
operations, specify the id/tags of an RSA key and set the `Cryptographic Algorithm` to `RSA`.

### CKM_RSA_AES_KEY_WRAP

A PKCS#11 key wrapping mechanism that is supported by most HSMs.

The scheme asymmetrically wrap keys as
described [here](http://docs.oasis-open.org/pkcs11/pkcs11-curr/v2.40/cos01/pkcs11-curr-v2.40-cos01.html#_Toc408226908)
and allows wrapping keys of any size using using a hybrid RSA/AES scheme.

Since old similar wrapping methods based on RSA used naive RSA encryption and could present some
flaws, it aims at a generally more secure method to wrap keys:

- Receive data of the form `c|wk` where `|` is the concatenation operator.
  Distinguish `c` and `wk`, respectively the encrypted `kek` and the wrapped key. First decrypt the
  key-encryption-key `kek` using RSA-OAEP, then proceed to unwrap the key by
  decrypting `m = dec(wk, kek)` using AES-KWP as specified
  in [RFC5649](https://tools.ietf.org/html/rfc5649).

![CKM_RSA_AES_KEY_WRAP: how the KMS unwraps a key on Import](diagrams/algorithms_rsa-aes-unwrap.svg)

The algorithm can be used with any NIST approved hash function described above; set the
corresponding value in the `Cryptographic Parameters` when performing a KMIP operation.

To request this algorithm using key-wrapping as part of the `Import/Export` operations, specify the
id/tags of an RSA key as the wrapping key and set the `Cryptographic Algorithm` to `RSA` and
the `Padding Method` to `None` in the `Key Wrapping Specification`.

!!! note "Why `PaddingMethod::None` selects `CKM_RSA_AES_KEY_WRAP`"
    In the Eviden KMIP routing logic, the **padding method discriminates** between the three RSA
    wrapping schemes:

    | Padding Method | Algorithm selected               |
    | -------------- | -------------------------------- |
    | `None`         | **CKM_RSA_AES_KEY_WRAP** (this scheme) |
    | `OAEP`         | CKM_RSA_PKCS_OAEP                |
    | `PKCS1v15`     | CKM_RSA_PKCS (non-FIPS only)     |

    `PaddingMethod::None` **does not mean unpadded RSA**. It is the signal to route toward the
    hybrid RSA/AES wrapping scheme. The RSA OAEP padding is still applied internally — the field
    merely selects _which_ wrapping scheme to invoke.

The following JSON TTLV snippet shows the `CryptographicParameters` to embed in a
`KeyWrappingSpecification` on an `Export` or `Import` request:

```json
{
  "tag": "CryptographicParameters",
  "type": "Structure",
  "value": [
    {
      "tag": "CryptographicAlgorithm",
      "type": "Enumeration",
      "value": "RSA"
    },
    {
      "tag": "PaddingMethod",
      "type": "Enumeration",
      "value": "None"
    },
    {
      "tag": "HashingAlgorithm",
      "type": "Enumeration",
      "value": "SHA256"
    }
  ]
}
```

This algorithm is compatible with the one used in Google KMS.

### Salsa sealed box

An ECIES scheme that uses X25519 and XSalsa20-Poly1305 and is compatible with
libsodium [Sealed Boxes](https://doc.libsodium.org/public-key_cryptography/sealed_boxes).

An Ed25519 key can be used; it will be automatically converted to X25519 first.

### Ecies with NIST Curves

Although there is no specific FIPS standard for hybrid encryption, the ECIES encryption scheme is
based on FIPS compliant cryptographic primitives only and uses the same algorithm as the Salsa
Sealed Boxes. It supports the NIST P curves starting at P-256, and uses AES-128-GCM and SHAKE128
for curves with security strength $s \leq 128$ bits:

- `P-256`

and AES-256-GCM and SHAKE256 for curves with security strength $s > 128$ bits:

- `P-384`
- `P-521`

### PQC Hybridized KEM

The Eviden KMS supports Post-Quantum Cryptography (PQC) hybridized Key Encapsulation Mechanisms (KEM)
via the [cosmian_cover_crypt](https://github.com/Cosmian/cover_crypt) crate. This crate provides
a configurable KEM framework that can operate in pure classical, pure post-quantum, or hybrid mode
by combining a pre-quantum KEM with a post-quantum KEM through a KEM combiner (using SHA-256).

The available pre-quantum KEMs are:

- **P-256** — ECDH-based KEM on the NIST P-256 curve (via OpenSSL).
- **Curve25519** — ECDH-based KEM on Curve25519.

The available post-quantum KEMs are:

- **ML-KEM-512** — NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) lattice-based KEM at security level 1.
- **ML-KEM-768** — NIST FIPS 203 lattice-based KEM at security level 3.

The hybridized combinations pair one classical and one post-quantum KEM:

| Hybrid variant          | Pre-quantum | Post-quantum | Approximate security |
| ----------------------- | ----------- | ------------ | -------------------- |
| ML-KEM-512 + P-256      | P-256       | ML-KEM-512   | ~128 bits            |
| ML-KEM-768 + P-256      | P-256       | ML-KEM-768   | ~192 bits            |
| ML-KEM-512 + Curve25519 | Curve25519  | ML-KEM-512   | ~128 bits            |
| ML-KEM-768 + Curve25519 | Curve25519  | ML-KEM-768   | ~192 bits            |

The hybrid approach ensures that security is maintained even if one of the two underlying KEMs
is broken: the combined shared secret remains secure as long as at least one component KEM is secure.

Key generation, encapsulation and decapsulation are exposed via the KMS CLI under
`ckms pqc` (non-FIPS builds only, since `ConfigurableKEM` is not served by the FIPS provider) using algorithm names `ml-kem-512-p256`, `ml-kem-768-p256`,
`ml-kem-512-curve25519`, and `ml-kem-768-curve25519`.

### OpenSSL Native PQC Algorithms

Starting with OpenSSL 3.5, the Eviden KMS also provides direct support for OpenSSL-native Post-Quantum
Cryptography algorithms standardized by NIST in August 2024. ML-KEM, ML-DSA, SLH-DSA and `X25519MLKEM768` are
available in FIPS and non-FIPS builds (they are served by the OpenSSL FIPS provider 3.5.9); `X448MLKEM1024` is
available in **non-FIPS builds only**.

KMIP 2.0 and 2.1 do not define these algorithms. Until KMIP 3.0 is supported
([#952](https://github.com/Cosmian/kms/issues/952)), KMIP 2.x requests use the KMIP 3.0 `Cryptographic Algorithm`
values, a deviation from KMIP 2.1 §11, which reserves unlisted values for future KMIP versions (see the
[deviations](../../kmip_support/support.md#deviations-from-the-kmip-specification)):

| Algorithm                                | KMIP 3.0 `Cryptographic Algorithm` value |
| ---------------------------------------- | ---------------------------------------- |
| ML-KEM-512, ML-KEM-768, ML-KEM-1024      | `0x00000039` to `0x0000003B`             |
| ML-DSA-44, ML-DSA-65, ML-DSA-87          | `0x0000003C` to `0x0000003E`             |
| SLH-DSA (12 variants, SHA2 then SHAKE)   | `0x0000003F` to `0x0000004A`             |

#### ML-KEM — Key Encapsulation Mechanism (NIST FIPS 203)

[ML-KEM](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) (Module-Lattice-Based
Key-Encapsulation Mechanism) is a lattice-based KEM standardized in
[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). It supersedes the CRYSTALS-Kyber
candidate from the NIST PQC competition.

| Variant     | Security level | Approximate security |
| ----------- | -------------- | -------------------- |
| ML-KEM-512  | NIST L1        | ~128 bits            |
| ML-KEM-768  | NIST L3        | ~192 bits            |
| ML-KEM-1024 | NIST L5        | ~256 bits            |

Key generation, encapsulation, and decapsulation are exposed via the KMS CLI under `ckms pqc keys create`,
`ckms pqc encapsulate` and `ckms pqc decapsulate`.

#### OpenSSL Hybrid KEM

OpenSSL also provides hybrid combinations that pair a classical elliptic-curve Diffie-Hellman key
exchange with ML-KEM, following the
[IETF draft for hybrid key exchange in TLS 1.3](https://datatracker.ietf.org/doc/html/draft-ietf-tls-hybrid-design).

| Variant        | Classical component | Post-quantum component | Approximate security |
| -------------- | ------------------- | ---------------------- | -------------------- |
| X25519MLKEM768 | X25519              | ML-KEM-768             | ~192 bits            |
| X448MLKEM1024  | X448                | ML-KEM-1024            | ~256 bits            |

Key generation, encapsulation, and decapsulation for these hybrid variants use the same commands.

#### PQC KEM-DEM file encryption (`ckms pqc encrypt`)

`ckms pqc encrypt` / `ckms pqc decrypt` and the Web UI pages **PQC → Encrypt / Decrypt** encrypt data
under any KEM key above (ML-KEM, `X25519MLKEM768`; `X448MLKEM1024` and ConfigurableKEM in non-FIPS builds
only). The KMS performs the KEM encapsulation (FIPS 203 for ML-KEM) or decapsulation; the client then:

- derives a 256-bit key with HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869),
  [NIST SP 800-56C Rev. 2](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final) two-step derivation) from the
  shared secret, without salt, with info `Cosmian KMS PQC KEM-DEM v1`;
- encrypts with AES-256-GCM ([NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)), 96-bit
  nonce, 128-bit tag, the header below as additional authenticated data.

File layout (version 1):
`0x01 ‖ LEB128(len(encapsulation)) ‖ encapsulation ‖ nonce (12 bytes) ‖ ciphertext ‖ tag (16 bytes)`.

`ckms` runs HKDF and AES-GCM in OpenSSL, which also generates the nonce (a caller-chosen nonce is refused in
FIPS builds). The Web UI runs them in the browser's WebCrypto API, outside the KMS FIPS module. Both produce
the same format.

#### ML-DSA — Lattice-Based Digital Signature (NIST FIPS 204)

[ML-DSA](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) (Module-Lattice-Based Digital
Signature Algorithm) is a lattice-based signature scheme standardized in
[NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). It supersedes the CRYSTALS-Dilithium
candidate.

| Variant   | Security level | Approximate security |
| --------- | -------------- | -------------------- |
| ML-DSA-44 | NIST L2        | ~128 bits            |
| ML-DSA-65 | NIST L3        | ~192 bits            |
| ML-DSA-87 | NIST L5        | ~256 bits            |

Key generation, signing, and verification are exposed via the KMS CLI under `ckms pqc keys create`,
`ckms pqc sign` and `ckms pqc sign-verify`.

#### SLH-DSA — Hash-Based Digital Signature (NIST FIPS 205)

[SLH-DSA](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) (Stateless Hash-Based Digital
Signature Algorithm) is a hash-based signature scheme standardized in
[NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). It supersedes the SPHINCS+ candidate
and is the only standardized PQC signature scheme not based on lattices.

Variants follow the naming convention `SLH-DSA-<hash>-<level><speed>` where:

- `<hash>` is either `SHA2` or `SHAKE`
- `<level>` is `128`, `192`, or `256` (security level in bits)
- `<speed>` is `s` (small signature, slower signing) or `f` (fast signing, larger signature)

| Variant            | Hash  | Security | Signature size | Signing speed |
| ------------------ | ----- | -------- | -------------- | ------------- |
| SLH-DSA-SHA2-128s  | SHA2  | ~128 bit | Small          | Slow          |
| SLH-DSA-SHA2-128f  | SHA2  | ~128 bit | Large          | Fast          |
| SLH-DSA-SHA2-192s  | SHA2  | ~192 bit | Small          | Slow          |
| SLH-DSA-SHA2-192f  | SHA2  | ~192 bit | Large          | Fast          |
| SLH-DSA-SHA2-256s  | SHA2  | ~256 bit | Small          | Slow          |
| SLH-DSA-SHA2-256f  | SHA2  | ~256 bit | Large          | Fast          |
| SLH-DSA-SHAKE-128s | SHAKE | ~128 bit | Small          | Slow          |
| SLH-DSA-SHAKE-128f | SHAKE | ~128 bit | Large          | Fast          |
| SLH-DSA-SHAKE-192s | SHAKE | ~192 bit | Small          | Slow          |
| SLH-DSA-SHAKE-192f | SHAKE | ~192 bit | Large          | Fast          |
| SLH-DSA-SHAKE-256s | SHAKE | ~256 bit | Small          | Slow          |
| SLH-DSA-SHAKE-256f | SHAKE | ~256 bit | Large          | Fast          |

Key generation, signing, and verification are exposed via the KMS CLI under `ckms pqc keys create`,
`ckms pqc sign` and `ckms pqc sign-verify`.

## Signature schemes

Digital signature signing and verification are supported via both the `Certify` operation (for certificate signing) and the `Sign` operation (for direct data signing).

The `Certify` operation is used to create a certificate either by signing a certificate request, or building it from an existing public key.

The `Sign` operation is used to perform digital signature operations on provided data using a private key. This operation supports:

- Signing raw data (the operation will hash the data using the specified or default hash algorithm)
- Signing pre-hashed data (digested data) for cases where the client has already computed the hash

| Algorithm  | Signature Key Type                               | FIPS mode                                        | Description                                                                                                               |
| ---------- | ------------------------------------------------ | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| RSASSA-PSS | RSA-2048, RSA-3072, RSA-4096                     | Yes                                              | RSA signatures using PKCS#1 PSS padding with approved hash functions (SHA-256, SHA-384, SHA-512).                         |
| ECDSA      | P-256, P-384, P-521                              | **Restricted** to curves P-256, P-384 and P-521. | See [FIPS-186.5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf) and NIST.SP.800-186 - Section 3.1.2 table 2. |
| ECDSA      | secp256k1                                        | No                                               | ECDSA on the secp256k1 curve (RFC 6979 deterministic). Non-FIPS only.                                                     |
| ECDSA      | brainpoolP256r1, brainpoolP384r1, brainpoolP512r1 | No                                              | ECDSA on the Brainpool curves of [RFC 5639](https://www.rfc-editor.org/rfc/rfc5639). Non-FIPS only.                       |
| DSA        | DSA-2048, DSA-3072                               | No                                               | [FIPS 186-4](https://csrc.nist.gov/pubs/fips/186-4/final) DSA with SHA-224, SHA-256, SHA-384 or SHA-512; DER `Dss-Sig-Value` signatures ([RFC 3279](https://www.rfc-editor.org/rfc/rfc3279)). Non-FIPS only. |
| EdDSA      | Ed25519, Ed448                                   | Yes                                              | See [FIPS-186.5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf).                                             |
| ML-DSA     | ML-DSA-44, ML-DSA-65, ML-DSA-87                  | Yes                                              | Lattice-based signatures. NIST [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). Supersedes CRYSTALS-Dilithium.      |
| SLH-DSA    | SLH-DSA-SHA2/SHAKE-128/192/256-s/f (12 variants) | Yes                                              | Hash-based signatures. NIST [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). Supersedes SPHINCS+.                   |

### Digital Signature Operations

- `RSASSA-PSS` performs digital signatures using RSA keys with PSS padding and NIST-approved hash functions.
- `ECDSA` performs digital signatures on elliptic curves `P-256`, `P-384`, `P-521` (FIPS), and `secp256k1`,
  `brainpoolP256r1`, `brainpoolP384r1` and `brainpoolP512r1` (non-FIPS only). Only these three Brainpool r1 curves of
  RFC 5639 are accepted by `Create Key Pair`; the twisted (t1) curves and the smaller r1 curves return
  `Feature_Not_Supported`.
  Note: `X25519` and `X448` are Diffie-Hellman exchange curves and are **not** used for ECDSA signatures.
- `DSA` (non-FIPS only) hashes the data with the digest of the `Digital Signature Algorithm` (`DSAWithSHA224`,
  `DSAWithSHA256`), else the `Hashing Algorithm` (SHA-224, SHA-256, SHA-384 or SHA-512), else SHA-256. SHA-1 returns
  `Unsupported_Cryptographic_Parameters`. `Digested Data` is signed as given. The signature is the DER
  `Dss-Sig-Value` of RFC 3279, Section 2.2.2, "DSA Signature Algorithm".
- An EC `CreateKeyPair` with no Recommended Curve gets `P-224`, `P-256` or `P-521` from a Cryptographic Length of
  224, 256 or 521, and `P-384` otherwise, in every build (FIPS and non-FIPS). `P-384` is approved for ECDSA and ECDH
  by NIST SP 800-186 and required by NSA CNSA 1.0 ([RFC 9151](https://www.rfc-editor.org/rfc/rfc9151)); see
  [Create Key Pair](../../kmip_support/_create_key_pair.md).
- `EdDSA` performs digital signatures on Edwards curves `Ed25519` and `Ed448`.

## Key derivation (KMIP DeriveKey)

The KMS exposes the KMIP `DeriveKey` operation, which derives a new symmetric key or secret data
from an existing key material. The method names are those of the KMIP 2.1 Derivation Method
enumeration (KMIP 2.1, Section 11.14, "Derivation Method"). Nine symmetric methods are supported:

| Method         | Hash / PRF                     | FIPS mode              | Standard                                                                                       | Notes                                                                                                                              |
| -------------- | ------------------------------ | ---------------------- | ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| PBKDF2         | SHA-{1,224,256,384,512}        | Yes                    | NIST SP 800-132; [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) (PKCS #5 v2.1)             | Default: SHA-256, 600 000 iterations (OWASP). Salt is mandatory.                                                                   |
| HKDF           | SHA-{1,224,256,384,512}        | Yes                    | [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869); NIST SP 800-56Cr2                           | Default: SHA-256. Salt is optional; info (context) is optional.                                                                    |
| HASH           | SHA-{1,224,256,384,512}        | No                     | KMIP 2.1 Section 11.14; NIST FIPS 180-4                                                         | Non-FIPS builds only. Hash of the base key, truncated. Hashing Algorithm mandatory; Derivation Data refused.                                             |
| HMAC           | SHA-{1,224,256,384,512}, SHA-3 | No                     | KMIP 2.1 Section 11.14; NIST FIPS 198-1                                                         | Non-FIPS builds only. HMAC of the mandatory Derivation Data under the base key, truncated. Default: SHA-256.                                             |
| NIST800-108-C  | HSM: AES-CMAC (AES-256 base key); software: AES-CMAC or HMAC-SHA-{1,224,256,384,512} | HSM: depends on the HSM; software: Yes | NIST SP 800-108r1 ("KDF in Counter Mode"); NIST SP 800-38B; NIST FIPS 198-1; PKCS#11 v3.0 `CKM_SP800_108_COUNTER_KDF` | **HSM base key:** the derived key (128 or 256 bits) is returned wrapped by AES-KWP ([RFC 5649](https://www.rfc-editor.org/rfc/rfc5649)) and never leaves the HSM in clear. **Database base key:** derived in software; a `wrapping_key_id` is refused. |
| NIST800-108-F  | AES-CMAC or HMAC-SHA-{1,224,256,384,512} | Yes                 | NIST SP 800-108r1 ("KDF in Feedback Mode"); NIST SP 800-38B; NIST FIPS 198-1                | Software. `K(0)` is the Initialization Vector: empty when absent, else as long as the PRF output.                                  |
| NIST800-108-DPI | AES-CMAC or HMAC-SHA-{1,224,256,384,512} | No                  | NIST SP 800-108r1 ("KDF in Double-Pipeline Mode"); NIST SP 800-38B; NIST FIPS 198-1 | Software, non-FIPS builds only. The Initialization Vector is ignored.                                                              |
| ENCRYPT        | AES-CBC or AES-ECB             | No                     | KMIP 2.1 Section 11.14; NIST FIPS 197; NIST SP 800-38A                                         | Non-FIPS builds only. The mandatory Derivation Data encrypted under the AES base key; Block Cipher Mode mandatory; no padding by default; CBC uses the IV (16 zero bytes when absent). |
| AWS Signature Version 4 | HMAC-SHA-256          | No                     | [AWS Signature Version 4, "Derive a signing key"](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html) | Non-FIPS builds only. Derivation Data `Date/Region/Service` (1 to 3 parts separated by `/`); output 256 bits.                       |

PBKDF2, HKDF, HASH and HMAC are implemented via OpenSSL.

The `Asymmetric_Key` derivation method (non-FIPS only) runs a key agreement between one of the user's private keys
and a peer public key with OpenSSL, and stores the shared secret as a new `SecretData` (the request's Object Type),
which is not extractable. It accepts X25519 (ECDH) and Diffie-Hellman key pairs. For DH:

- the request's Object Unique Identifiers are, in order, the user's DH private key and the peer's DH public key, on
  the same group (same P and G); a peer that is not a DH public key, or a group mismatch, is rejected;
- the shared secret is the FFC DH primitive of NIST SP 800-56A Rev. 3, Section 5.7.1.1, "Finite Field Cryptography
  Diffie-Hellman (FFC DH) Primitive": Z = y^x mod p, left-padded with zeros to the byte length of the prime P;
- `Cryptographic Length` may be omitted or set to the bit length of P; any other value is rejected;
- as for X25519, the private key needs the `DeriveKey` and `Key Agreement` usages and the peer key the
  `Key Agreement` usage. A DH key pair created with the default masks (`Key Agreement` only) must therefore be
  created with a private-key Cryptographic Usage Mask that adds `DeriveKey`.

The three software NIST SP 800-108r1 modes use a 32-bit big-endian counter `[i]_32` placed before the
fixed input data, which is the caller's Derivation Data (`Label || 0x00 || Context`, taken as is) followed
by `[L]_32`, the derived length in bits: `[i]_32 || Derivation Data || [L]_32`. The Cryptographic
Parameters select the pseudorandom function: a Cryptographic Algorithm `AES` selects AES-CMAC, an
`HMAC_SHA*` one that HMAC, else a Hashing Algorithm selects HMAC with it; without them, an AES base key
selects AES-CMAC, an HMAC base key its HMAC, any other base HMAC-SHA-256; AES-CMAC on a base key of
another algorithm is refused, and the Cryptographic Length must be a multiple of 8. Counter and feedback modes run
in the OpenSSL provider's `KBKDF` (the FIPS provider in a FIPS build, which also needs a base key of at
least 112 bits); OpenSSL has no double-pipeline mode, so `NIST800-108-DPI` is computed over the provider
PRFs and is offered in non-FIPS builds only. Salt and Iteration Count are refused with these methods.

`NIST800-108-C` with an HSM master key as base runs the counter-mode KDF of NIST SP 800-108r1 inside the
HSM, with the PKCS#11 v3.0 mechanism `CKM_SP800_108_COUNTER_KDF` and AES-CMAC (NIST SP 800-38B) as the
pseudorandom function. With the HSM-format Derivation Data `Label || 0x00 || [counter]_32`, a database
AES key derives in software the same bytes the HSM derives. For an HSM base key the server never holds
the derived key: it stores and exports the wrapped blob. The models that offer it, and what each one
stores or enforces, are listed in [Algorithms supported by each HSM model](../../hsm_support/algorithm_support.md#key-derivation-and-distribution);
the workflow is in [Deriving and distributing keys between HSMs](../../hsm_support/hsm_key_derivation_distribution.md).

## Password-based key derivation

The randomness of cryptographic keys is essential for the security of cryptographic applications.
Sometimes, passwords may be the only input required from the users who are eligible to access the
data. Due to the low entropy and possibly poor randomness of those passwords, they are not suitable
to be used directly as cryptographic keys. The KMS addresses this problem by providing methods to
derive a password into a secure cryptographic key.

In normal mode, passwords are derived using `Argon2` hash algorithm with a random 128-bit salt.
Argon2 has the property of being computationally intensive making it significantly harder to crack
by brute force only.

In FIPS mode, passwords are derived using FIPS compliant `PBKDF2_HMAC` with `SHA512` and recommended
210,000 iterations
by [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2)
which follows FIPS recommendations as well. An additional random 128-bit salt is used.

## Message authentication codes (KMIP MAC / MAC Verify)

| Algorithm | Standard         | FIPS mode | Notes                                                                                                   |
| --------- | ---------------- | --------- | ------------------------------------------------------------------------------------------------------- |
| HMAC      | FIPS 198-1       | No        | SHA-{1,224,256,384,512}, SHA-3                                                                          |
| AES-CMAC  | NIST SP 800-38B  | Yes       | AES-128/192/256 keys, 16-byte tag. Selected by Block Cipher Mode `CMAC`.                                |
| AES-GMAC  | NIST SP 800-38D  | Yes       | AES-128/192/256 keys. Selected by Block Cipher Mode `GCM`. MAC value is a random 12-byte IV followed by the 16-byte tag. |

See the [MAC operation](../../kmip_support/_mac.md) for the request format.

## Hash functions

The Eviden server supports the following hashing algorithms:

FIPS 180-4 (SHA-2 family):

- SHA-224
- SHA-256
- SHA-384
- SHA-512
- SHA-512/224 and SHA-512/256 (KMIP Hash only)

NIST FIPS 202 (SHA-3 family):

- SHA3-224
- SHA3-256
- SHA3-384
- SHA3-512

## References

- NIST.FIPS.140-3, Implementation Guidance for FIPS 140-3 and the Cryptographic Module Validation
  Program, *August 1,
  2023*
    - General information and pointers to other NIST documents concerning the FIPS standard.

- NIST.SP.800-186, Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve
  Domain Parameters, *February 2023*
    - Recommended curves for specific usage (ECDH, ECDSA, EdDSA, ...) and associated security
      strength. Describes each
      curves parameters in details.

- NIST.SP.800-38F, Recommendation for Block Cipher Modes of Operation: Methods for Key Wrapping,
  *December 2012*
    - Description of symmetric key wrapping using AES-KW and AES-KWP. Approving RFC 5649.

- NIST.FIPS.800-132, Recommendation for Password-Based Key Derivation, *December 2010*
    - Description of low-entropy data derivation into secure master key.

- NIST.SP.800-56Cr2, Recommendation for Key-Derivation Methods in Key-Establishment Schemes, *August
  2020*
    - Description of high-entropy data derivation into secure master key.

- NIST.SP.800-131Ar2, Transitioning the Use of Cryptographic Algorithms and Key Lengths, *March
  2019*
    - Key length specification for different domain parameters, algorithms and cryptographic
      schemes.

- NIST.SP.800-56Ar3, Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm
  Cryptography,
  *April 2018*
    - General information on discrete logarithm parameters.

- NIST.SP.800-56Br2, Recommendation for Pair-Wise Key Establishment Using Integer Factorization
  Cryptography, *March
  2019*
    - Information regarding RSA primitive specifications: key length, encryption, decryption and
      padding to use.

- NIST.FIPS.180-4, Secure Hash Standard (SHS), *August 2015*
    - Specification regarding SHA family of hash functions.

- NIST.FIPS.202, SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions, *August
  2015*
    - Specification for SHA3.

- NIST.FIPS.186-5, Digital Signature Standard (DSS), *February 3, 2023*
    - Information on ECDSA, EdDSA and key generation. No longer approves DSA for signature generation.

- NIST.FIPS.186-4, Digital Signature Standard (DSS), *July 2013*
    - DSA domain parameters, key generation and signatures (non-FIPS `DSA` key pairs and signatures).

- NIST.SP.800-38A, Recommendation for Block Cipher Modes of Operation: Methods and Techniques
    - CBC mode, used by AES, Camellia, ARIA and SM4.

- NIST.SP.800-38D, Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC
    - GCM mode, used by AES and ARIA.

- RFC 3279, Algorithms and Identifiers for the Internet X.509 Public Key Infrastructure Certificate and Certificate
  Revocation List (CRL) Profile
    - The DER `Dss-Sig-Value` encoding of DSA signatures (Section 2.2.2).

- RFC 3526, More Modular Exponential (MODP) Diffie-Hellman groups for Internet Key Exchange (IKE)
    - The 2048, 3072 and 4096-bit MODP groups (ids 14, 15 and 16) of non-FIPS DH key pairs.

- RFC 3713, A Description of the Camellia Encryption Algorithm
    - Camellia (non-FIPS).

- RFC 5114, Additional Diffie-Hellman Groups for Use with IETF Standards
    - DH groups with a prime-order subgroup, accepted on Transparent DH key registration.

- RFC 5639, Elliptic Curve Cryptography (ECC) Brainpool Standard Curves and Curve Generation
    - brainpoolP256r1, brainpoolP384r1 and brainpoolP512r1 (non-FIPS).

- RFC 5794, A Description of the ARIA Encryption Algorithm
    - ARIA (non-FIPS).

- RFC 6209, Addition of the ARIA Cipher Suites to Transport Layer Security (TLS)
    - ARIA in GCM mode.

- RFC 8998, ShangMi (SM) Cipher Suites for TLS 1.3
    - Describes SM4, defined by GB/T 32907-2016 (non-FIPS).

- NIST.FIPS.203, Module-Lattice-Based Key-Encapsulation Mechanism Standard, *August 13, 2024*
    - Specification for ML-KEM (supersedes CRYSTALS-Kyber). Key encapsulation at security levels 1, 3, and 5.

- NIST.FIPS.204, Module-Lattice-Based Digital Signature Standard, *August 13, 2024*
    - Specification for ML-DSA (supersedes CRYSTALS-Dilithium). Lattice-based digital signatures at security levels 2, 3, and 5.

- NIST.FIPS.205, Stateless Hash-Based Digital Signature Standard, *August 13, 2024*
    - Specification for SLH-DSA (supersedes SPHINCS+). Hash-based digital signatures using SHA2 or SHAKE, 12 parameter sets.

- NIST.FIPS.800-135r1, Recommendation for Existing Application-Specific Key Derivation Functions,
  *December 2011*

- NIST.SP.800-108r1-upd1, Key Derivation Using Pseudorandom Functions, *August 2022*
    - Counter, feedback and double-pipeline modes with an AES-CMAC or
      HMAC pseudorandom function: the `NIST800-108-C`, `NIST800-108-F` and `NIST800-108-DPI`
      derivation methods.

- NIST.SP.800-38A, Recommendation for Block Cipher Modes of Operation: Methods and Techniques
    - AES-CBC and AES-ECB, used by the `ENCRYPT` derivation method.

- AWS Signature Version 4 for API requests, "Create a signed AWS API request"
  (<https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html>)
    - The signing key chain of the `AWS Signature Version 4` derivation method (KMIP 2.1 normative
      reference `[AWS-SIGV4]`).

- NIST.SP.800-38B, Recommendation for Block Cipher Modes of Operation: the CMAC Mode for
  Authentication
    - AES-CMAC, a pseudorandom function of the `NIST800-108-*` methods and the MAC of the KMIP `MAC`
      operation.

- NIST.FIPS.198-1, The Keyed-Hash Message Authentication Code (HMAC)
    - HMAC, used by the HMAC, `NIST800-108-*` and `AWS Signature Version 4` derivation methods and
      the KMIP `MAC` operation.

- RFC 5649, Advanced Encryption Standard (AES) Key Wrap with Padding Algorithm
    - AES-KWP, used to wrap a key derived in an HSM.

- RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
    - The HKDF derivation method.

- RFC 8018, PKCS #5: Password-Based Cryptography Specification Version 2.1
    - PBKDF2, the password-based derivation method.

- RFC 8439, ChaCha20 and Poly1305 for IETF Protocols
    - ChaCha20 (12-byte nonce) and ChaCha20-Poly1305.

- OASIS PKCS #11 Cryptographic Token Interface Current Mechanisms Specification Version 3.0
    - Defines `CKM_SP800_108_COUNTER_KDF` ("SP 800-108 Key Derivation"). PKCS #11 v2.40 has no
      SP 800-108 mechanism.

- OASIS Key Management Interoperability Protocol Specification Version 2.1, Section 11.14
    - The Derivation Method enumeration (`PBKDF2`, `HASH`, `HMAC`, `NIST800-108-C`, ...).

- OpenSSL FIPS 140-2 Security Policy, *26 January 2023*
    - OpenSSL official documentation
