# PKCS#11 provider module

The Eviden KMS ships a PKCS#11 v3.0 provider library, `libcosmian_pkcs11` (`.so` on Linux, `.dylib`
on macOS, `.dll` on Windows), which exposes KMS-managed keys as a Cryptoki token to any PKCS#11-aware
application.

This page documents capabilities of the provider library itself. It is shared by every integration
that loads the library, including [Veracrypt](disk_encryption/veracrypt.md),
[LUKS](disk_encryption/luks.md), [Cryhod](disk_encryption/cryhod.md),
[Oracle Database TDE](databases/oracle_tde.md), [OpenSSH](openssh.md), and
[GnuPG smartcard (gnupg-pkcs11-scd)](gnupg/smartcard.md). See those pages for integration-specific
setup steps.

![PKCS#11 applications load libcosmian_pkcs11, which uses keys managed by the KMS](diagrams/pkcs11_provider_overview.svg)

## Cryptoki version and interfaces discovery

The library implements the Cryptoki v2.40 function list (`C_GetFunctionList`) and additionally
implements the Cryptoki v3.0 "interfaces" discovery entry points, `C_GetInterfaceList` and
`C_GetInterface` (`CK_INFO.cryptokiVersion` is reported as 3.1).

![Cryptoki v3.0 interface discovery on libcosmian_pkcs11](diagrams/pkcs11_provider_interface-discovery.svg)

This is purely **additive**: every consumer that only knows about `C_GetFunctionList` (Cryptoki
v2.40 style, the previous behavior of this library) keeps working unchanged. A v3.0-aware consumer
may instead discover the library's single "PKCS 11" interface via `C_GetInterfaceList`/
`C_GetInterface` and obtain the exact same v2.x function pointers plus a small set of v3.0-only
entry points.

- `C_GetInterfaceList(NULL, &count)` reports `count = 1` (the library exposes a single interface).
- `C_GetInterface(NULL, NULL, &pInterface, 0)` returns that interface unconditionally; a caller may
  instead pass the explicit name `"PKCS 11"` and/or an explicit major version (only major version 3
  is matched) — any other name, an unsupported major version, or non-zero `flags` is rejected with
  `CKR_ARGUMENTS_BAD`.
- v3.0-only functions that this library does not natively implement (`C_LoginUser`,
  `C_SessionCancel`, and the message-based bulk encrypt/decrypt/sign/verify family —
  `C_Message*Init`/`C_*MessageBegin`/`C_*MessageNext`/`C_Message*Final`) are present in the v3.0
  function list as required by the specification (a v3.0 function list must not contain null
  pointers), but return `CKR_FUNCTION_NOT_SUPPORTED` when called. Applications that need those
  specific operations should continue to use the equivalent v2.x calls
  (`C_Encrypt`/`C_Decrypt`/`C_Sign`/`C_Verify`), which are fully implemented.

## Supported operations and mechanisms

For the exhaustive PKCS#11 v2.40/v3.0 operation matrix — every mechanism/operation category
defined by the two OASIS specifications (key generation, encryption, signatures, digest, key
derivation, key wrapping, random generation, session/object/interface management, ...) — see the
single, authoritative comparison table on the HSM keys & operations page:
[Supported operations and mechanisms](../hsm_support/hsm_pkcs11_compatibility.md#supported-operations-and-mechanisms).
That table contrasts, side by side, what this provider DLL (`cosmian_pkcs11`, acting as an HSM
**provider**) supports against what the Eviden KMS server itself supports as an HSM-delegation
**client** (`crate/hsm/base_hsm`) — keeping a single source of truth for both roles.

### `CKM_AES_GCM`

`CKM_AES_GCM` performs AES-GCM authenticated encryption/decryption through the KMS, using the
`CK_GCM_PARAMS` structure to carry the initialization vector (IV), optional additional
authenticated data (AAD), and tag length:

- `pIv`/`ulIvLen`: IV, 1 to 128 bytes (a 12-byte/96-bit IV is the recommended default).
- `pAAD`/`ulAADLen`: optional AAD, 0 to 1 MiB (`pAAD` may be `NULL` when `ulAADLen` is 0).
- `ulTagBits`: must be exactly `128` — the KMS's AES-GCM backend always produces/verifies a
  128-bit (16-byte) authentication tag; any other value is rejected with `CKR_MECHANISM_INVALID`.

`C_Encrypt` returns `ciphertext || tag` (the 16-byte tag appended after the ciphertext), and
`C_Decrypt` expects that same `ciphertext || tag` layout as input — this matches the convention
used by OpenSSL's and most other PKCS#11 AES-GCM implementations.

A FIPS build of the KMS generates the AES-GCM IV itself and refuses an encryption with the IV of `pIv`
(FIPS 140-3 IG C.H): there, encrypt with `C_MessageEncryptInit` / `C_EncryptMessage` and
`CK_GCM_MESSAGE_PARAMS.ivGenerator` = `CKG_GENERATE_RANDOM`, which returns the generated IV in `pIv`. `C_Decrypt`
is not affected.

![CKM_AES_GCM encryption through libcosmian_pkcs11 and the KMS](diagrams/pkcs11_provider_aes-gcm-sequence.svg)

```c
CK_BYTE iv[12] = { /* random IV */ };
CK_BYTE aad[]  = "context-binding-data";
CK_GCM_PARAMS gcm_params = {
    .pIv = iv, .ulIvLen = sizeof(iv), .ulIvBits = 0,
    .pAAD = aad, .ulAADLen = sizeof(aad) - 1,
    .ulTagBits = 128,
};
CK_MECHANISM mechanism = { CKM_AES_GCM, &gcm_params, sizeof(gcm_params) };

C_EncryptInit(session, &mechanism, key_handle);
/* ciphertext buffer must be at least plaintext_len + 16 bytes (for the appended tag) */
C_Encrypt(session, plaintext, plaintext_len, ciphertext, &ciphertext_len);
```

### `CKM_AES_CMAC` and `CKM_AES_GMAC`

Both are sign/verify mechanisms for AES keys (16, 24 or 32 bytes), single-part
(`C_Sign`/`C_Verify`) or multi-part (`C_SignUpdate`/`C_SignFinal` and `C_VerifyUpdate`/`C_VerifyFinal`;
the provider buffers the data and sends it to the KMS once).

- `CKM_AES_CMAC` takes no parameter and returns the 16-byte tag.
- `CKM_AES_GMAC` takes a `CK_GCM_PARAMS` with a 12-byte IV (`pIv`/`ulIvLen`), `ulTagBits` = 128 and no
  AAD (`ulAADLen` = 0): the `C_Sign` data is the authenticated data and the signature is the 16-byte
  tag. The IV must be unique for every message under one key. A FIPS build of the KMS refuses to sign with a
  caller IV; verifying with one works.

Both are computed by the KMIP `MAC` operation (the IV of GMAC travels in its `IVCounterNonce` field), as the
OpenSSL provider's `CMAC` / `GMAC`, so the key needs the `MAC Generate` (sign) and `MAC Verify` (verify)
usage bits. They are not supported for HSM-resident keys.

`CKA_SIGN` / `CKA_VERIFY` of a secret key report the `MAC Generate` / `MAC Verify` bits only. A key
created by `C_GenerateKey` gets those bits when its template sets `CKA_SIGN` / `CKA_VERIFY` to true,
so it can be used with `CKM_AES_CMAC` and `CKM_AES_GMAC`.

## EC private key attributes

A `CKK_EC` private key (P-256, P-384, P-521, secp256k1) also serves `CKA_EC_POINT`: the DER
`OCTET STRING` of the uncompressed public point, the same value as `CKA_EC_POINT` on the matching
public key. PKCS#11 does not list this attribute for private keys, but the OpenSSL 3
[`pkcs11-provider`](https://github.com/latchset/pkcs11-provider) reads it to load an EC key from a
`pkcs11:` URI. It cannot use its fallback, a public key with the same `CKA_ID`, because each key of a
KMS key pair has its own `CKA_ID`.

The point comes from the public key the private key links to (KMIP `Public Key Link`), so no private
key material leaves the KMS and sensitive keys work. A private key without a linked public key gets
the point from its own key material; if that key is sensitive or not extractable, `CKA_EC_POINT` is
unavailable. Ed25519, Ed448, X25519 and X448 private keys do not serve it.

## Backward compatibility

No configuration change and no code change are required to keep using the PKCS#11 provider library
as before: existing v2.40-only consumers keep calling `C_GetFunctionList` exactly as they always
have, and every previously-supported mechanism (`CKM_AES_CBC`, `CKM_RSA_PKCS`, `CKM_ECDSA`,
`CKM_EDDSA`, etc.) is unchanged. `CKM_AES_GCM` and the v3.0 interfaces discovery entry points are
new, optional capabilities.

## Logging

By default the PKCS#11 module logs to `cosmian-pkcs11.log` in `~/.cosmian/`, except on Windows
where it logs next to the loaded DLL instead (the Oracle Database TDE external-table service
account, for instance, has no writable home directory). On Linux, if the
`COSMIAN_PKCS11_LOGGING_FOLDER` environment variable is set, its value is used as the log
directory instead of `~/.cosmian/`. The `COSMIAN_PKCS11_LOGGING_LEVEL` environment variable
controls the logging level (`trace`, `debug`, `info`, `warn`, or `error`; defaults to `info`).
