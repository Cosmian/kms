# REST Native Crypto API (`/v1/crypto`)

The Eviden KMS exposes a lightweight **REST Native Crypto API** under the `/v1/crypto` path.
This API follows the **JOSE** (JSON Object Signing and Encryption) conventions from
[RFC 7516 (JWE)](https://datatracker.ietf.org/doc/html/rfc7516),
[RFC 7515 (JWS)](https://datatracker.ietf.org/doc/html/rfc7515), and
[RFC 7518 (JWA)](https://datatracker.ietf.org/doc/html/rfc7518).

Key material **never leaves the KMS**. Only ciphertext, signatures, and MACs travel over the network.

![REST Native Crypto API: clients call /v1/crypto on Eviden KMS](diagrams/jose_api_overview.svg)

---

## Table of Contents

- [Authentication](#authentication)
    - [Permissions on HSM keys](#permissions-on-hsm-keys)
- [Endpoints](#endpoints)
    - [POST /v1/crypto/keys](#post-v1cryptokeys)
    - [DELETE /v1/crypto/keys/{kid}](#delete-v1cryptokeyskid)
    - [POST /v1/crypto/keys/unwrap](#post-v1cryptokeysunwrap)
    - [POST /v1/crypto/encrypt](#post-v1cryptoencrypt)
    - [POST /v1/crypto/decrypt](#post-v1cryptodecrypt)
    - [POST /v1/crypto/sign](#post-v1cryptosign)
    - [POST /v1/crypto/verify](#post-v1cryptoverify)
    - [POST /v1/crypto/mac](#post-v1cryptomac)
- [Key tag management](#key-tag-management)
    - [POST /v1/crypto/keys/{kid}/tags](#post-v1cryptokeyskidtags)
    - [DELETE /v1/crypto/keys/{kid}/tags](#delete-v1cryptokeyskidtags)
    - [GET /v1/crypto/keys/{kid}/tags](#get-v1cryptokeyskidtags)
- [Error responses](#error-responses)
- [Known limitations](#known-limitations)
- [Algorithm support matrix](#algorithm-support-matrix)

---

## Authentication

The `/v1/crypto` endpoints share the same authentication as the rest of the KMS API.
Pass a JWT bearer token, a TLS client certificate, or an API token, depending on your
server configuration. See [Authentication](../../configuration/authentication.md).

### Permissions on HSM keys

Before signing, verifying or encrypting/decrypting with `alg: dir`, the API reads the
attributes of `kid` to check `alg` or `enc` against the stored key. For a key stored in an HSM,
a user who is not an administrator of that HSM therefore needs an explicit `GetAttributes` grant
on the key, in addition to the grant for the operation itself (`Sign`, `SignatureVerify`,
`Encrypt`, `Decrypt`). Without it, `/v1/crypto/sign`, `/v1/crypto/verify`,
`/v1/crypto/encrypt` and `/v1/crypto/decrypt` with `alg: dir` answer HTTP 403. Keys stored in the
KMS database are not affected.

---

## Endpoints

### `POST /v1/crypto/keys`

Generate or import a cryptographic key (or key pair) in the KMS. The request follows JWK
conventions — specify `kty` (key type) and `alg` (algorithm) at minimum.

- **Generate**: omit key material fields to create a new random key.
- **Import**: include key material (`k` for symmetric, `d` for asymmetric) to import an existing key.

#### Request body

```json
{
  "kty": "oct",
  "alg": "A256GCM"
}
```

| Field | Required | Description |
|-------|----------|-------------|
| `kty` | ✓ | Key type: `oct` (symmetric), `RSA`, `EC`, `OKP` (non-FIPS), `AKP` (ML-DSA-44, generation only) |
| `alg` | ✓ | JOSE algorithm identifier (determines key size and usage); must match `kty` and `crv`, see below |
| `crv` | EC/OKP | Curve name: `P-256`, `P-384`, `P-521`, `Ed25519` (non-FIPS); not allowed for `AKP` |
| `k` | import oct | Base64url-encoded symmetric key material |
| `d` | import EC/RSA/OKP | Base64url-encoded private key scalar (EC/OKP) or private exponent (RSA) |
| `n` | import RSA | Base64url-encoded RSA modulus |
| `e` | import RSA | Base64url-encoded RSA public exponent (odd, < 2^256) |
| `p` | import RSA | Base64url-encoded first prime factor |
| `q` | import RSA | Base64url-encoded second prime factor |
| `dp` | import RSA | Base64url-encoded d mod (p-1) |
| `dq` | import RSA | Base64url-encoded d mod (q-1) |
| `qi` | import RSA | Base64url-encoded CRT coefficient (q^-1 mod p) |

**`alg` must match the key.** `ES256` needs `crv: P-256`, `ES384` needs `P-384`, `ES512` needs
`P-521` ([RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)); `EdDSA` needs
`kty: OKP`; `ML-DSA-44` needs `kty: AKP`. Any other pairing is refused with HTTP 400.

**ML-DSA-44 key pairs (`kty: AKP`).** Send `{"kty": "AKP", "alg": "ML-DSA-44"}`, without `crv`
([RFC 9964 §4](https://www.rfc-editor.org/rfc/rfc9964#section-4)). The response carries the raw
public key in `pub`, and the JWKS endpoint publishes the same JWK. AKP keys can't be imported
(`priv` or `pub` in the request is refused with HTTP 400).

`alg: MLDSA44` is refused for every `kty`. Before 5.32, `{"kty": "OKP", "alg": "MLDSA44"}`
created an **Ed25519** key labelled `MLDSA44`, and its signatures were Ed25519 signatures. Destroy
such keys, create an AKP key pair, and sign again whatever they signed.

#### Response body

```json
{
  "kid": "<key-uuid>",
  "kid_public": "<public-key-uuid>"  // only for generated asymmetric key pairs
}
```

The response also carries the public JWK members of a generated pair: `x`/`y` (EC, OKP),
`n`/`e` (RSA), or `pub` (AKP).

> **Note**: Imported private asymmetric keys return `kid_public` too: the public key is derived
> and stored next to the private one (`<kid>_pk`). A public-only RSA import (`n` + `e`, no `d`)
> stores a standalone public key and returns `kid_public: null`.

**RSA usage masks.** The public-key usage depends on `alg`: `RSA-OAEP`/`RSA-OAEP-256` →
`Encrypt | WrapKey`; signature algorithms (`RS*`, `PS*`) or no `alg` → `Verify`. Generated
pairs get a matching private mask (`Decrypt | UnwrapKey`, resp. `Sign`); private-key imports
use `Encrypt | Decrypt`, resp. `Sign | Verify`.

**Public-only RSA import.** Send `kty`, `n`, `e` (no `d`), optionally `kid` (caller-chosen UID,
import only) and `key_ops` (`encrypt`, `wrapKey`, `verify`; default `encrypt` + `verify`).
`e` must be odd and below 2^256.

When `key_ops` is omitted, the key is imported with `["encrypt", "verify"]`. Duplicate values in a supplied `key_ops` are removed from the echoed array, order preserved ([RFC 7517 §4.3](https://www.rfc-editor.org/rfc/rfc7517#section-4.3) forbids duplicates). An empty array or any other value is refused with HTTP 400.

#### Examples

**Symmetric key generation (AES-256-GCM)**:

```json
{ "kty": "oct", "alg": "A256GCM" }
```

**Symmetric key import (HMAC-SHA256)**:

```json
{ "kty": "oct", "alg": "HS256", "k": "<base64url-encoded-32-byte-key>" }
```

**RSA key pair generation (PS256)**:

```json
{ "kty": "RSA", "alg": "PS256" }
```

**EC key import (P-256)**:

```json
{ "kty": "EC", "crv": "P-256", "alg": "ES256", "d": "<base64url-encoded-scalar>" }
```

**ML-DSA-44 key pair generation (AKP)**:

```json
{ "kty": "AKP", "alg": "ML-DSA-44" }
```

**RSA key import**:

```json
{
  "kty": "RSA", "alg": "RS256",
  "n": "<modulus>", "e": "AQAB", "d": "<private-exponent>",
  "p": "<prime1>", "q": "<prime2>",
  "dp": "<exponent1>", "dq": "<exponent2>", "qi": "<coefficient>"
}
```

---

### `DELETE /v1/crypto/keys/{kid}`

Destroy (permanently delete) a key from the KMS. The key is first revoked
(deactivated) then removed from the database, including any linked public/private
key in the pair.

#### Path parameters

| Parameter | Description |
|-----------|-------------|
| `kid` | The UUID of the key to destroy |

#### Response

- **204 No Content** on success (empty body).

---

### `POST /v1/crypto/keys/unwrap`

Unwrap (decrypt) a JWE `encrypted_key` using an RSA private key and import the
resulting symmetric CEK into the KMS as a managed key. The raw key material is
**never returned** to the caller — only a `kid` identifier is provided.

This endpoint is designed for the JWE decryption use case where the same CEK is
reused across multiple messages: unwrap once, then decrypt subsequent ciphertexts
using `POST /v1/crypto/decrypt` with `alg=dir`.

**Supported `alg` values**: `RSA-OAEP`, `RSA-OAEP-256`.
**Supported `enc` values**: `A128GCM`, `A192GCM`, `A256GCM`.

#### Flow — Unwrap CEK then decrypt

![JOSE API: unwrap an RSA-wrapped CEK, then decrypt](diagrams/jose_api_unwrap-decrypt.svg)

#### Request body

```json
{
  "protected":     "<base64url JWE Protected Header>",
  "encrypted_key": "<base64url wrapped CEK>"
}
```

| Field | Required | Description |
|-------|----------|-------------|
| `protected` | ✓ | Base64url-encoded JWE Protected Header (must contain `alg`, `enc`, `kid`) |
| `encrypted_key` | ✓ | Base64url-encoded RSA-OAEP-wrapped CEK (must be non-empty) |

The `protected` header must decode to a JSON object containing:

| Header field | Required | Description |
|--------------|----------|-------------|
| `kid` | ✓ | UUID of the RSA private key (or its linked public key) |
| `alg` | ✓ | `RSA-OAEP` or `RSA-OAEP-256` |
| `enc` | ✓ | `A128GCM`, `A192GCM`, or `A256GCM` (determines expected CEK size) |

#### Response body

```json
{
  "kid":     "<cek-uuid>",
  "kty":     "oct",
  "alg":     "A256GCM",
  "key_ops": ["encrypt", "decrypt"]
}
```

| Field | Description |
|-------|-------------|
| `kid` | UUID of the imported symmetric key in the KMS |
| `kty` | Always `oct` (symmetric key) |
| `alg` | The `enc` algorithm from the protected header |
| `key_ops` | Allowed operations: `["encrypt", "decrypt"]` |

#### Error conditions

| Condition | Status | Error code |
|-----------|--------|------------|
| Invalid base64url in `protected` or `encrypted_key` | 400 | `bad_request` |
| Missing `kid`, `alg`, or `enc` in protected header | 400 | `bad_request` |
| Empty `encrypted_key` | 400 | `bad_request` |
| Unsupported algorithm (e.g., `dir`, `A128KW`) | 422 | `unsupported_algorithm` |
| Private key not found | 404 | `not_found` |
| Decryption failure (wrong key, corrupted data) | 422 | `decryption_failed` |
| CEK size does not match `enc` algorithm | 422 | `crypto_failure` |

#### Example (curl)

```bash
# Assume $PROTECTED and $ENCRYPTED_KEY come from a JWE token
# The protected header contains {"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"<priv-uuid>"}

# 1. Unwrap the CEK
UNWRAP_RESP=$(curl -s -X POST https://kms.example.com/v1/crypto/keys/unwrap \
  -H 'Content-Type: application/json' \
  -d "{\"protected\":\"$PROTECTED\",\"encrypted_key\":\"$ENCRYPTED_KEY\"}")
CEK_KID=$(echo "$UNWRAP_RESP" | jq -r '.kid')

# 2. Decrypt subsequent ciphertexts using the persisted CEK
# Build a protected header for direct decryption:
DIR_HEADER=$(printf '{"alg":"dir","enc":"A256GCM","kid":"%s"}' "$CEK_KID" \
  | base64 | tr '+/' '-_' | tr -d '=')
curl -s -X POST https://kms.example.com/v1/crypto/decrypt \
  -H 'Content-Type: application/json' \
  -d "{\"protected\":\"$DIR_HEADER\",\"iv\":\"$IV\",\"ciphertext\":\"$CT\",\"tag\":\"$TAG\"}" \
  | jq -r '.data | @base64d'

# 3. Clean up
curl -s -X DELETE https://kms.example.com/v1/crypto/keys/$CEK_KID
```

---

### `POST /v1/crypto/encrypt`

Encrypt plaintext using either:

- **Direct encryption** (`alg=dir`): uses a symmetric key directly as the content encryption key (CEK).
- **RSA-OAEP key wrapping** (`alg=RSA-OAEP` or `alg=RSA-OAEP-256`): generates an ephemeral CEK, wraps it with the RSA public key, and encrypts data with AES-GCM.

**Supported `alg` values**: `dir`, `RSA-OAEP`, `RSA-OAEP-256`.
**Supported `enc` values**: `A128GCM`, `A192GCM`, `A256GCM`.

#### Flow — Direct (`dir`)

![JOSE API: symmetric key lifecycle with encrypt and decrypt](diagrams/jose_api_symmetric-lifecycle.svg)

#### Flow — RSA-OAEP

![JOSE API: RSA key lifecycle with RSA-OAEP-256 encrypt and decrypt](diagrams/jose_api_rsa-lifecycle.svg)

#### Request body

```json
{
  "kid": "<key-uuid>",
  "alg": "RSA-OAEP",
  "enc": "A256GCM",
  "data": "<base64url-encoded plaintext>",
  "aad": "<base64url-encoded AAD>"   // optional
}
```

| Field | Required | Description |
|-------|----------|-------------|
| `kid` | ✓ | Key UUID (symmetric key for `dir`; RSA private or public key for `RSA-OAEP`/`RSA-OAEP-256`) |
| `alg` | ✓ | Key management algorithm: `dir`, `RSA-OAEP`, or `RSA-OAEP-256` |
| `enc` | ✓ | Content encryption algorithm: `A128GCM`, `A192GCM`, `A256GCM`. With `dir` the key is the CEK, so it must be an AES key of that size (128, 192 or 256 bits), otherwise HTTP 400 |
| `data` | ✓ | Base64url-encoded plaintext |
| `aad` | | Optional additional authenticated data (base64url) |
| `cek_kid` | | RSA-OAEP only: UID of a KMS AES key to use as the CEK instead of a random one (its size must match `enc`). Requires `Export` permission on that key; the key must be active, extractable and not in an HSM. The CEK is never returned: it leaves the KMS only wrapped under `kid`, under the rules of a KMIP `Export` with that wrapping: the key used to wrap (the public key of `kid`) must have the `WrapKey` usage (`key_ops` `wrapKey` on a public key import, set by `alg` `RSA-OAEP`/`RSA-OAEP-256` on a generated pair), and the OAEP hashes must pass the KMIP algorithm policy (`RSA-OAEP`, SHA-1, is refused when the configured policy excludes it, e.g. `DEFAULT`; with no policy, or an allowlist that includes SHA-1, it is accepted) |

`kid` can be a public key imported with `POST /v1/crypto/keys` (see above), e.g. a third party's
encryption key. The JWE protected header carries the linked private key UID when there is one,
otherwise `kid` itself; for such a public-only key nothing is cached for `/decrypt`.

#### Response body (Flattened JWE)

```json
{
  "protected":     "<base64url JWE Protected Header>",
  "encrypted_key": "<base64url wrapped CEK>",
  "iv":            "<base64url IV>",
  "ciphertext":    "<base64url ciphertext>",
  "tag":           "<base64url GCM authentication tag>",
  "aad":           "<base64url AAD>"   // omitted when not supplied
}
```

For `alg=dir`, the `encrypted_key` field is an empty string. For RSA-OAEP, it contains
the RSA-OAEP-wrapped CEK.

#### Example — Direct encryption (curl)

```bash
# 1. Create a 256-bit AES key
KID=$(curl -s -X POST https://kms.example.com/v1/crypto/keys \
  -H 'Content-Type: application/json' \
  -d '{"kty":"oct","alg":"A256GCM"}' | jq -r '.kid')

# 2. Encrypt
DATA_B64=$(printf 'Hello KMS!' | base64 | tr '+/' '-_' | tr -d '=')
JWE=$(curl -s -X POST https://kms.example.com/v1/crypto/encrypt \
  -H 'Content-Type: application/json' \
  -d "{\"kid\":\"$KID\",\"alg\":\"dir\",\"enc\":\"A256GCM\",\"data\":\"$DATA_B64\"}")

# 3. Decrypt
curl -s -X POST https://kms.example.com/v1/crypto/decrypt \
  -H 'Content-Type: application/json' \
  -d "$JWE" | jq -r '.data | @base64d'

# 4. Clean up
curl -s -X DELETE https://kms.example.com/v1/crypto/keys/$KID
```

#### Example — RSA-OAEP (curl)

```bash
# 1. Create an RSA-2048 key pair
KEYS=$(curl -s -X POST https://kms.example.com/v1/crypto/keys \
  -H 'Content-Type: application/json' \
  -d '{"kty":"RSA","bits":2048}')
KID=$(echo "$KEYS" | jq -r '.kid')
KID_PUB=$(echo "$KEYS" | jq -r '.kid_public')

# 2. Encrypt with RSA-OAEP-256 using the public key
DATA_B64=$(printf 'Secret message' | base64 | tr '+/' '-_' | tr -d '=')
JWE=$(curl -s -X POST https://kms.example.com/v1/crypto/encrypt \
  -H 'Content-Type: application/json' \
  -d "{\"kid\":\"$KID_PUB\",\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\",\"data\":\"$DATA_B64\"}")

# 3. Decrypt (kid in protected header resolves to private key automatically)
curl -s -X POST https://kms.example.com/v1/crypto/decrypt \
  -H 'Content-Type: application/json' \
  -d "$JWE" | jq -r '.data | @base64d'

# 4. Clean up (cascades to the linked public key)
curl -s -X DELETE https://kms.example.com/v1/crypto/keys/$KID
```

---

### `POST /v1/crypto/decrypt`

Decrypt a Flattened JWE token.

Supports both `alg=dir` (direct AES-GCM) and `alg=RSA-OAEP`/`RSA-OAEP-256`
(RSA-OAEP key unwrapping + AES-GCM content decryption).

The `kid` in the JWE protected header identifies the decryption key. For RSA-OAEP,
this can be either the private key or the public key UUID (the server resolves to
the private key automatically).

> The decrypt endpoint has no standalone flow diagram — it is the second half of
> the encrypt/decrypt flows shown in the [encrypt section](#post-v1cryptoencrypt) above.

#### Request body

```json
{
  "protected":     "<base64url JWE Protected Header>",
  "encrypted_key": "<base64url wrapped CEK>",
  "iv":            "<base64url IV>",
  "ciphertext":    "<base64url ciphertext>",
  "tag":           "<base64url GCM authentication tag>",
  "aad":           "<base64url AAD>"  // optional; must match the value used during encryption
}
```

| Field | Required | Description |
|-------|----------|-------------|
| `protected` | ✓ | Base64url-encoded JWE Protected Header (must contain `alg`, `enc`, `kid`). With `dir`, `enc` must match the AES key size, otherwise HTTP 400 |
| `encrypted_key` | For RSA-OAEP | The RSA-OAEP-wrapped CEK (empty or absent for `dir`) |
| `iv` | ✓ | 12-byte initialization vector (base64url) |
| `ciphertext` | ✓ | Encrypted data (base64url) |
| `tag` | ✓ | 16-byte GCM authentication tag (base64url) |
| `aad` | | Additional authenticated data (base64url) |

#### Response body

```json
{
  "kid":  "<key-uuid>",
  "data": "<base64url plaintext>"
}
```

#### Security: implicit rejection

For RSA-OAEP decryption, the server implements **implicit rejection** as recommended
by [RFC 7516 §11.5](https://datatracker.ietf.org/doc/html/rfc7516#section-11.5). If the
RSA-OAEP unwrap fails (indicating a tampered or invalid `encrypted_key`), the server
substitutes a random CEK and proceeds with AES-GCM decryption — which will fail
with the same generic "Decryption failed" error. This prevents padding oracle attacks.

#### Example (curl)

```bash
# JWE is the JSON response from POST /v1/crypto/encrypt
PLAINTEXT=$(curl -s -X POST https://kms.example.com/v1/crypto/decrypt \
  -H 'Content-Type: application/json' \
  -d "$JWE" | jq -r '.data | @base64d')
echo "$PLAINTEXT"
```

---

### `POST /v1/crypto/sign`

Sign data using an asymmetric private key. Returns a **detached JWS** (payload not included
in the response).

**Supported algorithms**: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`,
`ES256`, `ES384`, `ES512`, `ML-DSA-44`; `EdDSA` (non-FIPS builds only).

`ML-DSA-44` is the registered JOSE name ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)),
and the KMS writes it in the protected header. KMS 5.31 and earlier used `MLDSA44`: that name is
still accepted on input, so signatures they produced still verify.

**`alg` must match the key**, otherwise HTTP 400: `RS*`/`PS*` need an RSA key, `ES256`/`ES384`/`ES512`
an EC key on P-256/P-384/P-521, `EdDSA` an Ed25519 or Ed448 key, `ML-DSA-44` an ML-DSA-44 key
(an AKP key pair, or one created with `ckms pqc keys create -a ml-dsa-44`), `HS*` an HMAC key of
the same hash. The verify endpoint applies the same rule to the `alg` of the protected header.

#### Flow — Sign and verify

![JOSE API: RSA-PSS sign and verify with key lifecycle](diagrams/jose_api_sign-verify.svg)

#### Request body

```json
{
  "kid":  "<private-key-uuid>",
  "alg":  "RS256",
  "data": "<base64url payload>"
}
```

#### Response body

```json
{
  "protected": "<base64url JWS Protected Header>",
  "signature": "<base64url signature>"
}
```

#### Example (curl)

```bash
# 1. Create an RSA-2048 key pair
KEYS=$(curl -s -X POST https://kms.example.com/v1/crypto/keys \
  -H 'Content-Type: application/json' \
  -d '{"kty":"RSA","alg":"RS256"}')
KID=$(echo "$KEYS" | jq -r '.kid')

# 2. Sign
DATA_B64=$(printf 'data to sign' | base64 | tr '+/' '-_' | tr -d '=')
SIGN_RESP=$(curl -s -X POST https://kms.example.com/v1/crypto/sign \
  -H 'Content-Type: application/json' \
  -d "{\"kid\":\"$KID\",\"alg\":\"RS256\",\"data\":\"$DATA_B64\"}")

# 3. Verify
curl -s -X POST https://kms.example.com/v1/crypto/verify \
  -H 'Content-Type: application/json' \
  -d "$(jq -n --argjson s "$SIGN_RESP" --arg d "$DATA_B64" \
       '{protected:$s.protected,data:$d,signature:$s.signature}')"

# 4. Clean up
curl -s -X DELETE https://kms.example.com/v1/crypto/keys/$KID
```

---

### `POST /v1/crypto/verify`

Verify a detached JWS signature. The KMS looks up the public key from the `protected` header.

> **Required**: the JWS protected header decoded from `protected` **must** contain a `kid` field
> set to the KMS public key UUID. Requests without `kid` are rejected with `400`.
> This field is set automatically by `POST /v1/crypto/sign`.
>
> The verify endpoint is the second half of the sign/verify flow shown in the
> [sign section](#post-v1cryptosign) above.

#### Request body

```json
{
  "protected": "<base64url JWS Protected Header (contains kid + alg)>",
  "data":      "<base64url payload>",
  "signature": "<base64url signature>"
}
```

#### Response body

```json
{
  "kid":   "<public-key-uuid>",
  "valid": true   // false when the signature does not match
}
```

---

### `POST /v1/crypto/mac`

Compute or verify a MAC (Message Authentication Code).

- **Compute**: omit the `mac` field → the KMS returns the computed MAC value.
- **Verify**: include the `mac` field → the KMS returns `valid: true/false`.

**Supported algorithms**: `HS256`, `HS384`, `HS512`.

#### Flow — MAC compute and verify

![JOSE API: HMAC compute and verify with key lifecycle](diagrams/jose_api_mac-lifecycle.svg)

#### Request body

```json
{
  "kid":  "<key-uuid>",
  "alg":  "HS256",
  "data": "<base64url data>",
  "mac":  "<base64url MAC to verify>"  // omit to compute
}
```

#### Response body — compute

```json
{
  "kid": "<key-uuid>",
  "mac": "<base64url MAC>"
}
```

#### Response body — verify

```json
{
  "kid":   "<key-uuid>",
  "valid": true   // false when the MAC does not match
}
```

#### RFC 7515 §A.1 known-answer vector

The MAC value below is pinned by an integration test (`test_rfc7515_a1_hs256_known_answer`).
It reproduces the exact HS256 result from [RFC 7515 §Appendix A.1](https://datatracker.ietf.org/doc/html/rfc7515#appendix-A.1).

| Field | Value |
|---|---|
| Key (base64url) | `AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow` |
| Data | JWS Signing Input from RFC 7515 §A.1 |
| `alg` | `HS256` |
| Expected `mac` | `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk` |

#### Example (curl)

```bash
# 1. Create an HMAC-SHA256 key
KID=$(curl -s -X POST https://kms.example.com/v1/crypto/keys \
  -H 'Content-Type: application/json' \
  -d '{"kty":"oct","alg":"HS256"}' | jq -r '.kid')

# 2. Compute MAC
DATA_B64=$(printf 'message' | base64 | tr '+/' '-_' | tr -d '=')
MAC_RESP=$(curl -s -X POST https://kms.example.com/v1/crypto/mac \
  -H 'Content-Type: application/json' \
  -d "{\"kid\":\"$KID\",\"alg\":\"HS256\",\"data\":\"$DATA_B64\"}")
MAC_VALUE=$(echo "$MAC_RESP" | jq -r '.mac')

# 3. Verify MAC
curl -s -X POST https://kms.example.com/v1/crypto/mac \
  -H 'Content-Type: application/json' \
  -d "{\"kid\":\"$KID\",\"alg\":\"HS256\",\"data\":\"$DATA_B64\",\"mac\":\"$MAC_VALUE\"}"

# 4. Clean up
curl -s -X DELETE https://kms.example.com/v1/crypto/keys/$KID
```

---

## Key tag management

User-defined string tags can be attached to any key stored in the KMS.  Tags
enable key discovery (for example the JWKS endpoint returns only keys tagged
`"jwks"`) and custom key grouping.

**Rules:**

- Tags are arbitrary, non-empty strings.
- Tags starting with `_` are **system tags** (`_kk`, `_sk`, `_pk`, `_cert`, …)
  and cannot be created or deleted through these endpoints.
- All write operations are **idempotent**: adding an existing tag or removing a
  missing tag has no effect.
- The tags of an HSM key (`hsm::…`) are set when the key is created: adding or
  removing them through these endpoints returns `422`.

---

### `POST /v1/crypto/keys/{kid}/tags`

Add one or more user tags to a key.  Existing tags are preserved.

Requires the `add_attribute` access right on the key (or ownership / `get`), the
same as the KMIP `AddAttribute` operation.

#### Request body

```json
{ "tags": ["jwks", "prod"] }
```

| Field  | Required | Description |
|--------|----------|-------------|
| `tags` | ✓ | Array of non-empty tag strings (must not start with `_`) |

#### Response body

```json
{ "kid": "<key-uuid>", "tags": ["jwks", "prod"] }
```

The `tags` array reflects the **complete current set** of user tags after the
operation (sorted, system tags excluded).

#### Status codes

| Status | Meaning |
|--------|---------|
| `200`  | Tags updated successfully |
| `400`  | Empty tag string or `_`-prefixed (system) tag supplied |
| `403`  | Key access denied |
| `404`  | Key not found |
| `422`  | HSM key: its tags cannot be changed |

#### curl example

```bash
curl -s -X POST "https://kms.example.com/v1/crypto/keys/${KID}/tags" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"tags": ["jwks", "prod"]}'
```

---

### `DELETE /v1/crypto/keys/{kid}/tags`

Remove one or more user tags from a key.  Tags not present on the key are
silently ignored.

Requires the `delete_attribute` access right on the key (or ownership / `get`), the
same as the KMIP `DeleteAttribute` operation.

#### Request body

```json
{ "tags": ["prod"] }
```

| Field  | Required | Description |
|--------|----------|-------------|
| `tags` | ✓ | Array of tag strings to remove (must not start with `_`) |

#### Response body

```json
{ "kid": "<key-uuid>", "tags": ["jwks"] }
```

The `tags` array reflects the **remaining** user tags after removal.

#### Status codes

| Status | Meaning |
|--------|---------|
| `200`  | Tags updated successfully |
| `400`  | Empty tag string or `_`-prefixed (system) tag supplied |
| `403`  | Key access denied |
| `404`  | Key not found |
| `422`  | HSM key: its tags cannot be changed |

#### curl example

```bash
curl -s -X DELETE "https://kms.example.com/v1/crypto/keys/${KID}/tags" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"tags": ["prod"]}'
```

---

### `GET /v1/crypto/keys/{kid}/tags`

List the current user tags on a key.  No body required.

#### Response body

```json
{ "kid": "<key-uuid>", "tags": ["jwks"] }
```

System tags are never included.

#### Status codes

| Status | Meaning |
|--------|---------|
| `200`  | OK |
| `403`  | Key access denied |
| `404`  | Key not found |

#### curl example

```bash
curl -s "https://kms.example.com/v1/crypto/keys/${KID}/tags" \
  -H "Authorization: Bearer ${TOKEN}"
```

---

## Error responses

All endpoints return a JSON body `{ "error": "<type>", "description": "<detail>" }` with
an appropriate HTTP status code:

| Status | Meaning |
|--------|---------|
| `400`  | Bad request (malformed base64, missing field, `alg`/`enc` that does not match the key, etc.) |
| `403`  | Forbidden (key access denied) |
| `404`  | Key not found |
| `422`  | Unsupported or unknown algorithm |
| `500`  | Internal server error / cryptographic failure |

---

## Known limitations

The following JOSE features are **not yet implemented** in this API.

| Missing feature | Blocked by |
|---|---|
| JWE `alg=RSA-PKCS1-v1_5` + `enc=A128CBC-HS256` (RFC 7516 §A.2) | RSA-PKCS1v1.5 + AES-CBC not implemented |
| JWE `alg=A128KW` + `enc=A128CBC-HS256` (RFC 7516 §A.3) | AES key-wrap + AES-CBC not implemented |
| JWE `alg=dir` + `enc=A128CBC-HS256` (RFC 7516 §A.5) | AES-CBC enc not implemented |
| JWE `alg=ECDH-ES` (RFC 7518 §C) | ECDH-ES key agreement not implemented |
| JWS verify without `kid` in protected header | `kid`-less verify not yet supported |

> Full RFC 7515 §A.2/A.3/A.4 known-answer tests are deferred until kid-less
> verification is supported (current tests do round-trips with freshly generated keys).

---

## Algorithm support matrix

### Key management algorithms (`alg`)

| Algorithm     | FIPS | Operation                   | Notes |
|---------------|------|-----------------------------|-------|
| `dir`         | ✓    | encrypt / decrypt           | Direct use of symmetric key as CEK |
| `RSA-OAEP`   | ✓    | encrypt / decrypt / unwrap  | RSA-OAEP with SHA-1 (RFC 7518 §4.3) |
| `RSA-OAEP-256`| ✓   | encrypt / decrypt / unwrap  | RSA-OAEP with SHA-256 (RFC 7518 §4.3) |

### Content encryption algorithms (`enc`)

| Algorithm   | FIPS | Key size | Notes |
|-------------|------|----------|-------|
| `A128GCM`   | ✓    | 128 bits | AES-GCM with 96-bit IV, 128-bit tag |
| `A192GCM`   | ✓    | 192 bits | AES-GCM with 96-bit IV, 128-bit tag |
| `A256GCM`   | ✓    | 256 bits | AES-GCM with 96-bit IV, 128-bit tag |

### Signature algorithms

| Algorithm       | FIPS | Operation       |
|-----------------|------|-----------------|
| `RS256/384/512` | ✓    | sign / verify   |
| `PS256/384/512` | ✓    | sign / verify   |
| `ES256/384/512` | ✓    | sign / verify   |
| `EdDSA`         | ✗    | sign / verify (non-FIPS) |
| `ML-DSA-44`     | ✓    | sign / verify   |

### MAC algorithms

| Algorithm       | FIPS | Operation              |
|-----------------|------|------------------------|
| `HS256/384/512` | ✓    | mac compute / verify   |
