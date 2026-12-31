# Python client (`cosmian-kms`)

The `cosmian-kms` package is an asynchronous Python client of the Eviden KMS. It wraps the same Rust
client as the `ckms` command line (`cosmian_kms_client`) with [PyO3](https://pyo3.rs), so it follows
every server release and reads the same `ckms.toml` configuration file.

![The cosmian_kms Python package sends KMIP operations to the KMS over HTTP](diagrams/python_client_overview.svg)

| Item | Details |
|------|---------|
| **PyPI package** | `cosmian-kms` (import name `cosmian_kms`) |
| **Python** | 3.9 or later (one `abi3` wheel per platform) |
| **Wheels** | Linux x86_64 and aarch64 (`manylinux_2_28`: glibc 2.28 or later), macOS arm64, Windows x86_64 |
| **API** | `asyncio` coroutines; every operation is awaited |
| **Source** | `crate/clients/python` |

> The 4.x package of the same name (up to 4.22.1) does not work with KMS 5.x: it lost the nonce of
> encrypted data. Use 5.x releases with a KMS 5.x server.

## Install

```bash
pip install cosmian-kms
```

## Connect

Pass the server URL and credentials explicitly:

```python
from cosmian_kms import KmsClient

client = KmsClient(
    "https://kms.example.com",
    api_key="<TOKEN>",                           # bearer token (optional)
    client_pkcs12_path="client.p12",             # mutual TLS (optional)
    client_pkcs12_password="<PKCS12_PASSWORD>",
)
```

or read the `ckms.toml` file used by `ckms` (`$CKMS_CONF`, then `~/.cosmian/ckms.toml`, then
`/etc/cosmian/ckms.toml`), including its `secret://` values:

```python
client = KmsClient.from_config()                 # or KmsClient.from_config("/path/to/ckms.toml")
```

## Use

Objects are referenced by unique identifier (`str`) or by tags (`List[str]`):

```python
import asyncio
from cosmian_kms import KmsClient

async def main():
    client = KmsClient.from_config()

    # AES-256-GCM
    key = await client.create_symmetric_key(256, tags=["demo"])
    encrypted = await client.encrypt(b"secret message", ["demo"])
    plaintext = await client.decrypt(
        encrypted.data(),
        key,
        iv_counter_nonce=encrypted.iv_counter_nonce(),
        authentication_encryption_tag=encrypted.authenticated_encryption_tag(),
    )
    assert plaintext == b"secret message"

    # lifecycle: a key is revoked before it is destroyed
    await client.revoke_key("no longer needed", key)
    await client.destroy_key(key)

asyncio.run(main())
```

Signatures, MACs and certificates:

```python
from cosmian_kms import CertificateOptions, SignatureOptions

public_key, private_key = await client.create_key_pair()    # rsa3072
options = SignatureOptions("SHA256", "RSASSAPSS")       # the RSA default, made explicit
signature = await client.sign(b"message", private_key, options)
assert await client.signature_verify(b"message", signature, public_key, options)

hmac_key = await client.create_symmetric_key(256, "HMACSHA512")
mac = await client.mac(b"data", hmac_key)                # SHA-512, from the key's algorithm
assert await client.mac_verify(b"data", mac, hmac_key)

certificate = await client.certify(
    subject_name="CN=service.example.com,O=Acme,C=FR",
    algorithm="nist-p256",
    options=CertificateOptions(number_of_days=90),     # self-signed without issuer
)
```

## Operations

| Method | KMIP operation | Notes |
|--------|----------------|-------|
| `create_symmetric_key` | Create | `AES`, `HMACSHA256`, ... (KMIP algorithm names); `ChaCha20` is not FIPS-approved: a FIPS server refuses to create it |
| `create_key_pair` | Create Key Pair | `rsa3072` (default), `rsa2048`, `rsa4096`, `nist-p224` (112-bit security, below the BSI and ANSSI recommendations), `nist-p256`/`384`/`521`, `ed25519`, `ed448`, `ml-dsa-*`, `slh-dsa-*` |
| `import_key` | Import | Formats of `ckms ... keys import -f`: `aes`, `chacha20`, `pem`, `pkcs8-priv`, `pkcs8-pub`, `pkcs1-priv`, `pkcs1-pub`, `sec1`, `json-ttlv`, `pgp` |
| `get_object`, `export_object` | Get, Export | Returns a `KmsObject` (`object_type()`, `key_block()` bytes, `unique_identifier()`); `export_object` can export revoked objects and choose a key format (`PKCS8`, `Raw`, ...) |
| `locate` | Locate | Filters: tags, algorithm, length, object type |
| `revoke_key`, `destroy_key` | Revoke, Destroy | A key must be revoked before it is destroyed. Referenced by tags, every key carrying them is affected (a key pair counts two) and their UIDs are returned as a list (`ValueError` when none matches); referenced by UID, the UID is returned |
| `encrypt`, `decrypt` | Encrypt, Decrypt | `KmsEncryptResponse` carries the ciphertext, nonce and tag. Omit the nonce so that the server generates it: a caller nonce must never repeat under one key, and a FIPS server refuses it |
| `sign`, `signature_verify` | Sign, Signature Verify | Hash and padding through `SignatureOptions`; RSA defaults to RSASSA-PSS with SHA-256, `SHA256WithRSAEncryption` selects PKCS#1 v1.5 |
| `mac`, `mac_verify` | MAC, MAC Verify | `hmac` (default), `cmac`, `gmac`; HMAC takes its hash from the key's algorithm unless `hashing_algorithm` is given |
| `certify` | Certify | From a PEM CSR, a public key and subject, or a new key pair |

Every method is documented in its docstring and typed in `cosmian_kms/__init__.pyi`. Failures raise
`Exception` with the server message; invalid arguments raise `ValueError`.

Not ported from the 4.x client: the Covercrypt methods.

## Build and test from source

```bash
cd crate/clients/python
pip install maturin
maturin develop            # builds the extension into the active virtualenv
```

`mise run test:interop:python-client` builds the wheel with hash-locked `maturin` and `pytest`
(`.mise/scripts/test/interop/requirements-python-client.txt`), installs it in a throwaway virtualenv and
runs `crate/clients/python/tests` against a local KMS server started by the tests, built for the
`--variant` given (`non-fips` by default; `--variant fips` runs the suite against a FIPS server).

## Release

The workflow `.github/workflows/python-client.yml` builds the wheels and publishes them to PyPI through
trusted publishing, only for `v*` tags. The package version is the workspace version of `Cargo.toml`.
