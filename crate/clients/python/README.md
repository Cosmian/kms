# cosmian-kms — Python client for the Cosmian KMS

Asynchronous Python bindings of the Rust KMS client (`cosmian_kms_client`), built with
[PyO3](https://pyo3.rs) and [maturin](https://www.maturin.rs). The package is published on PyPI as
`cosmian-kms`; the import name is `cosmian_kms`.

```python
import asyncio
from cosmian_kms import KmsClient

async def main():
    client = KmsClient("http://localhost:9998")  # or KmsClient.from_config()
    key = await client.create_symmetric_key(256, tags=["demo"])
    encrypted = await client.encrypt(b"secret", key)
    plaintext = await client.decrypt(
        encrypted.data(),
        key,
        iv_counter_nonce=encrypted.iv_counter_nonce(),
        authentication_encryption_tag=encrypted.authenticated_encryption_tag(),
    )
    assert plaintext == b"secret"

asyncio.run(main())
```

See the [integration page](../../../documentation/docs/integrations/python_client.md) for the full API,
and `mise run test:interop:python-client` to build the wheel and run the pytest suite against a local
KMS.
