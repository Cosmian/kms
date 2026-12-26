# EKM (External Key Management)

Eviden KMS implements the Azure External Key Manager (EKM) Proxy API, enabling it to serve as an external key management service for an Azure Managed HSM.

This integration allows organizations to maintain complete physical control over their encryption keys outside of Azure infrastructure while seamlessly integrating with Azure services that support **Customer Managed Keys** (CMK).

The Eviden KMS implementation follows and implements the Microsoft EKM Proxy API Specification for v0.1-preview.

![Azure EKM: Azure Managed HSM reaches Eviden KMS through the EKM Proxy API](diagrams/ekm_overview.svg)

## High level architecture

The customer's Azure services (configured with Customer Managed Keys) communicate with Azure Managed HSM to perform encryption/decryption operations. A full list of Azure services that support CMK [can be consulted on this page](https://learn.microsoft.com/en-us/azure/security/fundamentals/encryption-customer-managed-keys-support).

With this integration, your protected secrets remain under your complete control while maintaining compatibility with Azure's managed services.

The following diagram illustrates a possible use case where Eviden KMS acts as the EKM Proxy :

![Sequence: Azure Service using keys saved on customer's infrastructure](diagrams/ekm_sequence.svg)

## Api specification

### URL format

All requests and responses for Azure EKM APIs are sent as JSON objects over HTTPS. Each request includes context information to associate Azure Managed HSM logs and audits with Eviden KMS logs.

The URI format for EKM Proxy API calls is:

```text
https://{public-KMS-URI}/azureekm/\[path-prefix]/{api-specific-paths}?api-version={client-api-version}
```

The parameters between brackets {} can be edited on the KMS configuration and must follow the following constraints :

**Path Prefix:**

- Maximum 64 characters
- Allowed characters: letters (a-z, A-Z), numbers (0-9), slashes (/), and dashes (-)

**External Key ID:**

- Referenced as `{key-name}` in the endpoints below
- Maximum 64 characters
- Allowed characters: letters (a-z, A-Z), numbers (0-9), and dashes (-)

### Endpoints

| Endpoint         | Method | Path                                             | Description                                       |
| ---------------- | ------ | ------------------------------------------------ | ------------------------------------------------- |
| Get Proxy Info   | POST   | /azureekm/\[path-prefix]/info                     | Health check and proxy details                    |
| Get Key Metadata | POST   | /azureekm/\[path-prefix]/{key-name}/metadata      | Retrieve key type, size, and supported operations |
| Wrap Key         | POST   | /azureekm/\[path-prefix]/{key-name}/wrapkey       | Wrap (encrypt) a DEK with a KEK                   |
| Unwrap Key       | POST   | /azureekm/\[path-prefix]/{key-name}/unwrapkey     | Unwrap (decrypt) a previously wrapped DEK         |

### Supported algorithms

| Algorithm    | Key Type | Description                          |
| ------------ | -------- | ------------------------------------ |
| A256KW       | AES-256  | AES Key Wrap (RFC 3394)              |
| A256KWP      | AES-256  | AES Key Wrap with Padding (RFC 5649) |
| RSA-OAEP-256 | RSA      | RSA-OAEP using SHA-256 and MGF1      |
| RSA-OAEP     | RSA      | RSA-OAEP using SHA-1 and MGF1        |

> **⚠️ Notice:** For RSA operations, always use the **private key reference** as `{key-name}` in **all** endpoints, including wrap operations. The KMS will automatically derive and use the associated public key for encryption (wrap) operations. Passing the public key ID might lead to errors.

## Getting started

![Connecting an Azure Managed HSM to the Eviden KMS EKM proxy](diagrams/ekm_connection-setup.svg)

### Certificates overview

mTLS between Azure Managed HSM and Eviden KMS involves two independent trust directions, each with its own CA file. The two files are not interchangeable.

| Direction | Verified by | File | Obtained from | Configured in |
| --------- | ----------- | ---- | ------------- | ------------- |
| Managed HSM → KMS (client authentication) | Eviden KMS | `mhsm-root-ca.pem` | Azure, with `az keyvault ekm-connection certificate show` | `clients_ca_cert_file` in the KMS `[tls]` section |
| KMS → Managed HSM (server authentication) | Azure Managed HSM | `kms-root-ca.pem` | The CA chain (intermediates and root) of the TLS certificate served by the KMS | `--server-ca-certificate` of `az keyvault ekm-connection create` |

No client certificate has to be generated: Microsoft issues the Managed HSM client certificate and rotates it automatically.

### Azure Managed HSM Setup

You must have an Azure Managed HSM Pool already created and activated in your Azure subscription. Refer to the [Azure Managed HSM documentation](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/) for setup instructions.

Once the configuration is done, you will need the root CA certificate that the Azure Managed HSM uses for client authentication. This certificate will be configured in Eviden KMS to validate incoming mTLS connections.

Retrieve it with [`az keyvault ekm-connection certificate show`](https://learn.microsoft.com/en-us/cli/azure/keyvault/ekm-connection/certificate):

```bash
az keyvault ekm-connection certificate show --hsm-name <hsm-name> -o json > mhsm-client-cert.json
```

The JSON contains `caCertificates`, an array of root CA certificates encoded as Base64 DER, and `subjectCommonName`, the identity of the Managed HSM (used in [Grant the Managed HSM identity access rights](#grant-the-managed-hsm-identity-access-rights-on-the-kms)).

Convert every root CA to PEM and save them as **`mhsm-root-ca.pem`** - We will need it in the next step:

```bash
(
  set -euo pipefail
  trap 'rm -f mhsm-root-ca.pem.tmp' EXIT
  jq -er '.caCertificates | select(length > 0) | .[]' mhsm-client-cert.json |
    while read -r der_b64; do
      printf '%s' "$der_b64" | base64 -d | openssl x509 -inform DER -outform PEM
    done > mhsm-root-ca.pem.tmp
  openssl x509 -in mhsm-root-ca.pem.tmp -noout
  mv mhsm-root-ca.pem.tmp mhsm-root-ca.pem
)
```

The command stops without touching an existing `mhsm-root-ca.pem` if the JSON has no `caCertificates` or a certificate cannot be decoded.

### Eviden KMS setup

Follow the [Eviden KMS installation guide](../../../installation/installation_getting_started.md) to install the KMS server on your infrastructure. The KMS server typically uses the configuration file located at `/etc/cosmian/kms.toml` when installed manually with default parameters.

Alternatively, you can deploy a pre-configured Eviden Confidential VM [like explained in this guide.](../../../installation/marketplace_guide.md). For confidential VMs, the KMS configuration file is located in the encrypted LUKS container at `/var/lib/cosmian_vm/data/app.conf`.

Environment variables can also be used for all the configurations below.

**The following guide will consider running Eviden KMS on confidential VM in non-FIPS mode.**

#### mTLS Configuration

Configure mutual TLS authentication to accept connections from Azure Managed HSM by adding of editing to following lines in your configuration file:
For detailed information about TLS client certificate authentication, see the [TLS Client Certificate configuration guide](../../../configuration/configurations.md#tls-client-cert).

```toml
[tls]
# Your server certificate and private key (PKCS#12 format)
tls_p12_file = "/etc/cosmian/server-cert.p12"
tls_p12_password = "your-secure-password"

# The certificate downloaded in the previous section
# This validates the client certificate presented by Azure MHSM
clients_ca_cert_file = "/etc/cosmian/mhsm-root-ca.pem"
```

**Note** : If you have a server's key and certificate files, you can convert them to PKCS#12 format using [`openssl`](https://docs.openssl.org/master/man1/openssl/):

```bash
openssl pkcs12 -export \
  -in server.crt \
  -inkey server.key \
  -certfile ca-chain.pem \
  -out server-cert.p12 \
  -name "cosmian-kms-server" \
  -passout pass:your-secure-password
```

`ca-chain.pem` holds the PEM certificates of the issuing CAs, intermediates first and the root last.
If `server.crt` is already a `fullchain.pem` (server certificate followed by the intermediates, as issued by Let's Encrypt), pass it as `-in` and put only the missing root CA in `-certfile`.
Everything in `-certfile` ends up in the PKCS#12 file and is later exported to `kms-root-ca.pem` (see [Connect Azure Managed HSM to the EKM proxy](#connect-azure-managed-hsm-to-the-ekm-proxy)).

#### Azure EKM Configuration

```toml
[azure_ekm_config]
# Enable Azure EKM endpoints
azure_ekm_enable = true

# Optional: Path prefix for multi-tenant isolation (max 64 chars: a-z, A-Z, 0-9, /, -)
azure_ekm_path_prefix = "cosmian0"

# The fields below will be reported in the /info endpoint, edit according to your needs
azure_ekm_proxy_vendor = "Eviden"
azure_ekm_proxy_name = "EKM Proxy Service v0.1-preview"
azure_ekm_ekm_vendor = "Eviden"
azure_ekm_ekm_product = "Eviden KMS"

# WARNING: Only set to true for testing! Never in production.
# A KMS built without the `insecure` feature refuses to start when this is true.
azure_ekm_disable_client_auth = false
```

**Configuration Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `azure_ekm_enable` | boolean | `false` | Enable/disable Azure EKM API endpoints. |
| `azure_ekm_path_prefix` | string | none | Optional path prefix for routing and multi-tenant isolation. Max 64 chars: `a-z`, `A-Z`, `0-9`, `/`, `-`. Example: `"cosmian0"`, `"customer-a/prod"` |
| `azure_ekm_proxy_vendor` | string | `"Eviden"` | Proxy vendor name reported in `/info` endpoint. |
| `azure_ekm_proxy_name` | string | `"EKM Proxy Service"` | Proxy name and version reported in `/info` endpoint. Auto-inserts the KMS package version by default. |
| `azure_ekm_ekm_vendor` | string | `"Eviden"` | EKMS vendor name reported in `/info` endpoint.|
| `azure_ekm_ekm_product` | string | `"Eviden KMS v{CARGO_PKG_VERSION}"` | EKMS product name and version reported in `/info` endpoint. |
| `azure_ekm_disable_client_auth` | boolean | `false` | ⚠️ Bypasses mTLS authentication. Only use for testing: the server refuses to start with this option unless it is built with the `insecure` feature. |

### Grant the Managed HSM identity access rights on the KMS

When Azure Managed HSM connects to the EKM proxy over mTLS, Eviden KMS authenticates it as a regular KMIP user, using the **Subject CN of the client certificate** as the username (see [TLS Client Certificate configuration](../../../configuration/configurations.md#tls-client-cert) and the [Authentication guide](../../../configuration/authentication.md)). This identity is the `subjectCommonName` returned by `az keyvault ekm-connection certificate show` (see [Azure Managed HSM Setup](#azure-managed-hsm-setup)), generally of the form `<hsm-name>.managedhsmclient.azure.net`.

Because the external key is owned by whichever KMS user created it, you must explicitly grant this Managed HSM identity the rights to read and use that key, using [`ckms access-rights grant`](../../../configuration/authorization/index.md):

```bash
ckms access-rights grant <hsm-name>.managedhsmclient.azure.net -i <kms-key-uid> get get_attributes encrypt decrypt
```

Without this step, Azure's key registration call (see below) fails with a `KeyNotFound`-type error, because the KMS rejects the Managed HSM identity's request for an object it does not own and has not been granted access to.

### Connect Azure Managed HSM to the EKM proxy

The following `az keyvault ekm-connection` commands configure the Managed HSM side of the connection to your Eviden KMS.

First, create the EKM connection on the Managed HSM, pointing it at your Eviden KMS:

```bash
az keyvault ekm-connection create \
  --hsm-name <hsm-name> \
  --host <kms-fqdn>:443 \
  --path-prefix /azureekm/<azure_ekm_path_prefix> \
  --server-ca-certificate <path-to-kms-root-ca.pem>
```

> **⚠️ `--server-ca-certificate` takes the CA chain of the TLS certificate served by Eviden KMS** (`kms-root-ca.pem`: intermediate CAs and root CA, as PEM blocks in one file), **not** `mhsm-root-ca.pem`.
> Azure uses it to verify the KMS server certificate; `mhsm-root-ca.pem` only belongs in `clients_ca_cert_file`.

If the KMS certificate is the PKCS#12 file configured in `tls_p12_file`, export its certificates with:

```bash
openssl pkcs12 -in server-cert.p12 -out kms-root-ca.pem -nokeys
```

The output holds every certificate of the PKCS#12 file: the server certificate and the CAs given to `-certfile`.
If the PKCS#12 file was built without the full chain, either rebuild it with `-certfile` as shown above, or append the missing CA certificates to `kms-root-ca.pem` (download the root from your certificate authority if you do not have it).

Check that the server certificate verifies against the bundle before using it:

```bash
openssl verify -CAfile kms-root-ca.pem server.crt
```

> **⚠️ Port 443 is required.** The `--host` argument's own help text states: *"EKM proxy host (FQDN or FQDN:port). If port is omitted, 443 is assumed."* In practice, the Managed HSM EKM proxy calls have been observed to require port 443 — make sure your Eviden KMS is reachable on port 443 (in addition to any other port you use for KMIP/administrative access), even if `[http] port` in your KMS configuration is set to a different value.
>
> **`--path-prefix` must match `azure_ekm_path_prefix`.** If you configured `azure_ekm_path_prefix = "cosmian0"` on the KMS side, the Azure-side `--path-prefix` must be the corresponding path (e.g. `/azureekm/cosmian0`). A mismatch here causes requests to fail to route, without necessarily producing an obvious error on the Azure side.

Verify the connection:

```bash
az keyvault ekm-connection check --hsm-name <hsm-name>
```

A successful check returns the `/info` payload reported by the KMS (`apiVersion`, `proxyVendor`, `proxyName`, `ekmVendor`, `ekmProduct`).

### Register the external key and grant Azure RBAC

Register the KMS key as an external Managed HSM key, referencing its KMS UID:

```bash
az keyvault key create \
  --hsm-name <hsm-name> \
  --name <azure-key-name> \
  --external-key-id <kms-key-uid>
```

The consuming Azure service (for example, a Storage account's managed identity) then needs the **Managed HSM Crypto Service Encryption User** role ([built-in Managed HSM local RBAC role](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/built-in-roles), which grants the `keys/wrap`, `keys/unwrap`, and `keys/read` data actions) on that key:

```bash
az keyvault role assignment create \
  --hsm-name <hsm-name> \
  --role "Managed HSM Crypto Service Encryption User" \
  --assignee <consuming-service-principal-id> \
  --scope /keys/<azure-key-name>
```

### Rotate the key

After a KMIP `Re-Key` (or `Re-Key Key Pair`), keep using the `--external-key-id` registered in Azure: no new Azure key or role assignment is needed. The `/azureekm` routes follow the key's Replacement Object links, so `wrapkey` and `metadata` use the newest generation and `unwrapkey` still opens data wrapped by older generations. The grant on the registered key covers its rotation lineage on these routes only; the replacement keys themselves stay owned by the original key owner. For an RSA key, `metadata` returns the new public key after rotation.

> **Deviation from the Managed HSM rotation model.** Microsoft documents the external key identifier as immutable and rotation as "a new key version with a new external key identifier" ([external key management architecture](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/external-key-management-architecture#external-key), "External key" and "Key lifecycle"). The KMS keeps serving one registered identifier across `Re-Key` so that data wrapped by earlier generations stays readable, which means the same identifier designates different key material over time. For an RSA key, prefer registering the replacement as a new Azure key version with its own `--external-key-id` (see below) instead of relying on `metadata` returning a new public key under the old identifier: Azure answers key reads from the metadata it captured when the version was created.

For a key bound to Azure, the KMS also:

- gives the replacement key a UUID as its UID, which is valid as an external key identifier (`^[A-Za-z0-9-]{1,64}$`), whereas a `name@N` identifier is not. To reference the replacement key from a new Azure key version (`az keyvault key create --external-key-id <new-kms-key-uid>`), first grant the Managed HSM identity access to it, as in [Grant the Managed HSM identity access rights on the KMS](#grant-the-managed-hsm-identity-access-rights-on-the-kms): grants are not copied to the replacement key, and without them `az keyvault key create` fails with a `KeyNotFound`-type error;
- refuses to destroy a bound key that was not explicitly revoked (`ckms sym keys revoke -k <old-kms-key-uid> "rotated"`), because data that Azure wrapped under it can no longer be unwrapped once it is destroyed.

## Testing the integration

For testing purposes or for debugging, you can temporarily disable client authentication by commenting out the following configuration fields. This requires a KMS built with the `insecure` feature (`cargo build -p cosmian_kms_server --features insecure`): the official release binaries and images refuse to start with `azure_ekm_disable_client_auth = true`.

```toml
[tls]
# Comment this field to disable client auth and allow incoming requests from anyone
# clients_ca_cert_file = "/etc/cosmian/mhsm-root-ca.pem"

[azure_ekm_config]
# Set to true to bypass mTLS for local testing only — NEVER use in production
azure_ekm_disable_client_auth = true
```

Restart the KMS server:

```bash
sudo systemctl restart cosmian-kms
```

Test the `/info` endpoint:

```bash
curl -X POST "https://ekm.yourdomain.com/azureekm/cosmian0/info?api-version=0.1-preview" \
  -H "Content-Type: application/json" \
  -d '{
    "request_context": {
      "request_id": "test-request-123",
      "correlation_id": "test-correlation-456",
      "pool_name": "test-pool"
    }
  }'
```

Expected response (if you used the config above):

```json
{
  "api_version": "0.1-preview",
  "proxy_vendor": "Eviden",
  "proxy_name": "EKM Proxy Service v=0.1-preview",
  "ekm_vendor": "Eviden",
  "ekm_product": "Eviden KMS v5.15.0"
}
```

## Troubleshooting

| Symptom | Likely cause | Fix |
| ------- | ------------ | --- |
| `az keyvault ekm-connection create` succeeds, but Azure later fails to reach the proxy | KMS not reachable on port 443 | Expose the KMS on port 443, in addition to any other configured port — see the [port 443 note above](#connect-azure-managed-hsm-to-the-ekm-proxy). |
| `az keyvault ekm-connection check` fails with a TLS or certificate error | `--server-ca-certificate` is not the CA chain of the KMS TLS certificate (for example `mhsm-root-ca.pem` was passed by mistake) | Update the connection with `az keyvault ekm-connection update --hsm-name <hsm-name> --server-ca-certificate kms-root-ca.pem` — see [above](#connect-azure-managed-hsm-to-the-ekm-proxy). |
| Requests never reach the KMS logs, or Azure reports a connectivity/routing error | `--path-prefix` used in `az keyvault ekm-connection create` does not match `azure_ekm_path_prefix` in the KMS configuration | Make both values match exactly, including the `/azureekm/` prefix. |
| `az keyvault key create --external-key-id ...` fails with a `KeyNotFound`-type error | The Managed HSM's mTLS identity has not been granted access rights on the KMS key | Grant `get`, `get_attributes`, `encrypt`, `decrypt` to the Managed HSM identity with `ckms access-rights grant` — see [above](#grant-the-managed-hsm-identity-access-rights-on-the-kms). |
| Wrap/unwrap fails during a CMK-enabling operation (for example Azure Storage CMK) with a generic error on the Azure side | The client sent a wrapping algorithm not currently listed under [Supported algorithms](#supported-algorithms) | Check the KMS server logs for the exact `alg` value received, and confirm it is one of the algorithms in the table above. |
