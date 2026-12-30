# Cryptographic inventory (runtime CBOM)

The [build-time CBOM](cbom.md) describes the algorithms of the KMS binary. The **cryptographic
inventory** describes what the KMS *holds*: every key and certificate it manages, as a
[CycloneDX 1.6](https://cyclonedx.org/specification/overview/) CBOM, with a **quantum-vulnerability
flag** per asset. Use it to plan the migration to post-quantum cryptography and to answer audit
requests such as "list every key and certificate that a quantum computer could break".

The export is read-only, never contains key material, and only lists the objects the caller may
see.

![ckms, the Web UI or a REST client export the KMS cryptographic inventory as a CBOM](diagrams/cryptographic_inventory_overview.svg)

## Export the inventory

=== "CLI"

    ```bash
    # every object you can see, to the standard output
    ckms inventory cbom

    # only the active objects tagged `payments`, to a file
    ckms inventory cbom --tag payments --state Active --output-file cbom.json
    ```

=== "REST"

    ```bash
    curl --cacert ca.pem -H "Authorization: Bearer <TOKEN>" \
      "https://kms.example.com:9998/v1/inventory/cbom?tags=payments&state=Active&limit=500"
    ```

=== "Web UI"

    Open **Inventory** in the menu. The page shows the number of assets per verdict, the table of
    assets, the filters (owner, tags, state) and a **Download CBOM** button.

| Filter (CLI / REST) | Meaning |
|---|---|
| `--owner` / `owner` | Only the objects owned by this user. Filtering on another owner than yourself requires the Crypto Officer role. |
| `--tag` / `tags` | Only the objects carrying the tag. The CLI option is repeatable; the REST parameter is a comma-separated list; all tags are required. |
| `--state` / `state` | Only the objects in this KMIP state (`PreActive`, `Active`, `Deactivated`, `Compromised`, `Destroyed`, `Destroyed_Compromised`). Destroyed objects are omitted otherwise. The filter matches the stored state: an object whose Activation or Deactivation Date has passed, but that nobody has used since, still matches its previous state while the document reports its effective state. |
| `--output-file` | CLI only: write the document to a file. |
| `limit`, `offset` | REST only: page size (1 to 1000, default 1000) and number of assets to skip (at most 1,000,000). |

## Who sees what

- An ordinary user sees the objects they own, and the objects they were granted `Get` or
  `GetAttributes` on: the same grant `GetAttributes` requires for the same metadata. An object
  granted only for other operations (for example `Encrypt`) is not listed.
- When the server has a [Crypto Officer role](../../configuration/server_configuration_file.md)
  configured (`[roles] crypto_officer_users`), **only an active Crypto Officer may export the
  inventory**; the export then covers every object of the server. Other callers receive
  `401 Unauthorized`.
- HSM keys appear only to HSM administrators and to the users they were granted `Get` or
  `GetAttributes` to.

## Large stores: pagination

The REST endpoint returns one page. When more assets follow, the document carries the property
`cosmian:cbom-next-offset` in `metadata.properties`; repeat the request with
`offset=<that value>` until the property is absent. Pages are ordered newest first and never
overlap. `ckms inventory cbom` and the Web UI follow the pages and produce one merged document.

A page costs `offset + limit` rows on the server, so exporting millions of objects through
many pages is slower than a single large page. Prefer filters (`owner`, `tags`, `state`) to
narrow the export.

## Document layout

Every key and certificate is a `cryptographic-asset` component. Keys are
`related-crypto-material` (type, id, state, algorithm reference, creation, activation, update
and expiration dates, size); certificates are `certificate` assets (subject, issuer, validity
dates), referring to their signature algorithm (`signatureAlgorithmRef`) and to their subject
public key (`subjectPublicKeyRef`), which is nested in the certificate as a
`related-crypto-material` public key. Each algorithm in use is listed once as an `algorithm`
component with its primitive, parameter set and NIST post-quantum security level, and referred
to by the assets.

KMS-specific data is carried as `cosmian:*` properties on each asset:

| Property | Content |
|---|---|
| `cosmian:object-type` | KMIP object type (`SymmetricKey`, `PrivateKey`, `Certificate`, ...). |
| `cosmian:algorithm` | Algorithm with its size or curve, for example `AES-128`, `RSA-2048`, `ECDSA-P256`, `ML-DSA-65`. For a certificate, the algorithm of its public key. |
| `cosmian:state` | Effective KMIP state: a time-based transition whose Activation or Deactivation Date has passed is applied. |
| `cosmian:quantum-safety` | `vulnerable`, `at-risk`, `safe` or `unknown`. |
| `cosmian:quantum-vulnerable` | `true` for `vulnerable` and `at-risk`, `false` otherwise. |
| `cosmian:hsm-resident` | `true` when the key lives in an HSM. |
| `cosmian:usage-mask` | KMIP cryptographic usage mask. |
| `cosmian:tag` | One property per user tag (system tags starting with `_` are omitted). |
| `cosmian:signature-algorithm` | Certificates only: signature algorithm. |
| `cosmian:owner` | Present when the export is filtered by owner. |

The `metadata.properties` of a page carry `cosmian:cbom-offset`, `cosmian:cbom-limit`,
`cosmian:cbom-assets`, the per-verdict counts (`cosmian:cbom-vulnerable`, `cosmian:cbom-at-risk`,
`cosmian:cbom-safe`, `cosmian:cbom-unknown`) and, while more assets follow,
`cosmian:cbom-next-offset`.

## Quantum-vulnerability classification

The public-key verdicts follow [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd),
*Transition to Post-Quantum Cryptography Standards*: public-key algorithms broken by Shor's
algorithm are vulnerable and the NIST post-quantum standards are safe. The symmetric rule
follows the [NSA CNSA 2.0](https://www.nsa.gov/resources/cnsa-suite/) suite, not NIST IR 8547
(which keeps AES-128 as security category 1): Grover's algorithm halves the margin of a
symmetric key and CNSA 2.0 requires AES-256, so keys shorter than 256 bits are flagged at risk.

| Verdict | Algorithms |
|---|---|
| `vulnerable` | RSA, DSA, DH, ECDSA, ECDH, EC (all curves), Ed25519, Ed448, X25519, X448, SM2, GOST R 34.10 |
| `at-risk` | Symmetric keys shorter than 256 bits (AES-128, AES-192, 3DES, HMAC keys under 256 bits, ...); Covercrypt (non-FIPS only): the object attributes do not tell whether its post-quantum partitions are in use |
| `safe` | ML-KEM, ML-DSA, SLH-DSA (non-FIPS only), the fixed hybrids X25519MLKEM768 and X448MLKEM1024 (their ML-KEM part protects the secret), XMSS, HSS/LMS (non-FIPS only, no NIST category), McEliece; symmetric keys of 256 bits or more (AES-256, ChaCha20) |
| `unknown` | The object records no algorithm, or no size for a size-dependent algorithm |

A certificate takes the worst verdict of its public key and of its signature algorithm: an
ML-DSA certificate signed by an RSA CA is reported as `vulnerable`.

## Validate the document

The document is a plain CycloneDX 1.6 JSON file. The repository ships the schema, so the check
runs offline:

```bash
ckms inventory cbom --output-file cbom.json
python3 .mise/scripts/sbom/validate_cbom.py cbom.json
```

The validator rejects a document without any key or certificate (an empty inventory or a filter
that matches nothing).
