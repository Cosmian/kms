## Features

### Server
- `GET /v1/inventory/cbom`: runtime Cryptographic Bill of Materials (CycloneDX 1.6) of the keys and certificates the caller can see. Each asset carries its algorithm, size or curve, state, dates, tags, HSM-resident flag and a quantum-vulnerability verdict (`vulnerable`, `at-risk`, `safe`, `unknown`) per NIST IR 8547 for public-key algorithms and NSA CNSA 2.0 for symmetric keys (keys under 256 bits, AES-192 included, are `at-risk`). Certificates refer to their signature algorithm and subject public key. Objects of other owners are listed only with a `Get` or `GetAttributes` grant; the reported state applies due time-based transitions. Key material is never exported. Filters: `owner`, `tags`, `state`; paginated with `limit` and `offset`. When a Crypto Officer role is configured, only an active Crypto Officer may export, over every object.

### Clients
- `ckms inventory cbom` (`--owner`, `--tag`, `--state`, `--output-file`) follows the pages and writes one merged document.

### Web UI
- New **Inventory** page: counts per verdict, asset table, filters and CBOM download.

## Bug Fixes

- Redis-with-Findex: object searches return the stored object attributes, as the SQL backends do, instead of the key-block attributes, so the CBOM export no longer reports Redis-stored keys with an `unknown` algorithm.

## Documentation

- Added the *Cryptographic inventory* page (usage, access rules, pagination, classification table).

## Testing

- Server unit tests: classification table (RSA, EC, Ed, AES, ML-KEM, ML-DSA, SLH-DSA, Covercrypt), no key material, ACL filtering, Crypto Officer restriction, pagination.
- `ckms inventory cbom` integration tests, client page-merge test, UI unit test and Playwright spec.
