## Features

- Vault-compatible PKI: serve several mounts from one KMS, each with its own CA key and issuance policy (`[[vault_pki.mounts]]` in the server TOML, set up by the configuration wizard). A mount has `name`, `ca_key_label`, `allowed_trust_domains`, `uri_san_patterns`, `max_ttl_days`, `allowed_algorithms` and `name_constraints` (a critical `nameConstraints` extension restricting the issued intermediate to its trust domains). `POST|PUT /v1/<mount>/root/sign-intermediate` signs with the CA of the mount, a path under no configured mount is a 404, and the `certify` access right is held per CA key, so a grant on one mount does not open another. Without `[[vault_pki.mounts]]`, `vault_pki_mount` and `vault_pki_ca_key_label` keep working unchanged (#1364).

## Bug Fixes

- `sign-intermediate`: the vetted CSR is now the signed CSR (a PEM with another block label or several blocks could make the policy checks read a different request than `Certify` signed); configured mounts also refuse non-vetted CSR extensions (e.g. requester-chosen `crlDistributionPoints`) and RSA keys under 2048 bits (#1364).

## Documentation

- SPIRE and SPIFFE integration: new "Several PKI mounts" section and configuration reference row; OpenAPI description of the sign-intermediate route (#1364).

## Testing

- Two mounts, two CAs, two policies: distinct constrained certificates, cross-mount refusals (trust domain, URI SAN pattern, `ttl`, key algorithm, unknown mount) and per-mount `certify` grants (#1364).
