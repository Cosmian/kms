## Features

- Certificate issuance profiles enforced on every `Certify`: `[issuer_profiles]` binds a CA tag to a `[templates.<name>]` section, and every certificate that CA signs through `Certify` (key pair, public key or CSR), `ReCertify` or auto-rotation is refused when the request or the signed certificate violates the profile (key type, EKUs, `CA:TRUE` / `keyCertSign`, subject and SAN patterns, validity; default validity applied). Each refusal is audited as `CertifyProfileRefusal`. The `[[vault_pki.mounts]]` policy of #1364 is now the same profile type (`CertTemplate`), extended with the mount-specific URI trust domains, algorithms, name constraints and `max_ttl_days`. A CA without a tag is unconstrained. This closes the gap where a user granted `Certify` on a CA key obtained any subject, SAN, EKU, CA flag or validity through KMIP `Certify` / `ckms certificates certify`. A `[[vault_pki.mounts]]` entry without `allowed_algorithms` now accepts RSA, P-256/384/521 and Ed25519 keys (any key type before), also for a `Certify` signed by its CA key (#1383).

## Testing

- Profile refusals on every Certify path (key pair, public key, CSR, `ReCertify`, auto-rotation), unconstrained issuer, audit event and startup validation (#1383).
