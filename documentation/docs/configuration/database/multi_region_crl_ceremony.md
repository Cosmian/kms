# CRL and Crypto Officer ceremony across regions

## CRL endpoints across regions

The KMS exposes two distinct CRL endpoints:

1. **Authenticated generation endpoint** (`GET /certificates/{issuer_id}/crl`):
   Signs a fresh X.509 v2 CRL using the CA private key, assigns a new monotonically increasing `crlNumber`, writes the signed CRL to the `crls` table, and updates the in-memory cache.
   - **Leader-gated**: Must only be executed on the `leader` region (`require_leader_region`). Calling this on a `follower` region returns HTTP 422 (`KmsError::InvalidRequest`).
   - **Background refresh cron**: The periodic background task (`crl_refresh_check_hours`) is automatically executed only on the `leader` region; followers skip the check.
   - **Revocation auto-trigger**: A certificate revocation on the `leader` region triggers automatic CRL regeneration.

2. **Public distribution endpoint (CDP)** (`GET /public/certificates/{issuer_id}/crl`):
   Unauthenticated public endpoint serving pre-signed CRL bytes to relying parties (browsers, TLS clients, validators).
   - **Active on every region**: Runs locally on all nodes (both `leader` and `follower`).
   - **Replicated data**: The `crls` table is included in the replication set. When the leader generates and persists a new CRL, the row (`issuer_id`, `crl_der`, `crl_number`, `generated_at`, `next_update`) replicates asynchronously to all follower PostgreSQL databases.
   - **Serving from cache and DB**: When a client requests the public CDP on a follower region, the follower serves it from its local in-memory cache, or falls back to reading the replicated row in its local `crls` table on cold start or cache refresh.

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant KMS_A as KMS Region A (Leader)
    participant DB_A as PostgreSQL A
    participant DB_B as PostgreSQL B
    participant KMS_B as KMS Region B (Follower)
    actor Client as Relying Party (TLS Client)

    Note over Admin,KMS_A: CRL Generation (Leader only)
    Admin->>KMS_A: GET /certificates/{issuer_id}/crl (Authenticated)
    Note over KMS_A: Sign CRL with CA key (crlNumber N+1)
    KMS_A->>DB_A: UPSERT INTO crls (issuer_id, crl_der, crl_number, next_update)
    KMS_A-->>Admin: 200 OK (Signed CRL)

    DB_A-->>DB_B: Asynchronous replication of crls table (Spock)

    Note over Client,KMS_B: Public CDP Distribution (Any region)
    Client->>KMS_B: GET /public/certificates/{issuer_id}/crl (Unauthenticated)
    alt In-memory cache hit
        Note over KMS_B: Serve from memory
    else Cold start / cache miss
        KMS_B->>DB_B: SELECT crl_der, next_update FROM crls WHERE issuer_id = ...
        DB_B-->>KMS_B: Replicated CRL row
        Note over KMS_B: Populate in-memory cache
    end
    KMS_B-->>Client: 200 OK (application/pkix-crl)

    Note over Admin,KMS_B: Attempted Generation on Follower
    Admin->>KMS_B: GET /certificates/{issuer_id}/crl
    KMS_B-->>Admin: 422 Unprocessable Entity (target leader region)
```

## Crypto Officer ceremony across regions

`crypto_officer_activations` replicates like any other table in the default replication set: a Crypto Officer ceremony completed on the leader region becomes recognized on every follower region automatically, once the activation row replicates (subject to ordinary replication lag — there is no separate per-region CO status). The same applies to revocation.

This requires every region's KMS server to be configured with the **identical** `ceremony_secret` (or a `ceremony_key_id` resolving to the same underlying key). Ceremony records are AES-256-GCM sealed with keys derived from this value; a follower configured with a different secret cannot verify replicated records — it fails secure (treats the user as not an active Crypto Officer, logging a warning) rather than erroring, but the ceremony will not be usable on that region until the secret is corrected to match the leader.

```mermaid
sequenceDiagram
    autonumber
    actor Alice
    participant KMS_A as KMS Region A (Leader)
    participant DB_A as PostgreSQL A
    participant DB_B as PostgreSQL B
    participant KMS_B as KMS Region B (Follower)

    Note over Alice,KMS_A: Leader Region Ceremony Activation
    Alice->>KMS_A: POST /access/crypto_officer/ceremony/activate (Shares)
    Note over KMS_A: Validate shares & reconstruct master key
    Note over KMS_A: AES-256-GCM seal record using local CeremonyKeys
    KMS_A->>DB_A: INSERT INTO crypto_officer_activations (user_id, sealed_record)
    KMS_A-->>Alice: 200 OK (Alice is active CO in Region A)

    DB_A-->>DB_B: Replicate crypto_officer_activations row (Spock)

    Note over Alice,KMS_B: Role Evaluation on Follower Region
    Alice->>KMS_B: GET /kmip/2_1 (Locate / Export / CO-gated operation)
    KMS_B->>DB_B: SELECT sealed_record FROM crypto_officer_activations WHERE user_id = Alice
    DB_B-->>KMS_B: sealed_record
    Note over KMS_B: Unseal sealed_record using Region B CeremonyKeys

    alt ceremony_secret identical across regions
        Note over KMS_B: GCM tag verified successfully
        KMS_B-->>Alice: Authorized as Crypto Officer
    else ceremony_secret differs (Misconfiguration)
        Note over KMS_B: GCM tag verification fails -> Fails Secure (warn log)
        KMS_B-->>Alice: Treated as Operator (Not CO)
    end
```

## See also

- [Databases overview](./configuration.md)
- [Multi-region active-active PostgreSQL](./postgresql_multi_region.md)
- [Multi-region active-active deployment](./multi_region.md)
