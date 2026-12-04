# Data Flow Diagram — Eviden KMS

## Level 0 — System Context

```mermaid
flowchart TB
    classDef external fill:#ffd6d6,stroke:#cc0000
    classDef trusted fill:#d4edda,stroke:#008800
    classDef store fill:#cce5ff,stroke:#0066cc
    classDef hardware fill:#e2ccff,stroke:#6600cc
    subgraph Outside["External"]
        Client["Client or browser"]:::external
        Cloud["Cloud provider"]:::external
    end
    subgraph KmsZone["KMS process"]
        Http("HTTP routes"):::trusted
        Core("KMIP operations"):::trusted
    end
    Auth["Auth Verifier"]:::external
    Policy["OPA service"]:::external
    Database[("Object database")]:::store
    Hsm{{"HSM"}}:::hardware
    Client -.->|"Requests"| Http
    Cloud -.->|"Provider requests"| Http
    Http -->|"Authenticated input"| Core
    Http -.->|"Session validation"| Auth
    Core -.->|"Policy input"| Policy
    Core -.->|"Objects and metadata"| Database
    Core -.->|"PKCS#11 operations"| Hsm
    style Outside stroke-dasharray: 5 5
    style KmsZone stroke-dasharray: 5 5
```

## Level 1 — KMIP Request Flow

```mermaid
flowchart TB
    classDef external fill:#ffd6d6,stroke:#cc0000
    classDef trusted fill:#d4edda,stroke:#008800
    classDef store fill:#cce5ff,stroke:#0066cc
    subgraph ClientZone["Client boundary"]
        Request["KMIP client"]:::external
    end
    subgraph ServerZone["Server boundary"]
        Route("HTTP and auth"):::trusted
        Handler("KMIP handler"):::trusted
        Permission("Permission check"):::trusted
        Operation("Key operation"):::trusted
    end
    Policy["OPA service"]:::external
    Store[("Object store")]:::store
    Request -.->|"Request and credentials"| Route
    Route -->|"Identity and TTLV"| Handler
    Handler -->|"Operation"| Permission
    Permission -.->|"Policy query"| Policy
    Permission -->|"Allowed operation"| Operation
    Operation -.->|"Key material"| Store
    Operation -.->|"Response"| Request
    style ClientZone stroke-dasharray: 5 5
    style ServerZone stroke-dasharray: 5 5
```

## Notes

- Connections are logical, not guarantees of TLS, mutual authentication, or access-control coverage.
- OPA is optional, and not every operation necessarily follows the illustrated permission path. See `crate/server/src/core/retrieve_object_utils.rs` and `crate/server/src/core/opa/context.rs`.
- The prior [DFD](../threat-model-20261114-173721/1-dfd.md) provides the broader baseline; it has not been fully revalidated.
