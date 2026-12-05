# Data Flow Diagram — Eviden KMS

## Level 0 — System Context

```mermaid
flowchart LR
    classDef untrusted fill:#ffd6d6,stroke:#cc0000
    classDef semi fill:#fff3cd,stroke:#cc8800
    classDef trusted fill:#d4edda,stroke:#008800
    subgraph External["External trust boundary"]
        Browser["Browser"]:::untrusted
        IdP["OIDC provider"]:::semi
    end
    subgraph Server["KMS trust boundary"]
        Auth("OIDC callback and session"):::semi
        KMS("KMIP and authorization"):::trusted
    end
    Policy("OPA policy service"):::trusted
    Browser -.->|"login redirect"| IdP
    IdP -.->|"authorization code"| Browser
    Browser -.->|"callback and session cookie"| Auth
    Auth -.->|"token exchange and JWKS"| IdP
    Auth -->|"authenticated claims"| KMS
    KMS -.->|"policy input and decision"| Policy
    KMS -.->|"KMIP response"| Browser
```

## Level 1 — KMIP Request Flow

```mermaid
flowchart LR
    classDef untrusted fill:#ffd6d6,stroke:#cc0000
    classDef semi fill:#fff3cd,stroke:#cc8800
    classDef trusted fill:#d4edda,stroke:#008800
    subgraph ClientZone["Client boundary"]
        Client["Browser"]:::untrusted
    end
    subgraph ServerZone["KMS boundary"]
        Cookie("Cookie session store"):::semi
        Middleware("SessionAuth"):::semi
        Handler("KMIP handler"):::trusted
        Adapter("OPA input builder"):::trusted
    end
    Policy("Configured OPA policy"):::trusted
    Client -.->|"encrypted session cookie"| Cookie
    Cookie -->|"identity and claims"| Middleware
    Middleware -->|"request extension"| Handler
    Handler -->|"task-local context"| Adapter
    Adapter -.->|"identity, roles and domains"| Policy
    Policy -.->|"allow or deny"| Handler
    Handler -.->|"KMIP response or key material"| Client
```

## Notes

- The cookie store contains the state itself, not a server-side session identifier. Logout and expiry must therefore be evaluated independently of browser cookie handling.
- OPA is shown logically; actual network security and individual operation coverage were not fully reviewed.
