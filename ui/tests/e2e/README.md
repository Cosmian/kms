# E2E Playwright Tests

End-to-end tests validating the UI → WASM → KMIP → KMS pipeline.

## FIPS mode

Run `mise run test:ui --variant fips` to execute the suite
against a FIPS-mode KMS server. Seven spec files are automatically skipped in
FIPS mode because they exercise algorithms that are not NIST-approved:

| Skipped spec             | Reason                                                                                               |
| ------------------------ | ---------------------------------------------------------------------------------------------------- |
| `covercrypt-flow`        | Covercrypt is a non-FIPS algorithm                                                                   |
| `fpe`                    | FPE-FF1 is a non-FIPS algorithm                                                                      |
| `tokenize`               | Anonymization endpoints are non-FIPS only                                                            |
| `pgp-key-flow`           | OpenPGP is not available in FIPS mode                                                                |
| `non-fips-algorithms`    | Camellia, ARIA, SM4 and Brainpool are non-FIPS only                                                  |
| `pqc-hss-lms-verify`     | HSS/LMS verification is non-FIPS only (no LMS in the OpenSSL FIPS provider 3.5.9)                    |
| `pqc-hss-lms-hsm-create` | HSS/LMS key creation on an HSM is non-FIPS only (its FIPS test checks that `hss-lms` is not offered) |

In addition, specific individual tests inside otherwise-FIPS-compatible spec files
are skipped because the underlying algorithm is not FIPS 140-3 approved:

| Spec                        | Test                                                                                                                                                   | Reason                                                 |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------ |
| `ec-encrypt-sign`           | ECIES encrypt then decrypt preserves plaintext                                                                                                         | ECIES KDF is not FIPS-approved                         |
| `ec-encrypt-sign`           | encrypt with wrong public key then decrypt fails                                                                                                       | ECIES KDF is not FIPS-approved                         |
| `rsa-export-options`        | wrap sym key with RSA PKCS v1.5                                                                                                                        | RSA PKCS1v15 encryption is not FIPS-approved           |
| `pqc-encaps-sign`           | Configurable Hybrid KEM key creation                                                                                                                   | ConfigurableKEM is a non-FIPS software KEM             |
| `symmetric-encrypt-decrypt` | AES-CTR, AES-CFB, AES-OFB, AES-CCM round trips; AES-CCM caller nonce; non-hex or odd-length nonce refused; CTR/CCM form fields; AES-CCM mismatched key | NIST SP 800-38A/38C modes are non-FIPS only in the KMS |
| `derive-key-flow`           | NIST SP 800-108 double pipeline mode                                                                                                                   | NIST800-108-DPI is not a FIPS service                  |
| `derive-key-flow`           | ENCRYPT in ECB mode / not whole AES blocks                                                                                                             | ENCRYPT derivation is non-FIPS only                    |
| `derive-key-flow`           | AWS Signature V4 signing key                                                                                                                           | AWS Signature V4 derivation is non-FIPS only           |
| `unified-surfaces`          | keeps required HSS/LMS fields outside the collapsed section on PQC create; FPE-FF1 dynamic alphabet round-trip and odd-length tweak rejection          | HSS/LMS and FPE-FF1 are non-FIPS algorithms            |

`symmetric-encrypt-decrypt` also has one test that runs only in FIPS mode: it checks that neither form offers
AES-CTR, AES-CFB, AES-OFB or AES-CCM.

These skips are controlled by the `PLAYWRIGHT_FIPS_MODE=true` environment variable,
which `test_ui.sh` injects automatically when run with `--variant fips`.

All remaining specs and tests (RSA, EC/P-256 sign/verify, certificates, MAC, locate,
attributes, access-rights, cloud integrations, …) run unchanged in FIPS mode.

### fips-menu

Runs against any server variant: it overrides the `fips_mode` field of `/server-info`.

```mermaid
graph LR
    A[Force fips_mode=true] --> B[Sidebar hides PGP, FPE, Anonymize, Covercrypt]
    A --> E[PQC menu and pages stay reachable]
    A --> C[Non-FIPS URLs redirect to /ui/locate]
    A --> D[MAC menu and pages stay reachable]
```

### quick-jump

Covers the Ctrl+K quick jump dialog and the responsive header. The FIPS tests override the `fips_mode`
field of `/server-info`, so they run against any server variant.

```mermaid
graph LR
    A[Ctrl+K or header button] --> B[Dialog opens, search field focused within 250 ms]
    B --> C[Type a tool, algorithm alias or CSR]
    C --> K[Typed text highlighted in the results]
    C --> D[Enter or click opens the page]
    B --> E[Escape or Ctrl+K closes without navigating]
    C --> F[No match shows the empty state]
    G[fips_mode=true] --> H[Non-FIPS pages are not offered]
    I[Viewport width] --> J[Compact KMS title, full name on very wide screens, icon-only search on small windows]
```

### masthead

Covers the PatternFly-style masthead (brand link to `/ui/locate`, Download CLI icon, Preferences popover for theme, language, sidebar modules and Legacy UI toggle, Help dropdown with Docs/API Docs/New features tour, User menu with permissions checklist, narrow kebab overflow), the optional 5-step guided tour (including the grouped sidebar and with/without configured HSMs), the footer HSM status link (`/ui/hsm-status`), header layout checks across six laptop viewports (`1280x720` to `2560x1440`), and a white-label brand with a long name and a wide logo at `1024` and `768` px, also with a small (`12 px`) browser font.

```mermaid
graph LR
    A[Brand logo] --> B[Navigates to /ui/locate]
    C[Preferences popover] --> D[Theme, language, modules]
    E[Help menu] --> F[Docs, Swagger and tour]
    G[User menu] --> H[Identity and permissions]
    I[HSM in server-info] --> J[Footer HSM opens status]
    K[6 laptop viewports] --> L[No overlap or overflow]
```

### semantic-navigation

Covers the 5-group semantic OOUX sidebar (`Objects`, `Crypto`, `Integrations`, `Governance`, `Operations`) and group translations across all 4 locales, optional module customization in `Preferences` (including empty-group auto-hide, direct module opening, and `Reset defaults`), the `"Go back to legacy UI"` / `"Switch to new UI"` route and submenu bridge, `Ctrl+K` Quick Jump reachability for `/ui/archive` and `/ui/sym/keys/split`, and WCAG 1.4.10 reflow at `320 CSS px` (`400%` zoom).

```mermaid
flowchart TB
    A["5 semantic groups<br/>Objects to Operations"] --> B["Customize sidebar<br/>in Preferences"]
    B --> C["Empty group auto-hides<br/>and Reset restores"]
    A --> D["Go back to legacy UI<br/>opens matching submenu"]
    A --> E["320 CSS px reflow<br/>no page overflow"]
```

### unified-surfaces

Covers progressive KMIP attribute disclosure on Create forms, the unified `/ui/create-import` surface (Symmetric, EC, PQC, FPE, plus fail-closed FIPS gating), and the verb-first `/ui/crypto-studio` surface (Symmetric Encrypt/Decrypt, ML-KEM Encapsulate/Decapsulate kept distinct from Encrypt/Decrypt, EC Sign/Verify with tamper detection, keyless SHA-256 Hash, and FPE dynamic alphabet/tweak validation).

```mermaid
graph LR
    A[Create / Import] --> B[Create AES, EC, ML-KEM or FPE key]
    B --> C[Crypto Studio verb selection]
    C --> D[Encrypt / Decrypt round-trip]
    C --> E[Encapsulate / Decapsulate KEM]
    C --> F[Sign / Verify + tamper check]
    C --> G[Keyless SHA-256 hash]
```

## SSH and password utilities

### ssh-password-flow

Covers Web UI password generation (32-character alphanumeric value) and client-side role name validation. The SSH CA creation, signing-role creation and in-browser key generation followed by certificate signing need a server where the browser identity is a Crypto Officer; the test skips them on any other server, including the one `test_ui.sh` starts.

## Symmetric Keys

### sym-key-flow

```mermaid
graph LR
    A[Create AES key] --> B[Export PKCS8/Raw/JWK]
    B --> C[Import key]
    C --> D[Revoke]
    D --> E[Destroy]
```

Also exports a key wrapped by a second key, then imports it with "Unwrap before import": the Unwrapping key ID field appears only when the box is checked, and the import succeeds.

Also covers Activate of a Pre-Active key, from the Activate page and from the Locate results table.

Also creates a key with a future Activation Date picked in the create form (it is stored Pre-Active, so Activate then succeeds).

Also covers Disable then Enable of a key (reversible kill-switch).

### symmetric-encrypt-decrypt

```mermaid
graph LR
    A[Create AES-256 key] --> B[Encrypt plaintext]
    B --> C[Decrypt ciphertext]
    C --> D{Compare}
    D -->|Match| E[Pass]
```

Covers AES-GCM 128/256, nonce sizes, and authenticated data. In non-FIPS mode, also round-trips AES-CTR,
AES-CFB, AES-OFB and AES-CCM (NIST SP 800-38A/38C), checks that CTR hides the nonce and AAD fields while
CCM shows them, that an AES-CCM file encrypted with a caller nonce starts with that nonce and decrypts, that the
form refuses a non-hex or odd-length nonce without sending anything, and that
an AES-CCM file does not decrypt with another key. In FIPS mode, checks that
neither form offers these four modes.

### non-fips-algorithms

_Skipped in FIPS mode (`PLAYWRIGHT_FIPS_MODE=true`)._

```mermaid
graph LR
    A[Create Camellia key] --> B[SM4 bits fixed to 128]
    B --> C[Create ARIA key] --> D[ARIA-GCM encrypt] --> E[Decrypt and compare]
    E --> F[Create Brainpool P-256r1 key pair]
```

## RSA Keys

### rsa-key-flow

```mermaid
graph LR
    A[Create RSA 2048] --> B[Export PKCS1/PKCS8/JWK]
    B --> C[Revoke]
    C --> D[Destroy]
```

### rsa-encrypt-sign

```mermaid
graph LR
    A[Create RSA 2048] --> B[Encrypt with pubKey]
    B --> C[Decrypt with privKey]
    C --> D{Compare}
    A --> E[Sign with privKey]
    E --> F[Verify with pubKey]
    F --> G{Valid?}
```

Covers OAEP-SHA256, CKM-RSA-PKCS, PKCS1v15-SHA256.

### rsa-import-options

```mermaid
graph LR
    A[Import PEM] --> B[Import PKCS8-DER]
    B --> C[Import JWK]
    C --> D[Verify usages & tags]
```

### rsa-export-options

```mermaid
graph LR
    A[Create RSA pair] --> B[Export PKCS1/PKCS8/JWK]
    B --> C[Export wrapped RFC5649/SHA1/SHA256]
    C --> D[Verify formats]
    D --> E[Revoked key: export without box]
    E --> F[Destroyed key: refused without Allow destroyed objects, exported with it]
```

## Elliptic Curve Keys

### ec-key-flow

```mermaid
graph LR
    A[Create P-256 pair] --> B[Export PKCS8/SEC1/JWK]
    B --> C[Revoke]
    C --> D[Destroy]
```

### ec-encrypt-sign

```mermaid
graph LR
    A[Create P-256 pair] --> B[Encrypt with pubKey]
    B --> C[Decrypt with privKey]
    C --> D{Compare}
    A --> E[Sign ECDSA-SHA256]
    E --> F[Verify with pubKey]
    F --> G{Valid?}
```

Covers ECIES encryption and ECDSA signing on NIST P-256.

## Key Rotation Policy

### rotation-policy

Covers set-rotation-policy, get-rotation-policy and rekey for all four key types:
symmetric (AES), RSA, EC (P-256), and PQC (ML-DSA-44).

```mermaid
graph LR
    subgraph Symmetric
        A1[Create AES key] --> A2[Set rotation policy\ninterval=86400, name=sym-keyset]
        A2 --> A3[Get rotation policy\nassert card + interval value]
        A1 --> A4[Re-key → new UID ≠ old]
    end
    subgraph RSA
        B1[Create RSA pair] --> B2[Set rotation policy\ninterval=604800]
        B2 --> B3[Get rotation policy]
        B1 --> B4[Re-key → new priv + pub UIDs]
    end
    subgraph EC
        C1[Create EC P-256 pair] --> C2[Set rotation policy\ninterval=2592000]
        C2 --> C3[Get rotation policy]
        C1 --> C4[Re-key → new priv + pub UIDs]
    end
    subgraph "PQC"
        D1[Create ML-DSA-44 pair] --> D2[Set rotation policy]
        D2 --> D3[Get rotation policy]
        D1 --> D4[Re-key → new priv + pub UIDs]
    end
```

Tests:

- **set rotation policy** — configure interval, optional offset and keyset name; assert "Rotation policy set successfully"
- **get rotation policy (with policy)** — assert details card is visible and contains the configured interval
- **get rotation policy (no policy)** — assert "No rotation policy configured" message for a fresh key (symmetric only)
- **re-key** — rotate key material and verify the returned UID is a valid UUID different from the original (keypair variants assert both private and public UIDs)

### keyset-addressing

Covers all 4 keyset addressing syntax forms (`name`, `name@latest`, `name@first`/`name@0`, `name@N`)
in symmetric encrypt/decrypt operations.

```mermaid
graph LR
    A[Create AES key] --> B[Set rotation name]
    B --> C[ReKey 0-2 times]
    C --> D["Encrypt with keyset syntax<br>bare / @latest / @first / @0 / @N"]
    D --> E[Decrypt with UUID to prove key selection]
    E --> F{Roundtrip match}
    F -->|Match| G[Pass]
```

Tests (8):

- **bare keyset name** — encrypt with bare name resolves to latest key
- **name@latest** — explicit `@latest` resolves to latest key
- **name@first** — after rekey, `@first` resolves to gen-0
- **name@0** — alias for `@first`
- **name@1** — after double rekey, `@1` resolves to gen-1
- **bare name decrypt** — try-each chain walk after rotation
- **name@99** — nonexistent generation returns error
- **generation after rekey** — get-rotation-policy shows incremented generation

## Certificates

### certificates-flow

```mermaid
graph LR
    A[Navigate Certify] --> B[Navigate Validate]
    B --> C[Navigate Import]
    C --> D[Navigate Export]
    D --> E[Navigate Revoke]
    E --> F[Navigate Destroy]
    F --> G[Navigate Expiry]
```

### certificate-expiry

```mermaid
graph LR
    A[Expiry page] --> B[Window 3650 days]
    B --> C[Search]
    C --> D[Result table + total, no error]
```

Needs no events configuration: the page lists the certificates the caller can see
(`GET /certificates`).

### cert-lifecycle

```mermaid
graph LR
    A[Create RSA pair] --> B[Certify pubKey]
    B --> C[Validate certificate]
    C --> D[Encrypt with cert]
    D --> E[Decrypt with privKey]
    E --> F{Compare}
```

### certificates-certify

Full coverage of all four certification methods and all supported algorithms:

```mermaid
graph LR
    subgraph "Method 4 — Generate New Keypair"
        A1[RSA-2048 / RSA-4096] --> SS1[Self-signed cert]
        A2[P-256 / P-384 / P-521 / Ed25519] --> SS2[Self-signed cert]
        A3[ML-DSA-44/65/87] --> SS3[Self-signed cert]
        A4[SLH-DSA-SHA2-128s/f 192s 256s SHAKE-128s/256s] --> SS4[Self-signed cert]
        A5[ML-KEM-512] --> ERR[Server rejects KEM self-sign]
    end
    subgraph "Method 2 — Certify existing public key"
        B1[Create EC P-256 pair] --> B2[Certify pubKey]
        B3[Create ML-DSA-44 pair] --> B4[Certify pubKey]
    end
    subgraph "Method 3 — Re-certify"
        C1[Create P-256 self-signed] --> C2[Re-certify → new cert ID]
    end
    subgraph "CA-issued"
        D1[Create ML-DSA-44 CA] --> D2[Issue ML-KEM-512 leaf]
        D1 --> D3[Issue ML-KEM-768 leaf]
        D1 --> D4[Issue ML-KEM-1024 leaf]
        D1 --> D5[Issue RSA-4096 leaf cross-algo]
    end
    subgraph "Optional cert ID"
        E1[Provide custom UUID] --> E2[Returned ID matches]
    end
```

### certificates-cms

CMS (RFC 5652) round trips through Certificates > CMS:

```mermaid
graph LR
    A[Create RSA pair] --> B[Certify pubKey]
    B --> C[Sign SHA-512 attached]
    C --> D[Verify against cert]
    B --> E[Sign detached]
    E --> F[Verify with content]
    E --> G[Other content: not valid]
    B --> H[Envelope AES-128-CBC]
    H --> I[Open with privKey]
    H --> J[Open with another key: error]
```

### certificates-csr

```mermaid
graph LR
    A[Open Generate CSR page] --> B[Submit empty form]
    B --> C[Private key ID required error]
    B --> D[Subject DN required error]
```

## Locate & Filters

### archive-recover-flow

```mermaid
graph LR
    A[Create tagged sym key] --> B[Archive at /ui/archive]
    B --> C[Locate: State Active + Archived tag]
    C --> D[Archive again: Object_Archived]
    D --> E[Recover at /ui/recover]
    E --> F[Locate: no Archived tag]
```

Archive only sets the Archive Date, so the key keeps its State and stays on-line. Also covers Archive by tags,
Recover of a key that is not archived (no-op), an unknown object id (server error shown), an empty form (missing
identifier) and the Locate State filter offering only the six KMIP states (no `Archived`).

### locate-flow

```mermaid
graph LR
    A[Navigate Locate] --> B[Search]
    B --> C[View results table]
    C --> D[Load more: next batch of 1000]
```

"Load more" mocks the Locate responses (a full batch of 1000 identifiers without `LocatedItems`, then a short
batch) and checks the appended count, the skip of an identifier already listed, and that a short batch or a real
search with few matches offers no "Load more".

### locate-workspace

```mermaid
graph LR
    A[Locate results] --> B[Click row: Master-Detail Splitter]
    B --> C[Crypto tab: RSA Encrypt -> counterpart Decrypt]
    B --> D[Rotation tab: inline policy update]
    B --> E[Lifecycle tab: Archive <-> Recover + Revoke + Destroy]
    A --> F[Right-click menu + 3-column left pin + < 1024 px Drawer]
```

Covers the OOUX Master-Detail `Locate` workspace: closed-by-default `Splitter` (`>= 1024 px`) with `Escape` and
header-button close, `< 1024 px` `Drawer` fallback, in-place `Crypto` tab round-trip across linked RSA key pairs,
inline rotation policy updates, single contextual `Archive` ↔ `Recover` toggle updating the `Archived` badge live,
shared right-click context menu, and left-pinned column customization (`localStorage` persistence + reset).

### locate-filters

```mermaid
graph LR
    A[Create sym key + RSA pair + EC pair] --> B[Filter by ObjectType]
    B --> C[Filter by algorithm]
    C --> D[Filter by cryptographic length]
    D --> E[Filter by key format type]
    E --> F[Filter by linked object ID]
    F --> G[Combined filters]
    G --> H[Verify table rendering]
```

Covers seven groups of locate filters:

- **Basic**: filter by ObjectType (SymmetricKey), by State (Active), by tag
- **Algorithm**: locate by AES, RSA, or EC (EC keys are stored as EC by `build_algorithm`)
- **Cryptographic length**: locate by exact bit-length (256, 2048)
- **Key format type**: locate by Raw, PKCS8, etc.
- **Linked object IDs**: locate by private→public key link
- **Attributes and date ranges**: locate by an `InitialDate` range, by a custom attribute nobody carries, and the errors shown for an unknown custom attribute type and a malformed range
- **Combined**: ObjectType + algorithm + length simultaneously
- **Table rendering**: columns (UID, Type, Key Format Type, State, Algorithm, Length) render correctly; UID links navigate to detail pages

### locate-attributes

```mermaid
graph LR
    A[Pre-created HSM keys] --> B[Locate SymmetricKey]
    B --> C{Type = SymmetricKey?}
    C -->|Yes| D[Pass]
    B --> E{Key Format Type = Raw?}
    E -->|Yes| F[Pass]
    G[Create software keys] --> H[Locate each type]
    H --> I{No N/A in Type column?}
    I -->|Yes| J[Pass]
```

Validates that the Locate results table displays correct attribute values for both
HSM and software keys. Specifically:

- HSM keys show `SymmetricKey` type (not `N/A`)
- HSM keys show `Raw` key format type (not `N/A`)
- Software symmetric keys show correct type and format
- RSA private keys show `PrivateKey` type and `PKCS1`/`PKCS8` format
- EC private keys show `PrivateKey` type (format is not `N/A`)
- All located objects have a valid Type value (no `N/A`)

The HSM tests require `PLAYWRIGHT_HSM_KEY_COUNT > 0` (set by `test_ui.sh`).

### locate-hsm

```mermaid
graph LR
    A[Create HSM AES key] --> B[Create software AES key]
    B --> C[Locate by ObjectType]
    C --> D{Both appear?}
    D -->|Yes| E[Pass]
    D -->|No| F[Fail]
    G[3 slots × 3 prefixes] --> H[Locate all]
    H --> I{All 3 found?}
    I -->|Yes| J[Pass]
    K[mTLS user cert] --> L[Locate HSM keys]
    L --> M{0 HSM keys visible?}
    M -->|Yes| N[Pass]
```

Validates that HSM keys (created with the `hsm::` prefix) appear alongside
software keys in Locate results. HSM keys always show `Active` state and no
`Unknown` state is present. The `PLAYWRIGHT_HSM_KEY_COUNT` HSM keys
pre-created by `test_ui.sh` are discovered through table pagination.
The inner `Locate – HSM keys (real SoftHSM2)` suite is skipped automatically
when `PLAYWRIGHT_HSM_KEY_COUNT` is 0 (SoftHSM2 not available).

Additional test groups:

- **Multi-HSM prefix routing**: verifies that pre-created keys from all three
  SoftHSM2 slots appear in Locate results using the three prefix styles:
  `hsm::<slot>::`, `hsm::softhsm2::<slot>::`, and `hsm::softhsm2_1::<slot>::`.
  Skipped when `PLAYWRIGHT_HSM_SLOT_ID_1/2/3` are unset.
- **HSM access control (mTLS)**: connects as a non-admin user (via the user
  mTLS certificate) and asserts that no HSM keys (`hsm::` prefix) are visible —
  only the HSM admin (owner cert) can see them.

### hsm-multi-keys

```mermaid
graph LR
    A[Slot 1: hsm::slot1::name] --> B[Create key]
    B --> C[Destroy key]
    D[Slot 2: hsm::softhsm2::slot2::name] --> E[Create key]
    E --> F[Destroy key]
    G[Slot 3: hsm::softhsm2_1::slot3::name] --> H[Create key]
    H --> I[Destroy key]
    J[All 3 slots] --> K[Create 3 keys]
    K --> L[Destroy 3 keys]
```

Tests end-to-end key creation and destruction for three independent SoftHSM2
instances using both the legacy UID prefix (`hsm::<slot>::<name>`) and the new
model-qualified prefixes (`hsm::softhsm2::<slot>::<name>` and
`hsm::softhsm2_1::<slot>::<name>`). Slot IDs are passed via
`PLAYWRIGHT_HSM_SLOT_ID_1/2/3` environment variables set by `test_ui.sh`.
The suite is skipped automatically when any of the three slot IDs is unset.

### mac-flow

```mermaid
graph LR
    A[Create HMAC key] --> B[Compute MAC]
    B --> C[Verify MAC]
    C --> D{Result}
    D -->|Correct MAC| E[valid]
    D -->|Wrong MAC| F[invalid]
```

Covers HMAC-SHA256 and HMAC-SHA1 (issue #786) and AES-CMAC (issue #1367). Tests include:

- Navigation smoke tests for the compute and verify pages
- HMAC-SHA256 compute returning `MAC (hex): <hex>`
- HMAC-SHA1 compute
- AES-CMAC compute (MAC type selector `AES-CMAC`) returning a 16-byte hex MAC
- Error when key ID is missing
- Compute → verify roundtrip returning `valid` (SHA256 and SHA1)
- Wrong MAC → `invalid`

## OpenPGP (non-FIPS only)

`pgp-key-flow.spec.ts` verifies armored and binary GnuPG secret/public key imports and exports through
the Web UI. `mise test:pkcs11:gnupg` exercises CKMS import/export interoperability with GnuPG-generated
armored and binary transferable keys.

## FPE — Format-Preserving Encryption (non-FIPS only)

_Skipped in FIPS mode (`PLAYWRIGHT_FIPS_MODE=true`). FPE is feature-gated by `non-fips`._

### fpe

```mermaid
graph LR
    A[Navigate all 7 FPE pages] --> B[Create FPE key → UUID]
    B --> C[Encrypt "1234567890123456" with numeric alphabet]
    C --> D[Decrypt ciphertext]
    D --> E{Compare}
    E -->|Match| F[Pass]
```

Covers the full FPE-FF1 lifecycle via KMIP:

- Navigation smoke test for all 7 pages (keys/create, keys/export, keys/import, keys/revoke, keys/destroy, encrypt, decrypt)
- Create FPE key returns a valid UUID
- Encrypt → decrypt roundtrip: numeric text preserves length, ciphertext differs, decryption recovers original

## Anonymize (non-FIPS only)

_Skipped in FIPS mode (`PLAYWRIGHT_FIPS_MODE=true`). All eight `/tokenize/*` endpoints are feature-gated by `non-fips`._

### tokenize

```mermaid
graph LR
    A[Navigate each page] --> B{Submit known input}
    B --> C[Hash: SHA2/SHA3 known digest]
    B --> D[Noise: finite result]
    B --> E[Word Mask: XXXX replacement]
    B --> F[Word Tokenize: hex tokens]
    B --> G[Pattern Mask: regex replace]
    B --> H[Aggregate Number: 1234→1200]
    B --> I[Aggregate Date: truncate to Hour]
    B --> J[Scale Number: finite result]
```

Covers all 8 anonymization methods via plain REST (`POST /tokenize/{method}`; no KMIP/WASM). Tests include:

- Navigation smoke test for each of the 8 pages
- SHA2 hash: `"test sha2"` → known base64 digest (sourced from Rust unit test `test_hash_sha2`)
- SHA3 hash: `"test sha3"` → known base64 digest (sourced from Rust unit test `test_hash_sha3`)
- Gaussian noise on a float returns a finite number
- Uniform noise: switching distribution shows min/max bound fields, hides mean/std_dev
- Word mask: `"confidential"` and `"secret"` replaced by `XXXX`
- Word tokenize: sensitive word replaced by consistent hex token
- Pattern mask: email-like pattern replaced by `[EMAIL]`
- Aggregate number: `1234` with `power_of_ten=2` → `"1200"` (sourced from Rust unit test `test_int_aggregation`)
- Aggregate date: `"2023-04-07T12:34:56+02:00"` truncated to Hour → contains `"2023-04-07T12:00:00"` (sourced from `test_time_aggregation`)
- Scale number: z-score + scale returns a finite number

## CoverCrypt

_Skipped in FIPS mode._

### covercrypt-flow

```mermaid
graph LR
    A[Create master pair] --> B[Create user decryption key]
    B --> C[Export keys]
    C --> D[Revoke]
    D --> E[Destroy]
```

## Post-Quantum Cryptography (PQC)

_Runs in FIPS mode; only the ConfigurableKEM test of `pqc-encaps-sign` is skipped (table above)._

### pqc-key-flow

```mermaid
graph LR
    A[Create ML-KEM-512 pair] --> B[Create ML-DSA-65 pair]
    B --> C[Export private key JSON-TTLV]
    C --> D[Revoke ML-KEM-768 key]
    D --> E[Destroy]
    A --> F[Navigate import/encrypt/decrypt/encap/decap/sign/verify pages]
```

Covers ML-KEM-512, ML-KEM-768 and ML-DSA-65 key-pair creation, export, revoke,
destroy, and navigation to all PQC operation pages.

### pqc-encrypt

```mermaid
graph LR
    A[Create ML-KEM-768 or X25519MLKEM768 pair] --> B[PQC Encrypt file]
    B --> C[PQC Decrypt .enc]
    C --> D{Plaintext matches?}
    B --> E[Decrypt with another private key]
    E --> F[Error]
```

Covers the KEM-DEM pages, the Web UI side of `ckms pqc encrypt` / `ckms pqc decrypt`:

- ML-KEM-768 and X25519MLKEM768 encrypt → decrypt roundtrip (downloaded `.enc` starts with format version `0x01`)
- Decrypt with another key pair's private key → `wrong private key or altered data`
- Encrypt without key ID → `Missing key identifier`
- Decrypt of a file that is not a KEM-DEM file → error

Byte compatibility with `ckms` is pinned by the shared vectors of `tests/unit/kem-dem.test.ts`.

### pqc-encaps-sign

```mermaid
graph LR
    A[Create ML-KEM-512 pair] --> B[Encapsulate]
    B --> C[Decapsulate]
    C --> D{Shared secrets match?}
    D -->|Yes| E[Pass]

    F[Create ML-DSA pair] --> G[Sign]
    G --> H[Verify]
    H --> I{Valid / Invalid}
```

Covers:

- ML-KEM-512 encapsulate → decapsulate roundtrip
- Encapsulate without key ID → error
- ML-DSA-44/65/87 sign → verify (correct key → `Valid`; wrong key → `invalid`; tampered data → `invalid`)
- Hybrid KEM X25519MLKEM768 encapsulate → decapsulate
- SLH-DSA-SHA2-128s sign → verify (signatures > 1 000 bytes)
- Configurable hybrid KEMs (ML-KEM-512-P256, ML-KEM-768-P256, ML-KEM-512-Curve25519, ML-KEM-768-Curve25519) key creation with mocked `branding.json`

### pqc-hss-lms-verify

```mermaid
graph LR
    A[Import RFC 8554 TC1<br/>public key<br/>format hss-lms-pub] --> B[Verify TC1 signature]
    B --> C{Valid}
    A --> D[Verify tampered signature]
    D --> E{Invalid}
    F[Import a non-HSS file] --> G[Error]
```

Covers HSS/LMS (NIST SP 800-208) verification with the RFC 8554 Appendix F Test Case 1 fixtures
(`fixtures/hss-lms-rfc8554-tc1.{pub,msg,sig}`): import in the `hss-lms-pub` format, `Valid` for the RFC
signature, `Invalid` for a signature with one flipped bit, and refusal of a file that is not an HSS
public key. On Windows the Valid and Invalid tests are skipped: the vcpkg OpenSSL of Windows builds has
no LMS, so the server refuses the import.

### pqc-hss-lms-hsm-create

```mermaid
graph LR
    A[Select HSS/LMS HSM only] --> B[HSM key id + parameter set fields]
    B --> C[Software key id] --> D{Feature_Not_Supported}
    B --> E[Invalid parameter set] --> F{Parser error}
    B --> G[Empty key id] --> H{Form validation}
```

Covers the `hss-lms` option of the PQC key creation form (non-FIPS): the E2E server has no HSM with
`CKM_HSS`, so a software key id is refused by the server, an invalid `hss-parameters` value shows the
WASM parser error, and an empty HSM key id is blocked by the form. In FIPS mode it checks that the
option is not offered.

## Cloud Integrations

### google-cmek-wrap-flow

```mermaid
graph LR
    A[Create AES key] --> B[Import RSA wrapping key]
    B --> C[Export wrapped key]
    C --> D[Verify 552 bytes]
```

### google-cse-flow

```mermaid
graph LR
    A[Navigate CSE page] --> B[Verify info displayed]
```

### azure-flow

```mermaid
graph LR
    A[Create RSA 2048] --> B[Navigate BYOK export]
    B --> C[Verify wrapping options]
```

### aws-flow

Navigation / smoke tests for AWS BYOK pages. Functional tests require external
AWS KEK files and are therefore kept as navigation-only checks.

```mermaid
graph LR
    A[Navigate AWS import-kek] --> B[Verify page renders]
    C[Navigate AWS export-key-material] --> D[Verify page renders]
```

## Derive Key

### derive-key-flow

```mermaid
graph LR
    A[Create AES-256 key with DeriveKey mask] --> B[Navigate /derive-key]
    B --> C[PBKDF2 derive → check UUID in response]
    A --> D[PBKDF2 with custom output key ID]
    A --> E[HKDF derive → check UUID in response]
    F[Create two X25519 key pairs] --> B
    B --> G[X25519 ECDH derive → check UUID in response]
    F --> H[X25519 ECDH with custom output key ID]
    A --> I[NIST800-108-C CMAC / -F HMAC derive from derivation data]
    A --> J[non-FIPS: NIST800-108-DPI, ENCRYPT ECB, AWS-SIGV4 derive]
    B --> K[missing derivation data / partial AES block → form error]
```

Most tests create the base key directly via the KMIP API (with `CryptographicUsageMask:
DeriveKey = 0x200`). All three symmetric derivation paths (basic PBKDF2, PBKDF2 with
custom output ID, and HKDF) are exercised, plus the asymmetric X25519 ECDH
key-agreement path (non-FIPS only): two X25519 key pairs are created via the
EC key create page, then the local private key ID and the peer's public key
ID are used to derive a shared secret (persisted as a Secret Data object).

The NIST SP 800-108 (counter) tests check that the form shows the counter, label
and wrapping key fields and no salt, that a database master key is refused by the
server with "only supported for HSM base keys" (no HSM in the UI CI), and that a
label over 64 bytes is refused by the form.

The software derivation tests derive from a database AES key and the hex
derivation data: NIST SP 800-108 counter mode with CMAC-AES (the form shows no
counter, label, wrapping key or salt) and feedback mode with HMAC-SHA-256 and a
32-byte IV, and outside FIPS mode double pipeline, ENCRYPT in ECB mode and AWS
Signature V4 (`20120215/us-east-1/iam` in hex). The form refuses a missing
derivation data and ENCRYPT data that is not whole 16-byte blocks; in FIPS mode
the double pipeline, ENCRYPT and AWS Signature V4 radios are disabled. One more test creates a key from the
UI with only the Derive Key usage and derives from it, which proves the usage
selected in the create form reaches the server.

## Other Flows

`ui-config-menu.spec.ts` checks that optional menu items and direct links follow the KMS feature flags. It also covers the CSR HSM control and the Vite dev fallback when `/ui/config` is unavailable.

### opaque-flow

```mermaid
graph LR
    A[Create opaque object] --> B[Export]
    B --> C[Import]
    C --> D[Revoke]
    D --> E[Destroy]
```

### secret-data-flow

```mermaid
graph LR
    A[Create secret data] --> B[Export]
    B --> C[Import]
    C --> D[Revoke]
    D --> E[Destroy]
```

### kv-secrets-flow

Requires `[kv] kv_enabled = true`; `test_ui.sh` and `test_ui.ps1` enable it.

```mermaid
graph LR
    A[Put secret] --> B[Get<br/>reveal values]
    B --> C[List<br/>folders]
    C --> D[Soft delete]
    D --> E[Destroy]
```

### access-rights-flow

```mermaid
graph LR
    A[Create key] --> B[Grant access]
    B --> C[List access rights]
    C --> D[Revoke access]
```

### role-management

```mermaid
graph LR
    A[Navigate to crypto officer role page] --> B[Status loads without error]
    B --> C[Not-configured card in dev mode]
    C --> D[Disable button absent when no ceremony]
```

Covers the CryptoOfficer role-status page (`/ui/access-rights/crypto-officer`).
Tests run against the dev-mode server (no RBAC configured), so the role
reports "not configured" and no Disable button is rendered.

### key-ceremony-flow

```mermaid
graph LR
    A[CO status page loads] --> B[Status card visible]
    B --> C[Disable button absent — not active]
    C --> D[Refresh re-fetches status]
    D --> E[Split Key page renders form]
    E --> F[Create + split key — share UIDs returned]
    F --> G[Join Split Key page renders inputs]
    G --> H[Add / remove share inputs]
    H --> I[Submit single fake share — server responds]
```

Covers the full UI surface of the split-key ceremony:

- `GET /access/crypto_officer/status` → CO status page
- `POST /kmip/2_1` CreateSplitKey → Split Key page
- `POST /kmip/2_1` JoinSplitKey → Join Split Key page

Non-FIPS tests are skipped when `PLAYWRIGHT_FIPS_MODE=true`.

### co-role-split-key

```mermaid
graph LR
    A[CO Role page — ceremony server] --> B[Status card: 3 CO candidates]
    B --> C[Create & Split Key card visible]
    C --> D[Key ID input + preview shows keyId#1,#2,#3]
    D --> E[Click Create & Split Key]
    E --> F[3 share UIDs in result]
    F --> G[Activate Ceremony form auto-populated]
    F --> H[JoinSplitKey form auto-populated]
    I[JoinSplitKey card] --> J[share count = 3 from server]
    J --> K[3 share UID inputs + Locate buttons]
```

**Requires a ceremony-configured server** — tests are skipped unless
`PLAYWRIGHT_CEREMONY_SERVER=true`.

Run with:

```bash
pnpm -C ui build
cargo run -p cosmian_kms_server --features non-fips -- \
  -c test_configs/server/rbac/crypto_officers.toml &

cd ui
PLAYWRIGHT_BASE_URL=https://127.0.0.1:9998 \
PLAYWRIGHT_CEREMONY_SERVER=true \
  pnpm run test:e2e tests/e2e/co-role-split-key.spec.ts
```

Playwright authenticates as `owner.client@acme.com` (a CO candidate) via the
`clientCertificates` config in `playwright.config.ts`.

**Why "Failed to fetch" in a regular browser**: the server requires mTLS client
certificates. A browser without the certificate installed fails at the TLS handshake —
this is expected security behaviour. Playwright resolves it automatically.

### events-subscriptions

```mermaid
graph LR
    A[Events page — CO + events server] --> B[Subscribe: URL + revoked]
    B --> C[Signing secret shown once: 64 hex]
    C --> D[Subscription listed]
    D --> E[Delete + confirm → row gone]
    A --> F[Private URL 169.254.169.254]
    F --> G[Refused: private, loopback, link-local or internal]
```

**Requires a server with `[events] enabled = true` and the client certificate user as
Crypto Officer** — tests are skipped unless `PLAYWRIGHT_EVENTS_SERVER=true`.

Run with:

```bash
pnpm -C ui build:vite
cargo run -p cosmian_kms_server --features non-fips -- -c test_configs/server/rbac/events.toml &

cd ui
CI=true PLAYWRIGHT_BASE_URL=https://127.0.0.1:10005 PLAYWRIGHT_KMS_URL=https://127.0.0.1:10005 \
PLAYWRIGHT_EVENTS_SERVER=true \
  pnpm run test:e2e tests/e2e/events-subscriptions.spec.ts
```

### attributes-flow

```mermaid
graph LR
    A[Create key] --> B[Get attributes]
    B --> C[Set attribute]
    C --> D[Modify attribute]
    D --> E[Delete attribute]
```

Covers:

- Navigation to get/set/modify/delete attribute pages
- `child_id` link: set+delete; set+modify
- Typed custom (vendor) attribute: set as text, then locate with `VENDOR:NAME=text:VALUE`
- Custom attribute value not fitting its type (`abc`, `2147483648` as integer) is rejected; `2147483647` is stored as Integer and not found as long-integer
- Several custom attributes at creation: a sym key form with two attributes is found by both and by neither when one value differs; both keys of an RSA key pair carry the attribute; a malformed one is rejected
- Several custom attributes in one Attribute Set submission (the selected attribute plus extra `VENDOR:NAME=[TYPE:]VALUE` entries)
- Name attribute (KMIP standard, issue #746): set; set → get (not hex); set → modify → delete
- `key_usage`: set → delete
- Multiple link attributes on one key
- Non-existent object ID returns response (no crash)

### always-sensitive-flow

```mermaid
graph LR
    A[Create Sensitive key] --> B[Get AlwaysSensitive = true]
    C[Create plain key] --> D[Get AlwaysSensitive = false]
    E[Open Set/Modify/Delete] --> F[AlwaysSensitive absent from selectors]
```

Covers the server-managed `AlwaysSensitive` attribute (KMIP 2.1 §4.3):

- Sensitive key reports `AlwaysSensitive = true` via GetAttributes
- Non-sensitive key reports `AlwaysSensitive = false`
- `AlwaysSensitive` is read-only: absent from the Set / Modify / Delete attribute selectors

### vendor-id-flow

```mermaid
graph LR
    A[Query server info] --> B[Extract vendor ID]
    B --> C[Verify KMIP requests use vendor ID]
```

### auth-connection-states

Tests the five UI connection states introduced in the auth overhaul:

```mermaid
graph LR
    A[Load UI] --> B{VITE_DEV_MODE?}
    B -->|true| C[DEV banner visible]
    B -->|false + no auth| D[No-auth warning banner]
    B -->|false + no server| E[Cannot connect error page]
    A --> F["/login while authenticated, redirects to /locate"]
    A --> G["/ index redirects to /locate"]
    A --> H[Footer shows version + health]
```

Note: the "Cannot connect to KMS server" state (`authMethod === undefined`) requires
a UI built without `VITE_DEV_MODE=true`; it is covered by unit tests instead.

### server-health

Tests the Server Health page (`/ui/server-health`) and the footer health marker. The first test
uses the real server; the others mock `/health` to reach states a healthy test server cannot produce.

```mermaid
graph LR
    A[Real server] --> B["Status UP or DEGRADED<br/>Database row listed<br/>Cluster node listed"]
    C[Mocked DEGRADED] --> D["Failing HSM and KMIP<br/>rows, amber marker"]
    E[Mocked DOWN 503] --> F["Red marker<br/>Server version kept"]
    G[Footer marker] --> H[Opens the page]
    O[Refresh on the page] --> P["Footer marker follows<br/>the page reading"]
    M[Auto-refresh period] --> N["Polls at chosen period<br/>until set to Manual"]
    I[Hostile server text] --> J[Rendered as inert text]
    K["Proxy 503, own body"] --> L["Red marker<br/>Layout still renders"]
```

### hsm-reload

Tests the **Reload configuration** button of the HSM Status page (`/ui/hsm-status`, `POST /hsm/reload`).
`/ui/config` is mocked (HSM configured, Crypto Officer or not) and `/hsm/reload` is mocked to reach
answers the test server cannot produce on demand; the server-side reload is covered by Rust tests.

```mermaid
graph LR
    A[Crypto Officer, changes] --> B["Added, removed and<br/>changed prefixes listed"]
    C[Crypto Officer, no change] --> D["Configuration<br/>unchanged"]
    E["Refused, HTTP 422"] --> F["Not reloaded message<br/>server text inert"]
    G[Not a Crypto Officer] --> H[No reload button]
```

### inventory-flow

Tests the Cryptographic Inventory page (`/ui/inventory`, `GET /v1/inventory/cbom`). The first test
reads the real server; the
others mock the endpoint to reach states a plain test server cannot produce (several pages, a
quantum-vulnerable mix, a refusal).

```mermaid
graph LR
    A[Real server] --> B["Counters shown<br/>No error alert"]
    C["Mocked two pages"] --> D["Pages merged<br/>Verdict counts per asset"]
    E["Mocked 401"] --> F["Error alert shown<br/>Layout still renders"]
```

### support-bundle

Tests the Support Bundle page (`/ui/support-bundle`, Crypto Officers only). `/ui/config` and
`/support/bundle` are mocked, so no Crypto Officer is needed on the test server.

```mermaid
graph LR
    A[Click download] --> B["Browser download<br/>kms-support-bundle-DATE.tar.gz"]
    C[Server answers 401] --> D["Error alert shows<br/>the server refusal"]
```

### locale-switch

Tests the Japanese (`ja`) locale. Expected menu labels are read from the locale bundles.

```mermaid
graph LR
    A["en-US browser"] --> B["Locate menu in English,<br/>html lang=en"]
    B --> C["Open Preferences,<br/>pick 日本語 in the<br/>language switcher"]
    C --> D["Menu in Japanese,<br/>html lang=ja"]
    D --> E["Empty search: antd<br/>empty state in Japanese"]
    E --> F["Reload keeps Japanese"]
    G["ja-JP browser"] --> H["Opens in Japanese"]
    I["ja-JP browser,<br/>stored locale=en"] --> J["Stays in English"]
```

### sitemap

```mermaid
graph LR
    A[For each route] --> B[Navigate]
    B --> C[Verify page loads]
```

## OpenAPI / Swagger

### swagger

47 tests validating the `/openapi.yaml` and `/swagger` endpoints exposed by the
KMS server (not the Vite UI server). Tests run directly against `PLAYWRIGHT_KMS_URL`.

| Test group                                     | Count | What it verifies                                                                                                                                                                                                                                       |
| ---------------------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET /openapi.yaml — HTTP contract`            | 3     | HTTP 200, `application/yaml` content-type, security headers, size bounds                                                                                                                                                                               |
| `GET /openapi.yaml — spec structure`           | 5     | OpenAPI 3.1.0 declaration, all required tag groups, all documented paths, component schemas, security schemes                                                                                                                                          |
| `GET /swagger — HTTP contract`                 | 6     | HTTP 200, `text/html` content-type, `/openapi.yaml` reference, locally-served assets, strict CSP with `frame-ancestors`, `X-Frame-Options: DENY`, page title                                                                                           |
| `GET /swagger — browser rendering`             | 4     | Container mounts, spec title visible, tag sections rendered, expand tag, expand operation                                                                                                                                                              |
| `Live endpoint responses match OpenAPI spec`   | 13    | `/health`, `/version`, `/me`, `/server-info`, `/hsm/status`, `/cluster/status`, `/access/owned`, `/access/obtained`, `/access/create`, `/access/privileged`, POST `/kmip/2_1` empty→422, `/download-cli` not 5xx, `/access/list/{nonexistent}` not 5xx |
| `HTTP method semantics`                        | 3     | POST `/openapi.yaml` → 404/405, DELETE `/swagger` → 404/405, idempotent GET                                                                                                                                                                            |
| `KMIP protocol — version acceptance`           | 5     | KMIP 2.1/1.4/1.3/1.0 Query → 200 `ResultStatus:Success`; KMIP 2.1 Create AES-256 → `UniqueIdentifier`                                                                                                                                                  |
| `REST Crypto API — key lifecycle`              | 4     | POST `/v1/crypto/keys` AES-256-GCM → kid; EC P-256 → kid+kid_public; missing field → 400; DELETE → 204                                                                                                                                                 |
| `GET /swagger — advanced browser interactions` | 4     | Filter input, "Try it out" button, info block, tag count                                                                                                                                                                                               |

Key facts verified by these tests:

- The KMIP TTLV-as-JSON response format uses `"ResultStatus"` with `"value":"Success"` (not `"OperationSuccess"`).
- The server accepts **all** KMIP protocol versions (1.0, 1.3, 1.4, 2.1) for backward compatibility.
- The Swagger UI JS/CSS are served locally from the KMS server (no external CDN dependency).
- The CSP enforces `default-src 'none'` with `'self'` allowed and `frame-ancestors 'none'` for clickjacking protection.

## Authentication suites (separate Playwright configs)

These suites need a UI built without `VITE_DEV_MODE` and a dedicated server stack, so they
live outside `tests/e2e/` and have their own Playwright config and mise task:

| Suite             | Config                      | Task                    | What it covers                                                                                                                        |
| ----------------- | --------------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `tests/e2e-auth/` | `playwright.auth.config.ts` | `mise run test:ui:auth` | `auth-verifier-login`: real Auth Verifier login; `saml-login`: mocked UI contract of the SAML button (`/ui/login_saml`, `/ui/whoami`) |
| `tests/e2e-saml/` | `playwright.saml.config.ts` | `mise run test:ui:saml` | `saml-sso`: real SAML 2.0 round trip (KMS → Auth Verifier SP → Keycloak IdP → ACS → `_ea_` session cookie → KMS)                      |
| `tests/e2e-oidc/` | `playwright.oidc.config.ts` | `mise run test:ui:oidc` | `oidc-login`: real OIDC (Auth0) login, no token in the browser, session persistence and logout                                        |

## Authentication Login Page

### login-page-auth-method-matrix

11 tests verifying that `LoginPage` renders the correct UI for every combination of authentication methods that `GET /ui/auth_method` can return. Tests 1-9 and 11 mock the API responses via `page.route()` and need only the Vite preview server. Test 10 sends the real `GET /ui/auth_method` request, which the preview server proxies to the KMS (`VITE_KMS_URL`, `http://localhost:9998` by default), so it needs a running KMS.

| Test | `auth_methods`                                           | Expected primary                       | Expected secondary               |
| ---- | -------------------------------------------------------- | -------------------------------------- | -------------------------------- |
| 1    | `["AUTH_VERIFIER"]`                                      | username/password form                 | none                             |
| 2    | `["JWT"]`                                                | OIDC redirect button                   | none                             |
| 3    | `["CERT"]`                                               | certificate button                     | none                             |
| 4    | `["JWT", "AUTH_VERIFIER"]`                               | OIDC button                            | AUTH_VERIFIER button             |
| 5    | `["JWT", "CERT"]`                                        | OIDC button                            | CERT button                      |
| 6    | `["AUTH_VERIFIER", "CERT"]`                              | form                                   | CERT button                      |
| 7    | `["JWT", "AUTH_VERIFIER", "CERT"]`                       | OIDC button                            | secondary dropdown               |
| 8    | `[]`                                                     | (no login form; redirect to `/locate`) | "authentication disabled" banner |
| 9    | `["AUTH_VERIFIER", "CERT"]` (secondary click)            | probe fires immediately                | navigates to `/locate`           |
| 10   | live `GET /ui/auth_method`                               | `auth_method` equals `auth_methods[0]` | JSON shape validated             |
| 11   | `["AUTH_VERIFIER", "CERT"]` + 2 realms (OPA RBAC config) | form + realm selector                  | CERT button                      |

Key behaviour verified: clicking a "one-click" method (CERT or JWT) in a secondary
control fires the action immediately without first revealing the button as primary.
