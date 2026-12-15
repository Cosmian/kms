# LOC size of a minimal KMS with KMIP, SQLite and PQC

## Executive summary

A reasonable **planning estimate is approximately 5,000–9,000 first-party source lines, including focused tests**, for a small single-tenant service implementing a limited KMIP subset, SQLite storage, ML-KEM and ML-DSA by calling existing libraries. This is **expert judgment, not a measured minimum or a production-readiness guarantee**; the estimate counts nonblank, noncomment bespoke source lines and excludes dependency implementations. Requirements for a standard KMIP profile, broad interoperability, recovery, independent security assurance or certification can materially increase it.

As an empirical reference, an alpha KMIP 1.4 and SQLite server has **4,309 physical Go lines plus 583 test lines**, excluding dependencies; it has no identified PQC support, stores key material unwrapped and is not a production-equivalent solution.[^1][^2][^3] Separately, a broad Cosmian KMS inventory contains **232,996 physical Rust lines** in nine crates, but is neither a minimal build nor a minimal feature slice. These counts use different metrics and scopes and must not be compared as equivalent SLOC figures.

## Scope and counting assumptions

The estimate assumes a new implementation with:

- One service and one tenant, SQLite persistence, mTLS authentication and basic authorization, protected private keys, and a separately managed wrapping key.
- A **documented subset of KMIP 2.1**, enough for the chosen clients and a limited key lifecycle, rather than a claim of full KMIP or Baseline Server conformance.
- ML-KEM-768 for key establishment and ML-DSA-65 for signatures, with an explicitly agreed PQC wire convention. ML-KEM is not a signature algorithm, and ML-DSA is not encryption.[^4][^5]
- Existing KMIP/TTLV, TLS/HTTP, SQLite and cryptography libraries where suitable. The budget includes bespoke adapters, handlers, configuration and focused tests, but excludes all library source, generated code, documentation and deployment configuration.
- Nonblank, noncomment first-party source lines as the sizing metric. Actual physical-line measurements below include comments and blanks unless stated otherwise.

The choice and quality of a reusable KMIP implementation are important: if a suitable library is unavailable, custom protocol handling, interoperability work and test coverage may add substantial work. Implementing PQC primitives from scratch is not assumed.

## Estimated first-party implementation size

These are judgmental component budgets, **not counts of an implemented system**. They are intended to expose the assumptions rather than convey statistical precision.

| Component | Estimated nonblank, noncomment lines |
|---|---:|
| KMIP message validation, remaining encoding and dispatch | 1,200–2,000 |
| Key lifecycle and crypto-operation handlers | 1,000–1,800 |
| PQC library integration | 350–650 |
| SQLite persistence and migrations | 600–1,000 |
| Authentication and authorization | 400–700 |
| Key wrapping and external root-key integration | 400–700 |
| Configuration and startup | 200–350 |
| Focused bespoke tests | 1,000–1,800 |
| **Total** | **5,150–9,000** |

These categories are additive only under the stated allocation; for example, authorization checks belong in the authorization row, not also in each operation row. This is a rough single-scenario budget, not a lower bound. A narrowly scoped prototype could be smaller; broader interoperability, stronger assurance, audit logging, migration and restore support, availability requirements, deployment, documentation, and maintenance can increase it considerably. The empirical example below provides a scale reference, not a validation of each budget line.

## Architecture and protocol considerations

```mermaid
flowchart TB
    Client["KMIP client"] --> Transport["TLS and authentication"]
    Transport --> Protocol["KMIP decode, validation<br/>and dispatch"]
    Protocol --> Operations["Lifecycle and<br/>crypto operations"]
    Operations --> Crypto["PQC library"]
    Operations --> Wrapping["Key wrapping<br/>and root key"]
    Wrapping --> Database["SQLite storage"]
```

In the Cosmian checkout, server routing sends KMIP requests to operation dispatch, the SQLite backend persists objects, and the PQC module uses OpenSSL rather than implementing the primitives.[^6][^7][^8][^9] This is a conceptual view of one possible minimal design, not a claim that those components can be extracted without changes.

**KMIP breadth matters.** The OASIS KMIP 2.1 Baseline Server profile has requirements beyond a handful of key operations, including transport, authentication, attributes and operations; a small service should describe its supported subset instead of claiming profile conformance.[^10] Version and wire encoding must be fixed along with the client matrix.

**PQC interoperability is a separate decision.** KMIP 2.1 predates ML-KEM and ML-DSA. A KMIP 3.0 committee specification draft includes PQC identifiers and dedicated encapsulation/decapsulation operations; it is a draft, not an OASIS Standard.[^11] Cosmian's 2.1 implementation uses PQC identifiers and handles ML-KEM through Encrypt/Decrypt with its own response packing; compatibility with other clients therefore requires explicit verification, not just the label "KMIP 2.1".[^12][^13]

**Key protection is not implied by SQLite.** Protect secret key material at rest, manage the wrapping key separately, and address backups, SQLite journals, access control and recovery. A validated cryptographic module and the relevant approved service/configuration are distinct from an algorithm being standardized; neither automatically makes an entire KMS FIPS validated.[^4][^5][^14]

## Measured comparators

### Cyphera Open KMIP Server

At commit [`5bdf2fbd4cf7ee654074c59ab11b73fbed20c224`](https://github.com/cyphera-labs/open-kmip-server/tree/5bdf2fbd4cf7ee654074c59ab11b73fbed20c224), the project describes itself as an alpha KMIP 1.4 implementation and includes SQLite.[^1] Counting all tracked Go files:

| Scope | Physical lines | Nonblank lines |
|---|---:|---:|
| First-party non-test Go, 13 files | 4,309 | 3,929 |
| First-party Go tests | 583 | 525 |
| Pinned `kmip-go` dependency, non-test Go | 2,115 | 1,910 |

The first-party count includes REST, dashboard-related Go and other features not necessarily needed in a minimal KMIP server; dashboard HTML/CSS and other dependencies are excluded. The protocol dependency includes client code and is not a measurement of only what the server uses. Consequently, the arithmetic sum **6,424 physical lines** is neither a minimal system nor a complete dependency-inclusive system. The dependency is pinned by the server's `go.mod` to a version resolving to commit `bfaab2edfa8a6a2e6e387babf25cf2064c9055e9`.[^15]

The server stores key material as plaintext SQLite blobs and its KMIP Get path does not receive a client identity for per-key authorization; its key-pair generation supports RSA and ECDSA, not the requested PQC algorithms.[^2][^3][^16] Its tests examined were not a networked SQLite end-to-end PQC test.[^17] These security and feature gaps make it a useful **scale reference only**.

### Cosmian KMS checkout

The local checkout was measured at commit [`11036241188dc248408e2e248332895c0f816bc2`](https://github.com/Cosmian/kms/tree/11036241188dc248408e2e248332895c0f816bc2). The following mutually exclusive buckets count tracked files across `crate/server`, `crate/server_database`, `crate/crypto`, `crate/kmip`, `crate/kmip-derive`, `crate/access`, `crate/interfaces`, `crate/hsm/base_hsm` and `crate/secret_backends`.

| Bucket | Files | Physical lines |
|---|---:|---:|
| Server entry | 2 | 4,017 |
| KMIP handling | 5 | 3,790 |
| KMIP TTLV | 31 | 10,610 |
| Other KMIP types and source | 43 | 27,338 |
| PQC module | 5 | 1,961 |
| SQL backend Rust, including other backends | 6 | 9,065 |
| Other Rust source | 407 | 176,215 |
| **Rust source subtotal** | **499** | **232,996** |
| Test-path Rust | 197 | 92,912 |
| Other Rust, including build scripts and auxiliary binary | 3 | 649 |
| SQL, including other backends | 5 | 1,456 |
| **All above** | **704** | **328,013** |

The Rust source subtotal includes inline tests, disabled features, comments and unrelated functionality, and excludes external dependencies. It has 17,220 blank lines and 30,502 lines beginning with `//` after whitespace; the remaining 185,274 lines are **not** a true code-SLOC count because block comments, inline tests and other non-code or excluded-feature material remain. The local working tree was reported clean.

SQLite is an individually selectable feature, while server defaults include additional backends.[^18] An attempted offline Cargo dependency-tree resolution for a possible `--no-default-features --features db-sqlite` starting point failed because the offline registry lacked `bitflags`; neither that build nor its resolved dependency closure was verified. The inventory is therefore a broad upper-context measurement, **not the LOC of a runnable minimal configuration**. OpenSSL, SQLite, transitive Rust libraries and macro expansions are excluded.

### Other context

At commit [`481563735cc96eb9f7b363df3c24b2ea68b9353f`](https://github.com/OpenKMIP/PyKMIP/tree/481563735cc96eb9f7b363df3c24b2ea68b9353f), PyKMIP has 8,028 physical lines in its server Python directory and 39,890 in other non-test Python files, including shared protocol and client code. It uses SQLite through SQLAlchemy; its documentation calls the server a testing/demonstration implementation, and PQC support was not verified.[^19][^20] It is not a direct production or PQC comparison.

## Reproducibility

The Cosmian inventory uses `git ls-files` restricted to the nine roots above, reads each existing tracked file as UTF-8, and counts lines using Python `splitlines()`. Test-path Rust consists of paths containing `/tests/`, named `tests.rs`, `test.rs`, `test_fixtures.rs` or `tests_shared.rs`, or ending `_tests.rs`; tests embedded in other source files remain in the source bucket. The remaining files are assigned by the path-specific bucket names shown above. The comparator counts use immutable-revision archives and `splitlines()`; nonblank counts use `strip()`. The comparator's pinned dependency is counted separately.

For any implementation-size comparison, record the exact revision, list of files, line-counting rules, test inclusion, generated-code treatment, included features, and whether libraries and their transitive dependencies are counted. A source tree count is not a build-reachable-code count, binary size, developer-effort estimate or proof of conformance.

## Confidence assessment

- **High:** The measured counts describe the stated files and revisions with the stated mechanical counting rules. The comparator is explicitly missing important requested features and security properties.
- **Moderate:** The proposed component decomposition is a plausible small-service architecture. Actual scope depends on KMIP version, compatible clients, operations, key-export rules, key lifecycle and deployment assumptions.
- **Low:** The 5,150–9,000-line bespoke budget is an unvalidated engineering estimate. No minimal implementation was built, independently counted, interoperability-tested or security-certified for this report. Source-line conventions and library choices can substantially change the result.

## Footnotes

[^1]: [cyphera-labs/open-kmip-server README.md:1–21](https://github.com/cyphera-labs/open-kmip-server/blob/5bdf2fbd4cf7ee654074c59ab11b73fbed20c224/README.md#L1-L21); [limitations, README.md:116–126](https://github.com/cyphera-labs/open-kmip-server/blob/5bdf2fbd4cf7ee654074c59ab11b73fbed20c224/README.md#L116-L126).
[^2]: [cyphera-labs/open-kmip-server internal/storage/sqlite.go:103–126](https://github.com/cyphera-labs/open-kmip-server/blob/5bdf2fbd4cf7ee654074c59ab11b73fbed20c224/internal/storage/sqlite.go#L103-L126).
[^3]: [cyphera-labs/open-kmip-server internal/kmip/handler.go:468–511](https://github.com/cyphera-labs/open-kmip-server/blob/5bdf2fbd4cf7ee654074c59ab11b73fbed20c224/internal/kmip/handler.go#L468-L511).
[^4]: [NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final).
[^5]: [NIST FIPS 204, Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final).
[^6]: [Cosmian/kms crate/server/src/routes/kmip/handlers.rs:250–281](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/server/src/routes/kmip/handlers.rs#L250-L281).
[^7]: [Cosmian/kms crate/server/src/core/operations/dispatch.rs:212–256](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/server/src/core/operations/dispatch.rs#L212-L256).
[^8]: [Cosmian/kms crate/server_database/src/stores/sql/sqlite.rs:707–727](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/server_database/src/stores/sql/sqlite.rs#L707-L727).
[^9]: [Cosmian/kms crate/crypto/src/crypto/pqc/mod.rs:170–199](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/crypto/src/crypto/pqc/mod.rs#L170-L199); [OpenSSL ML-KEM documentation](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-KEM/); [OpenSSL ML-DSA documentation](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/).
[^10]: [OASIS KMIP 2.1 Profiles, §§5.1.2 and 5.8.2](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/kmip-profiles-v2.1.html).
[^11]: [OASIS KMIP 3.0 Committee Specification Draft 02](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.html).
[^12]: [Cosmian/kms crate/kmip/src/kmip_2_1/kmip_types.rs:187–194](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/kmip/src/kmip_2_1/kmip_types.rs#L187-L194).
[^13]: [Cosmian/kms crate/server/src/core/operations/encrypt.rs:973–997](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/server/src/core/operations/encrypt.rs#L973-L997), [response packing:1055–1071](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/server/src/core/operations/encrypt.rs#L1055-L1071), [decrypt.rs:474–502](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/server/src/core/operations/decrypt.rs#L474-L502).
[^14]: [NIST CMVP certificate #5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586); [OpenSSL announcement on provider 3.5.9](https://www.openssl-corporation.org/blog/fips-provider-3-5-9-validated-post-quantum-included.html).
[^15]: [cyphera-labs/open-kmip-server go.mod:1–9](https://github.com/cyphera-labs/open-kmip-server/blob/5bdf2fbd4cf7ee654074c59ab11b73fbed20c224/go.mod#L1-L9); [cyphera-labs/kmip-go pinned revision](https://github.com/cyphera-labs/kmip-go/tree/bfaab2edfa8a6a2e6e387babf25cf2064c9055e9).
[^16]: [cyphera-labs/open-kmip-server internal/kmip/handler.go:531–590](https://github.com/cyphera-labs/open-kmip-server/blob/5bdf2fbd4cf7ee654074c59ab11b73fbed20c224/internal/kmip/handler.go#L531-L590).
[^17]: [cyphera-labs/open-kmip-server internal/kmip/handler_test.go:121–171](https://github.com/cyphera-labs/open-kmip-server/blob/5bdf2fbd4cf7ee654074c59ab11b73fbed20c224/internal/kmip/handler_test.go#L121-L171); [internal/storage/storage_test.go:246–260](https://github.com/cyphera-labs/open-kmip-server/blob/5bdf2fbd4cf7ee654074c59ab11b73fbed20c224/internal/storage/storage_test.go#L246-L260).
[^18]: [Cosmian/kms crate/server/Cargo.toml:44–66](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/server/Cargo.toml#L44-L66), [features:97–109](https://github.com/Cosmian/kms/blob/11036241188dc248408e2e248332895c0f816bc2/crate/server/Cargo.toml#L97-L109).
[^19]: [OpenKMIP/PyKMIP kmip/services/server/engine.py:83–101](https://github.com/OpenKMIP/PyKMIP/blob/481563735cc96eb9f7b363df3c24b2ea68b9353f/kmip/services/server/engine.py#L83-L101).
[^20]: [OpenKMIP/PyKMIP docs/source/server.rst:4–16](https://github.com/OpenKMIP/PyKMIP/blob/481563735cc96eb9f7b363df3c24b2ea68b9353f/docs/source/server.rst#L4-L16).
