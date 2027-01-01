---
name: 'Rust Conventions'
description: 'Core Rust coding rules for the Eviden KMS workspace'
applyTo: '**/*.rs'
---

# Rust coding conventions

## Error handling

- Never use `.unwrap()` in production code — use `?` propagation with context.
- Use `thiserror`-based error types; each crate defines its own `Error` enum.
- In tests, prefer returning `KResult<()>` / `Result` and using `?`. `.unwrap()` and `.expect("…")` are both allowed in test code (`clippy.toml` sets `allow-unwrap-in-tests` and `allow-expect-in-tests`); prefer `.expect("<why this cannot fail>")` when the reason is not obvious from the line.

## Panics and brutal exits — FORBIDDEN in production code

The following constructs are **forbidden outside of `#[cfg(test)]` and `fn main()`**:

| Construct | Why forbidden |
|-----------|---------------|
| `panic!(...)` | Aborts the request handler / entire server under `catch_unwind` |
| `todo!()` | Panics at runtime — not acceptable in shipped code |
| `unimplemented!()` | Same as `todo!()` |
| `unreachable!()` | Use `unreachable!` **only** inside `#[cfg(debug_assertions)]` blocks or replace with a `KmsError` variant |
| `.expect("msg")` in production | Replace with `?` or an explicit `KmsError` |
| `std::process::exit(...)` | Hard-kills the process without cleanup |
| `std::process::abort()` | Same — also prevents destructors running |
| Integer overflow via `+`/`*` on primitives | Use `checked_add()` / `saturating_add()` / `wrapping_add()` explicitly |
| Out-of-bounds slice indexing `slice[n]` on untrusted data | Use `.get(n).ok_or_else(...)` |
| `unwrap_or_else(&#124;_&#124; unreachable!())` | Encodes "impossible" assumption — may panic in adversarial input |

**Allowed exceptions** (comment required):

```rust
// PANIC: unreachable by construction — <explain invariant>
unreachable!("variant X is excluded by the type system")
```

Permitted only in `#[cfg(debug_assertions)]` guards, `#[test]` modules, or `fn main()` with a documented rationale.

### Linting for panics

Run the following to catch panic-related issues:

```bash
cargo clippy-all 2>&1 | grep -E "panic|unwrap|expect|todo|unimplemented|unreachable"
grep -rn "\.unwrap()\|\.expect(\|panic!\|todo!\|unimplemented!\|process::exit\|process::abort" \
  --include="*.rs" crate/ | grep -v "#\[cfg(test)\]" | grep -v "^.*//.*"
```

> To audit panic hotspots, run `/kms-caveman [path]`. For general Rust idioms see [`../skills/rust-best-practices/SKILL.md`](../skills/rust-best-practices/SKILL.md).

## Feature-flag discipline

- Put `#[cfg(feature = "non-fips")]` on a function, module, `impl`, struct field, enum variant or match arm. Never wrap statements or blocks inside a function body (`#[cfg(..)] { .. }`, `#[cfg(..)] let ..`, paired `#[cfg(feature..)]`/`#[cfg(not(feature..))]` statements) and never branch on `cfg!(feature = "non-fips")` at runtime: split into two functions with opposite `#[cfg]` and call the right one. About 30 existing files violate this (e.g. `create_key_pair.rs`, `export_get.rs`, `decrypt.rs`): legacy — when you touch one, fix it in the same change.
- Non-FIPS-only items: Covercrypt, Redis-findex, PQC CLI module, AES-XTS.
- FIPS is the default build mode (no feature flag needed).

## Unsafe code

- Every `unsafe` block requires a `// SAFETY:` comment explaining the invariant.

## Testing

**AI agent mandatory rule: Every new Rust module or feature introduced in a PR MUST include all four test layers below before the PR is considered complete. This rule is non-negotiable and cannot be skipped or deferred.**

### 4 mandatory test layers

| Layer | Location | Runs with | Purpose |
|-------|----------|-----------|---------|
| **Unit** | `#[cfg(test)]` at bottom of same file | `cargo test -p <crate> <module>` | Isolate a single function / algorithm correctness |
| **DB persistence** | `crate/server_database/src/tests/` shared helper called from each backend | `cargo test -p cosmian_kms_server_database` | Verify upsert/read/max/list round-trips for every new DB method |
| **Functional** | `crate/server/src/tests/<feature>_tests.rs` | `cargo test -p cosmian_kms_server <feature>_tests` | End-to-end operation through `KMS::` API; covers happy paths, error cases, format variants |
| **Security/non-regression** | Same file as functional or a dedicated `_security.rs` | Same runner | Replay of every security invariant: enforcement, boundary values, restart monotonicity, invalid inputs |

### Positive, negative and edge tests (mandatory)

Every new or changed behavior (config setting, policy, operation, parser, flag, wire format) ships all three kinds, in the layer that owns it:

- **Positive**: valid input is accepted and the observable result is asserted, not only the absence of an error.
- **Negative**: invalid, forbidden or unauthorized input is rejected, and the test asserts the error kind or message. An unknown value, a value outside an allowlist and a denied caller each get one.
- **Edge**: boundaries and malformed input: empty and absent versus empty, minimum, maximum and just past either, NUL bytes, wrong case, surrounding whitespace, duplicates, a list with several entries where any one must match.
- A security enforcement point also needs the negative test that fails when the check is removed.
- A test pair is not complete if only one side can fail: make the positive test use a value the negative test would reject, and vice versa.
- When one kind is genuinely impossible, say why in the test module or the commit message; never omit it silently.

### Mandatory content per layer

**Unit tests** (file: same file as the code, `#[cfg(test)]` submodule):

- Cover every public function's happy path.
- Cover at least one error case per fallible function.
- For any cryptographic primitive: verify round-trip (encode → decode → compare).
- For any ASN.1 encoding: assert the DER tag byte explicitly (e.g., `0x0A` for ENUMERATED).

**DB persistence tests** (shared helper, called from all backends):

- Empty table → query returns `None` / `[]`.
- Single insert → retrieve returns the exact bytes inserted.
- Multiple inserts → aggregate query (`MAX`, `COUNT`, `LIST`) returns the correct result.
- Upsert replaces previous value (not duplicates).
- Unknown key → returns `None`, no panic.
- Monotonicity invariant: `seed = max(ts, db_max + 1) > db_max` holds.

**Functional tests** (new file `crate/server/src/tests/<feature>_tests.rs`):

- Use `test_kms()` / `test_kms_with_config()` (§ Test KMS servers) for in-process SQLite tests (no network).
- Cover the full lifecycle: create → operate → verify state.
- Test all output formats (DER, PEM, JSON) when applicable.
- Test that the result is persisted and retrievable from cache/DB.
- Test that auto-triggers work (e.g., revoke → CRL auto-refresh).
- Test REST endpoint responses: 200 with correct MIME, 404 when not found.

**Security/non-regression tests** (same file, clearly labeled):

- Every cryptographic invariant the code comments claim must be asserted.
- Every security check that was added (e.g., keyUsage enforcement) must have a test that fires the error path.
- All enumeration values of any KMIP enum must be exercised (e.g., all `RevocationReasonCode` values).
- Restart-invariant properties: simulate what happens after `KMS::instantiate()` is called a second time on the same DB.

### Reference implementation: CRL feature

`crate/server/src/tests/crl_tests.rs` is the canonical reference for this 4-layer pattern:

```text
crl.rs (unit)                  ← test_build_empty_crl, test_build_crl_with_entries,
                                  test_crl_reason_asn1_tag_is_enumerated
permissions_test.rs (DB)       ← crl_persistence() — empty, upsert, max, list, replace
crl_tests.rs (functional)      ← tests covering all paths, endpoints, formats
crl_tests.rs (security)        ← cRLSign enforcement, reason code mapping, restart monotonicity
```

Study this file before implementing tests for any new cryptographic feature.

### Template for new functional test file

```rust
//! Tests for the <FeatureName> feature.
//!
//! | Category | Tests |
//! |----------|-------|
//! | Unit | in `crate/crypto/src/openssl/<module>.rs` |
//! | DB | in `crate/server_database/src/tests/permissions_test.rs` |
//! | Functional | <list tests here> |
//! | Security | <list security tests here> |

#![expect(clippy::unwrap_used, clippy::expect_used, reason = "tests: a panic is the failure signal")]

// ... imports ...

// Use crate::tests::test_utils::{test_kms, test_kms_with_config} (§ Test KMS servers);
// start each test with `let kms = test_kms().await?;`

// ── Functional tests ──────────────────────────────────────────────────────────
#[tokio::test]
async fn test_<feature>_happy_path() -> KResult<()> { ... }

// ── Security / non-regression tests ───────────────────────────────────────────
#[tokio::test]
async fn test_<feature>_rejects_invalid_input() -> KResult<()> { ... }
```

### Rules

- Unit tests go in a `#[cfg(test)]` submodule at the bottom of the same file.
- Use `use super::*;` in test modules.
- Run targeted tests: `cargo test -p <crate> <test_name>` — not the full suite.
- **Never mark a test `#[ignore]` to make the suite green.** If a test requires infrastructure (DB, network), annotate it with the reason: `#[ignore = "Requires running PostgreSQL"]`.
- An `#[ignore]` test runs in CI: a `cargo test --ignored` (or `--include-ignored`) of a task, script or workflow names it, or `mise run dev:ci-orphan-suites --strict` fails. A test CI cannot run starts its reason with `local-only: <why>` (hardware, cloud account, person); a test that replays one step of an aggregate CI runs says `local-only: debug replay of a <aggregate> step, which CI runs`; a test spawned by a parent test says `child of <parent test>`.
- Register every new test module in `crate/server/src/tests/mod.rs`.
- Every test asserts an observable result: a value, a state transition or an error substring (`assert!(err.to_string().contains("..."))`). `is_ok()`, `is_err()`, a bare `?`, `a || !a` and `assert!(true)` are not assertions. Assert the error *kind/message*, not just "an error occurred".
- A missing prerequisite (HSM, DB, env var, network) is `#[ignore = "<missing infrastructure>"]` or a hard failure — never `eprintln!` + `return Ok(())`, which reports as a pass. Reasons such as "to be fixed", "noisy", "flaky" are forbidden.
- Never hard-code a TCP port. Bind `127.0.0.1:0`, keep the listener and hand it to the code under test (pattern: `crate/test_kms_server/src/test_server.rs`, `crate/server/src/tests/ttlv_tests/mod.rs`). A deliberately unreachable address comes from a `:0` listener that is bound, read, then dropped — never from `9998` or `1xxxx` literals. Never bind, drop, then reuse a port for a live server.
- Temporary files use `tempfile::TempDir` / `NamedTempFile`; never a fixed name under `std::env::temp_dir()` or `/tmp`.
- Never use `sleep` to wait for a condition: pre-bind the listener, poll with a deadline, or use `tokio::time::pause()` + `advance()` for TTL tests. A real sleep needs a one-line comment saying what elapses.
- Use `#[serial]` only with a one-line comment naming the global state it protects.
- Every bug fix ships a test that fails before the fix. If that is impossible (timing, concurrency), say why in the commit message.

### Test KMS servers

- Never call `KMS::instantiate`, `start_kms_server` or `ServerParams::try_from` in a test. If a variant is missing, add a helper first: a singleton goes through `start_singleton_from_toml` in `crate/test_kms_server/src/test_server.rs` with its own `OnceCell` and a complete fixture under `test_configs/server/` (per `test-configs.instructions.md`); a one-off server uses `start_test_server_with_patch`; inside `crate/server`, extend `tests/test_utils.rs`. The `no-direct-kms-instantiate` pre-commit hook enforces this for `crate/server/src`.
- Inside `crate/server` (no `test_kms_server` dependency: cycle): use `test_kms()`, `test_kms_with_config(cfg)` (patch `https_clap_config()` / `https_clap_config_opts(url)`), `test_app*` for in-process Actix services, and `ttlv_tests::get_client()` for the binary KMIP socket server.
- Servers from `start_default_test_kms_server*()` are process-wide singletons per configuration, and `start_test_kms_server_with_config` shares the default server's `ONCE` cell: whichever test runs first wins. A test that counts or `Locate`s objects uses unique tags/UIDs generated for that test.
- Reuse before writing a helper: `crate/test_kms_server` (incl. `mock_gmail.rs` for one-shot mock HTTP servers) and the helpers below.

Every other crate uses the `test_kms_server` helpers:

| Helper | Fixture / behaviour |
|---|---|
| `start_default_test_kms_server` | `auth/plain.toml`: SQLite, plain HTTP, no auth, `KMS_TEST_DB` override |
| `start_default_test_kms_server_with_cert_auth` | `auth/cert.toml`: TLS + client-cert auth + socket server |
| `_with_jwt_auth` | `auth/plain_jwt.toml`: plain HTTP + JWT auth |
| `_with_non_revocable_key_ids(ids)` | `test/non_revocable.toml` + the given non-revocable key IDs |
| `_with_crypto_officer_users(users)` | `rbac/crypto_officer_users.toml` + the given crypto officers |
| `_with_multi_crypto_officer_users` | `rbac/crypto_officer_users.toml` + two crypto officers |
| `start_ceremony_test_kms_server` | `rbac/crypto_officers.toml`: `require_ceremony = true` |
| `start_test_kms_server_with_pqc_tls` | `tls/pqc_tls.toml`: ML-DSA-44 TLS certificate (non-FIPS) |
| `_with_utimaco_hsm` | `hsm/hsm_test.toml`: Utimaco HSM |
| `_with_utimaco_and_kek` | Utimaco HSM + HSM key encryption key |
| `_with_hsm_and_kek` | HSM from `HSM_MODEL` / `HSM_SLOT_ID` + HSM key encryption key |
| `_with_three_softhsm2` | `hsm/three_softhsm2.toml`: three SoftHSM2 slots |
| `start_test_kms_server_with_config(ClapConfig)` | Custom config; shares the default `ONCE` cell |
| `start_test_server(path, TestClientOptions)` / `start_test_server_with_patch(path, patch, opts)` / `start_test_server_from_toml(path)` | Fresh owned server; call `stop_server()` |
| `*_for_vectors` | Vector runner only |

## Documentation

- All public items (`pub fn`, `pub struct`, `pub enum`, `pub trait`) require `///` doc comments; every module carries `//!`.
- Public items document the applicable `# Errors` (any `Result`), `# Panics` (any reachable panic) and `# Safety` (every `unsafe fn`) sections.
- Every vendor attribute name (a `VENDOR_ATTR_*` constant or an `x-cosmian-*` name) has a row in `documentation/docs/kmip_support/vendor_attributes.md` (8 columns, in the section of its feature); the `check-vendor-attributes` hook and sync rule 4.14 enforce it.

## Clippy and lint suppression — zero new `#[allow]` / `#[expect]` policy

- Zero warnings (`cargo clippy-all`). Fix the lint; never silence one to make code compile faster.
- **Zero clippy suppressions in non-test, handwritten source.** `#[allow(clippy::…)]` and `#[expect(clippy::…)]` are both forbidden there. Refactor, rename, regroup parameters, box a large variant, or remove the dead code instead. Lint levels are set in the root `Cargo.toml` (`[workspace.lints]`) and `clippy.toml` only (with the sole exception of generated-code `*_proto` crates — see below).
- **Test code** (inside `#[cfg(test)]`, `#[test]`/`#[tokio::test]` fns, files under `tests/` or `benches/`, files named `*tests*.rs`, and the `crate/test_kms_server` crate) may use only `#[expect(<lint>, reason = "…")]`, and only for a lint that actually fires: an unfulfilled expectation is itself a warning. `clippy.toml` already sets `allow-unwrap-in-tests`, `allow-expect-in-tests`, `allow-panic-in-tests`, `allow-print-in-tests`, `allow-indexing-slicing-in-tests` and `allow-dbg-in-tests`, so those lints need no attribute. Never use `#[allow(…)]` in tests.
- **Non-clippy rustc exceptions** that are genuinely required (`unsafe_code` for FFI, ABI names such as `non_camel_case_types` / `non_snake_case`, a still-required `deprecated` call) use `#[expect(<lint>, reason = "<specific why>")]`, never `#[allow]`. Every `unsafe` block also keeps its `// SAFETY:` comment.
- **Dead code, unused imports and unused variables are removed**, not silenced. No `#[allow(warnings)]`, no source-level `#![deny(warnings)]` / `#![allow(warnings)]`.
- **Generated code** (prost/tonic bindings) lives in dedicated `*_proto` crates whose lint relaxations are configured in their own `Cargo.toml`, not by attributes.
- **Struct bool count:** `clippy.toml` sets `max-struct-bools = 5` so DTOs that mirror CLI/TOML/JSON flags do not need a suppression; an internal struct with more bools is regrouped into named sub-structs.
- **Documented exception list (exactly one):** the `#[allow(non_camel_case_types, reason = …)]` emitted inside `quote!` by `kmip_enum` in `crate/kmip-derive/src/lib.rs`; an `expect` there would be unfulfilled on enums without underscored variants.

### Decision tree for any lint warning

1. **Fix it** — always the correct first option.
2. **Refactor** — if the lint points to genuine complexity, simplify the code.
3. **Report** — if neither works, report the exact warning and the blocked recipe to the reviewer before touching the lint level. Do not suppress it.

### Scanning for illegitimate suppressions in the diff

Run before every commit and after every AI code-generation step:

```bash
# Newly added outer #[allow(...)] / #[expect(...)] and inner #![allow(...)] attributes on any lint
git diff origin/develop...HEAD -- '*.rs' \
  | grep '^+' \
  | grep -v '^+++' \
  | grep -E '#!?\[(allow|expect)\('
```

Every match must be test code using `expect` with a `reason`, a non-clippy rustc exception per the rules above, or the documented exception. Anything else is a blocker: fix the lint and report the match to the reviewer.

## OIDs — reuse rust-openssl, never hardcode

- Use `openssl::nid::Nid` constants (`Nid::SERVER_AUTH`, `Nid::SUBJECT_ALT_NAME`, `Nid::SECP256K1`, `Nid::ID_PKIX_OCSP_NOCHECK`, …) instead of dotted-string literals (`"2.5.29.17"`) or hand-written DER bytes. Get an `Asn1Object` or a dotted string from a `Nid` only through the helpers in `cosmian_kms_crypto::openssl::oid`: `asn1_object(Nid)`, `oid_string(Nid)`, `nid_of(&str)`. `rust-openssl` has no `Asn1Object::from_nid`; do not write it.
- Check `openssl::nid::Nid` before adding any OID. Dotted literals are allowed only (a) for OIDs OpenSSL has no `Nid` for, e.g. SCEP `2.16.840.1.113733.1.9.*` or private arcs such as `1.3.6.1.4.1.16376.*` — as a named `const` with a one-line doc citing the spec, never repeated inline; and (b) in tests/vectors that assert OID values (e.g. the round-trip test in `oid.rs`).
- Never duplicate an OID that already exists as a `const` in the workspace; import it.

## Randomness — KmsRng only (mechanically enforced)

- Every random byte comes from `cosmian_kms_crypto::crypto::KmsRng`: keys, seeds, nonces/IVs, salts, serials, tokens, test fixtures. Use `fill_bytes` / `random_vec` for values that stay secret and `fill_public_bytes` for values that leave the server in clear (nonces, IVs, serials, `RNGRetrieve`, `C_GenerateRandom`). Use `kms.rng` when a `KMS` is in scope, else `KmsRng::new()` (zero-sized).
- An API that needs an infallible `rand_core` RNG gets `KmsRng::seeded_csrng()` (its state is overwritten on drop); `<Prg>::from_seed` with a seed filled by `KmsRng::fill_bytes` only for non-secret output such as test fixtures or anonymization noise.
- The root `clippy.toml` bans every other entropy source: OpenSSL `rand` / `BigNum` rand / raw `RAND_*` / `BN_*rand*`, rand's `rng` / `thread_rng` / `random*` / `fill` / `make_rng`, `ThreadRng`, `OsRng`, `SysRng`, `SeedableRng::{from_entropy, from_os_rng, try_from_os_rng, seed_from_u64}`, `getrandom::*`, `cookie::Key::generate`, and non-CSPRNGs.
- Never suppress those lints (nor `clippy::style` / `clippy::all`), never override their level, and never add another `clippy.toml`; review must reject any of these.
- A dependency adds a new entropy API: add it to `clippy.toml` with `allow-invalid = true`.
- The lint cannot see the following, so review must reject them: FFI declarations of OpenSSL `RAND_*` / `BN_*rand*` outside `crypto/src/crypto/rng/mod.rs`, reads of `/dev/urandom`, and shelling out to `openssl rand`.
- Accepted exceptions: OpenSSL key generation (RSA / EC / EdDSA / SLH-DSA / hybrid KEM) and Covercrypt, which have no injection point; `uuid::Uuid::new_v4` identifiers.

## Style

- General Rust idioms (ownership, API design, naming, iterators, async, unsafe) live in [`../skills/rust-best-practices/SKILL.md`](../skills/rust-best-practices/SKILL.md); this file keeps only the KMS-specific rules.
- Use `Self` to refer to the implementing type inside `impl` blocks.
- Functions over 60 lines or nesting of five or more levels are readability-review candidates, not failures; do not extract helpers automatically.

---

## AI audit routing — one mechanical pass, scoped reasoning

Report schema, statuses and evidence rules: [`orchestrator-contract.md` §4](../skills/shared/orchestrator-contract.md).

- Before deeper Rust audits, run `/kms-caveman [path]` once on the scoped Rust changes. Reuse its findings; it is read-only mechanical triage, not a substitute for semantic or security review. It is also the dedicated panic-only audit.
- Run `/rust-error-propagation` when changed code affects fallible operations or error handling; run `/rust-async-refactor` when changed code or affected callers touch async/blocking paths.
- Run `/rust-refactor` for full audits or when the scoped change affects duplication or complexity. A negative text search does not prove these concerns are absent. Use `/rust-best-practices` for a semantic idiom/API review.
- Run `/cryptography-review` for `crate/crypto/` changes and for algorithm selection, key lifecycle/policy, provider initialization, or FIPS-gate changes wherever they occur.
- Run `/security-review` for security-sensitive flows, auth, externally reachable data paths, FFI, or user-controlled rendering.
  Skip only a confirmed static presentation-only UI change with no dynamic data, auth/session, API, or sensitive-data behavior.
  A clean mechanical scan is never grounds to skip security review.
- Run `/kmip-compliance` for changed KMIP operations or protocol behavior. Run `/threat-model` when a trust boundary or security-relevant data flow changes; skip only in a confirmed incremental review with no such change.
- Explicit full, release, and pre-release gates override focused-scope skips. Report each inapplicable skill and its evidence; never claim measured token savings without usage data.
