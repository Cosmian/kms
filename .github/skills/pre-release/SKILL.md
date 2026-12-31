---
name: pre-release
description: 'Release readiness orchestrator: 9-phase gate per .github/skills/shared/orchestrator-contract.md. Each phase is a sub-agent (contract §6). Runs security, crypto, KMIP, threat-model, sync rules, changelog, release notes audits. Use before triggering release.yml.'
---

## Orchestrator Implementation

This skill implements the **Release Order phase list** defined in [`.github/skills/shared/orchestrator-contract.md`](../shared/orchestrator-contract.md) (phases 1–9).

Each phase below is delegated to a sub-agent per contract §6 (harness sub-agent tool, else inline). Where the harness supports routing:
- **Mechanical phases** (sync rules, deterministic checks) → cheap/fast routing (`smol`)
- **Reasoning phases** (security, crypto, standards, KMIP, threat-model, changelog, release notes) → reasoning routing (`slow`)

# Pre-Release Readiness Gate

Run this skill **before triggering `release.yml`**. It orchestrates all AI audit skills
in the correct order and produces a structured go/no-go report.

> **The `release.yml` workflow handles the deterministic part** (version bump, doc generation,
> Nix hash recompute, packaging CI, SBOM, git-flow finalization). This skill handles the
> judgment-based part that cannot be automated in CI.

## Step 0 — Determine release scope

```bash
git log --oneline $(git describe --tags --abbrev=0)..HEAD
git diff --stat $(git describe --tags --abbrev=0)..HEAD
```

Record: which crates changed, whether crypto/KMIP/auth/UI was touched, whether any
`non-fips` feature gate was added or removed.

## Step 1 — Sync rules audit

Invoke `/kms-sync-rules` with the full diff since the last tag.

Verify every applicable sub-rule (4.1–4.23) is satisfied. Block on any open item.

## Step 2 — Security review

Invoke `/security-review` on each changed area:

- `crate/server/src/core/operations/` if any KMIP operation changed
- `crate/server/src/middlewares/` if auth changed
- `crate/server/src/routes/` if any endpoint changed
- `crate/crypto/src/` if any crypto primitive changed

Block on any HIGH or CRITICAL finding.

## Step 3 — Cryptographic review (if crypto or algorithm selection changed)

Invoke `/cryptography-review` on `crate/crypto/src/`.

Skip if no file under `crate/crypto/` or `crate/server/src/openssl_providers.rs` changed.

Block on: disallowed algorithm added, missing `#[cfg(feature = "non-fips")]` gate,
incorrect key size, OpenSSL provider init bypassed, multi-standard compliance divergence.

## Step 4 — Standards review (if spec-level conformance is affected)

Invoke `/standards-review` on the changed areas.

Skip if the change is purely internal refactoring with no spec-level behavioral difference.

Block on: any 🔴 Violation (contradicts a MUST/SHALL requirement in a governing standard).

## Step 5 — KMIP compliance (if any KMIP operation added or modified)

Invoke `/kmip-compliance` for each changed operation.

Skip if no file under `crate/kmip/`, `crate/server/src/core/operations/`, or
`crate/server/src/core/operations/dispatch.rs` changed.

Block on: spec deviation, missing dispatch arm, missing access control check.

## Step 6 — Threat model update (if trust boundary or auth flow changed)

Invoke `/threat-model` in incremental mode if any of these changed:

- `crate/server/src/middlewares/`
- `crate/server/src/routes/`
- `crate/server/src/config/`
- Any HSM crate under `crate/hsm/`

Skip if only internal refactoring or test changes.

## Step 7 — Deterministic checks

Run locally to confirm CI will pass:

```bash
cargo clippy-all          # zero warnings required
cargo fmt --all           # no formatting drift
cargo test-fips           # workspace lib + integration tests (FIPS)
cargo test-non-fips       # workspace lib + integration tests (non-FIPS)
```

Both Cargo aliases run the library, binary and integration test targets, not `#[ignore]` tests or doc tests. For each affected area, also run the ignored or feature-gated tests that cover the change and record the suite and build variant. A non-FIPS run does not cover FIPS-specific behavior. Only the full `ckms` integration suite needs `non-fips` (`cargo test -p ckms --features non-fips`); without it the gated modules are skipped.

## Step 8 — CHANGELOG completeness

Invoke `/kms-changelog` (branch mode).

Verify `CHANGELOG/<branch>.md` covers every user-visible change:
public API signatures, CLI flags/output, config keys, default behavior,
supported algorithms, operator-visible error messages.

## Step 9 — Generate release notes

Invoke `/kms-release-notes <version>` (substitute the actual semver).

This creates or updates the `## [<version>]` entry in the root `CHANGELOG.md`,
then runs `/kms-changelog consolidate <version>` to merge the optional `Unreleased`
notes for this release and the `CHANGELOG/*.md` entries. Consolidation verifies
coverage before archiving the branch files. Review the entry before proceeding:

- All Breaking Changes are documented with a migration guide.
- Security section is present if any security fix was merged.
- No operator-visible change is missing.
- Every Security item concerns an issue present in the previous release (nothing introduced and fixed within this release).
- Every Security bullet cites a `COSMIAN-YYYY-NNN` id listed in `SECURITY.md`, and every id in the release entry of `CHANGELOG.md` is a link `[COSMIAN-YYYY-NNN](SECURITY.md#<anchor>)` whose anchor exists in the `SECURITY.md` table of contents (run the two checks of `/kms-changelog` Step C3).
- `CHANGELOG/` holds no top-level branch file (all archived in `CHANGELOG/<version>/`).

## Step 10 — Go / No-Go Report

Produce this exact report:

```markdown
## Pre-Release Readiness Report — v<X.Y.Z>

| Check | Status | Blocking findings |
|-------|--------|-------------------|
| Sync rules (4.1–4.23) | ✅ PASS / ❌ BLOCK | [list open items] |
| Security review | ✅ PASS / ❌ BLOCK | [HIGH/CRITICAL findings] |
| FIPS audit | ✅ PASS / ⏭ SKIPPED / ❌ BLOCK | [violations] |
| KMIP compliance | ✅ PASS / ⏭ SKIPPED / ❌ BLOCK | [spec deviations] |
| Threat model | ✅ PASS / ⏭ SKIPPED / ❌ BLOCK | [new unmitigated threats] |
| Clippy | ✅ PASS / ❌ BLOCK | [warning count] |
| Test suite (FIPS) | ✅ PASS / ❌ BLOCK | [failing tests] |
| Test suite (non-FIPS) | ✅ PASS / ❌ BLOCK | [failing tests] |
| CHANGELOG | ✅ PASS / ❌ BLOCK | [missing entries] |
| Release notes | ✅ PASS / ❌ BLOCK | [missing sections] |

### Verdict
**GO** — all checks pass. Trigger `release.yml` with inputs:
  - `old_version`: <previous X.Y.Z>
  - `new_version`: <X.Y.Z>

**NO-GO** — resolve blocking findings before release.
```

All ❌ BLOCK items must be resolved before triggering `release.yml`.
⏭ SKIPPED items are acceptable when the skip condition is confirmed.
