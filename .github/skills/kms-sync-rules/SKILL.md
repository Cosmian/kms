---
name: kms-sync-rules
description: 'Run mise run dev:sync-rules to map changed files (git diff) to the applicable AGENTS.md synchronization sub-rules and missing companion files via .github/sync-map.toml, then apply each rule''s checklist. Use after every code change.'
---

# KMS Sync Rules (Auto-Detect)

Detect changed files and emit only the synchronization sub-rules that apply to your current changes.

## Step 1 — Run the map

`mise run dev:sync-rules` covers the branch since `origin/develop` plus uncommitted and untracked files. Use `--staged` for the index only and `--base <ref>` for another base. The path → rule map is `.github/sync-map.toml`, the only copy: edit it, never this skill, to change a trigger. The script prints each triggered rule with its instruction file (normative checklist) and skill, then the MISSING companion changes.

## Step 2 — Act

For each triggered rule, open its instruction file and apply its checklist. For 4.8, use the checklist below. Fix every MISSING item by changing the companion. Exempt only when the companion truly does not need to change, with a commit-message trailer `Sync-Exempt: <id> <reason>`. The CI job `sync-rules` fails the PR on any non-exempt MISSING item.

Heuristics the map cannot express:

- If any changed file is in `crate/server/src/middlewares/`, `crate/server/src/core/operations/`, or `crate/crypto/src/` **and** the change fixes a security bug that shipped in a tagged release → remind: **update `SECURITY.md`** with a `COSMIAN-YYYY-NNN` entry (`AGENTS.md` §5 step 5; a bug that never shipped gets no entry)
- Changed path triggers no rule of the map and `omp-jev-tools` is
  installed (OMP only — not available in VS Code Copilot Chat, Copilot CLI,
  or Copilot Cloud Agent): call `jev_route` with `options` set to the
  sub-rule numbers from the map (one short description per rule) to get a
  candidate rule plus an ACT/CONFIRM/ESCALATE gate. Treat ACT as a candidate
  to verify manually before emitting it; treat CONFIRM or ESCALATE as a
  reason to ask the user which rule applies instead of guessing. Without the
  tool, ask the user directly.

## Step 3 — Report

Output **only** the triggered rules and their checklists.

---

### Rule 4.8 — Non-FIPS gating across the stack

> Triggered by: non-fips feature changes detected in diff (heuristic, not a path — no instruction
> file exists because `applyTo` globs cannot match on diff content).

- [ ] Server implementation — `#[cfg(feature = "non-fips")]` at **function/module level**, not inline
- [ ] `crate/server/src/start_kms_server.rs` — scope registered through two functions with opposite `#[cfg]`, never a `#[cfg(feature = "non-fips")] { ... }` block (existing blocks are legacy: fix the one you touch)
- [ ] `crate/server/src/core/operations/dispatch.rs` — dispatch arm gated if needed
- [ ] CLI actions — `#[cfg(feature = "non-fips")]` on module or function
- [ ] WASM bindings — `#[cfg(feature = "non-fips")]` on exported function
- [ ] UI — menu items hidden via the `isFips` option in `getMenuItems` (`ui/src/menuItems.tsx`) and routes guarded with `<NonFipsRoute />` (`ui/src/components/layout/NonFipsRoute.tsx`)
- [ ] E2E tests — `test.skip(FIPS_MODE, "non-fips only")` with `const FIPS_MODE = process.env.PLAYWRIGHT_FIPS_MODE === "true"` in Playwright specs
- [ ] Test vectors — placed in `test_vectors/non-fips/` or `non_fips = true` in its `manifest.toml` (`build.rs` adds the cfg)
