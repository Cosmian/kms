---
name: ai-docs-audit
description: 'Semantic prompt audit of the AI instruction files and skills (AGENTS.md, CONTRIBUTING.md, .github/copilot-instructions.md, .github/instructions/, .github/skills/): contradictions, stale facts checked against the code, AGENTS.md vs copilot-instructions drift, duplicated rules, overlapping skill triggers, ambiguous rules and token bloat; ranked report. Use when AI instructions or skills change (sync rule 4.23), when reviewing such a diff, or with `all` for a full audit.'
---

# AI Docs Audit

Semantic audit of the files agents read as instructions. `mise run docs:check-ai` (C1–C8) checks structure; this skill checks meaning. A green validator is not evidence that the content is correct (`.github/skills/shared/orchestrator-contract.md` §4).

## Scope

- `/ai-docs-audit` — AI files changed on the branch: `git diff --name-only "$(git merge-base HEAD origin/develop)" -- AGENTS.md CONTRIBUTING.md .github/copilot-instructions.md .github/instructions .github/skills` plus untracked files under the same paths (`git ls-files --others --exclude-standard -- <same paths>`). Nothing in scope: report "nothing to audit" and stop.
- `/ai-docs-audit <paths>` — those files.
- `/ai-docs-audit all` — every file above.

Always read, as counterparts of the scope: `AGENTS.md` and `.github/copilot-instructions.md` (AGENTS.md is the full reference, copilot-instructions its summary), `.github/skills/README.md` (index and the "Rule ownership" table of canonical owners), and every file a scoped file links to or names as its owner.

## Step 1 — Deterministic baseline

Run `mise run docs:check-ai`. Record its errors as findings of phase P0 and do not re-check what C1–C8 cover (applyTo tables, frontmatter, index rows, skill command names, links, `.github/` paths, routing regex syntax, size caps, description length/trigger/duplicates).

## Step 2 — Semantic checks

Every finding cites `path:line` and quotes the text. Verify against the code before reporting; an unverified suspicion is not a finding.

| Phase | Check | How to verify |
|---|---|---|
| P1 Contradiction | Two rules an agent cannot both follow (different values, `always` vs `never`, different thresholds, versions or orders for the same thing). | Quote both; name which one the canonical owner says. |
| P2 Stale fact | Every concrete claim about the repo: path outside `.github/`, symbol, `mise run <task>` (file `.mise/tasks/<group>/<name>`), cargo alias (`.cargo/config.toml` `[alias]`), feature flag (crate `Cargo.toml`), CLI flag, `KMS_*` env var, config key, version (`crate/crypto/openssl_versions.json`, `ui/package.json`), count (rule ranges like `4.1–4.23`, phase counts, skill counts). | `read`/`grep`/`glob` the source of truth; quote it. |
| P3 Mirror drift | A cardinal rule (AGENTS.md §4) or workflow step (§5) missing from, or changed in meaning in, `.github/copilot-instructions.md`; a skill row in AGENTS.md §7 or copilot-instructions that says something different from the skill's own description. | Compare the two texts side by side. |
| P4 Duplication | The same normative rule stated in two or more files without one of them being the owner in `.github/skills/README.md` "Rule ownership" or the file the rule names. | Fix: keep it in the owner, replace the copy with a link. |
| P5 Trigger overlap | Two skill descriptions that claim the same trigger without saying which wins; a routing row (`## Automatic skill routing` in copilot-instructions) that matches prompts meant for another skill or misses its obvious prompts. | For each routing row of a scoped skill, test 2 prompts that must match and 1 sibling-skill prompt that must not, with the snippet below the table. |
| P6 Ambiguity | A rule with no observable done condition (`as needed`, `appropriate`, `be careful`), an undefined term, `should`/`must` mixed for the same rule, a dangling reference (`see above`, a section that no longer exists). | Propose the observable wording. |
| P7 Bloat | Inventories copied from code (`markdown.instructions.md`: link instead), generic knowledge any model has, the same paragraph in several always-loaded files. Weight: always-loaded (`AGENTS.md`, copilot-instructions, instruction files with broad `applyTo` such as `**/*.md`, `**/*.rs`) count more than on-demand skills. | Give size before/after in lines and `chars/4` tokens. |

Routing-row test (pass the regex exactly as written in the row):

```bash
python3 - '<regex>' '<prompt>' <<'EOF'
import re, sys
print(bool(re.search(sys.argv[1].replace('\\|', '|'), sys.argv[2], re.I)))
EOF
```

For `all`, the per-file phases (P2, P6, P7) may be delegated per file group (root files; `.github/instructions/`; skills a–l; skills m–z) through the harness's mechanism (contract §6); P1, P3, P4 and P5 need the cross-file view and run in the main agent.

## Step 3 — Report and fixes

Write `./review-YYYY-MM-DD/ai-docs-audit.md` in the contract §4 schema, phases P0–P7, severities:

- **High**: makes an agent do the wrong thing (P1, a P2 fact that leads to a failing command or wrong file, a P3 drift in a cardinal rule).
- **Medium**: P2 cosmetic staleness, P4, P5, P6.
- **Low**: P7, wording.

Fixes:

- Local run (no PR number): apply a fix only when it makes a file agree with the code (P2) or with its canonical owner (P3, P4) without changing what any rule requires; then rerun `mise run docs:check-ai`.
- Everything else — choosing between two contradicting rules, changing a threshold, any security, crypto, FIPS, KMIP, git-safety (hooks, force-push) or benchmark rule, rewriting a trigger — is `needs-human`: report it with the proposed text, do not apply it.
- Invoked from `/kms-pr-review` or with a PR number/URL: report only.
