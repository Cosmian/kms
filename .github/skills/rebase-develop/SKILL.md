---
name: rebase-develop
description: 'Bring the current branch up to date with origin/develop with `git rebase -i`: backup branch first, non-interactive rebase, conflict resolution (submodule pointers, generated files), post-rebase build and test, no force-push. Use when asked to rebase on develop, update a branch from develop, or fix a branch that is behind develop.'
---

# Rebase on develop

Normative rules: `.github/instructions/rebase-develop.instructions.md` (read it first). This skill never force-pushes, never drops a commit, never bypasses a hook.

## When to Use

- "Rebase on develop", "update my branch from develop", "git rebase -i origin/develop and fix it".
- The branch is behind `origin/develop` and its PR cannot merge, or CI needs develop's fixes.
- Not for: bringing develop into a branch other people have pulled (merge instead), or publishing (that is `/ship-branch`).

## Step 1 — Inspect and decide

```bash
git status --porcelain                      # must be empty; otherwise stop
git fetch origin
B=$(git branch --show-current)
git rev-list --left-right --count origin/develop...HEAD    # behind  ahead
git rev-list --count origin/$B..HEAD 2>/dev/null           # unpushed commits
git log --oneline HEAD..origin/develop
```

- Behind 0 → nothing to do, report.
- Branch pushed (`origin/$B` exists and holds commits not in `origin/develop`): a rebase makes the branch diverge and the push would need a force-push, which is forbidden. Tell the user in one line, and unless they explicitly asked for the rebase, switch to `git merge --no-ff origin/develop` and the same conflict rules. If they asked for the rebase, do it, then stop before the push (Step 6).

## Step 2 — Backup

```bash
git branch backup/pre-rebase-${B//\//-}-$(date +%Y%m%d)   # local only, never deleted, never pushed
```

## Step 3 — Rebase (non-interactive `-i`)

```bash
GIT_SEQUENCE_EDITOR=true git rebase -i origin/develop
```

Every `pick` is kept. On `CONFLICT`: `git status --short | grep -E '^(UU|AA|DU|UD)'`, read each conflict with its two sides (`git diff` for text, `git ls-files -u` for a submodule), resolve per the instruction file, `git add <paths>`, `GIT_EDITOR=true git rebase --continue`. Repeat until `Successfully rebased`.

Conflict kinds seen on this repo:

| Conflict | Resolution |
|---|---|
| Import list or match both sides extended | Keep the union (the `use` of both). |
| `test_data` pointer (both moved) | When the branch changed files under the old `test_data/vectors/` or `test_data/configs/`, run `mise run dev:migrate-test-data` instead: it moves them to `test_vectors/` / `test_configs/` and takes develop's pointer. Otherwise: merge commit in the submodule of both pointers; check `comm -23 <(git ls-tree -r --name-only A \| sort) <(git ls-tree -r --name-only M \| sort)` is empty for each side A; `git add test_data`. |
| `crate/test_kms_server/README.md` (generated) | After resolving any conflict under `test_vectors/`, run `mise run docs:sync-vectors` and stage the result; never edit counts by hand. |
| `nix/expected-hashes/**`, SBOM, `[skip ci]` bot files the branch does not touch | Take develop's file. |
| Generated file the branch also changes (`log-reference.md`, CLI docs) | Keep both sides, run the generator from `docs.instructions.md` (e.g. `mise run docs:sync-logs`), amend into the replayed commit. Never take develop's version: it drops the branch's rows. |
| Anything you cannot explain | `git rebase --abort`, report, ask. |

## Step 4 — Make it build

A clean rebase can still break the build. Always:

```bash
cargo clippy-all
cargo test -p <crate> --features non-fips -- <filters for the branch's areas and develop's changed areas>
```

Repair each break as a fixup of the commit that introduced the broken line, then squash it in place:

```bash
git commit --fixup=<sha> -- <path>
GIT_SEQUENCE_EDITOR=true git rebase -i --autosquash origin/develop
```

## Step 5 — Compare with the backup

```bash
git range-diff origin/develop backup/<name> HEAD | head -80   # three arguments, not A...B
git diff backup/<name> HEAD --stat | tail -3
git log --oneline origin/develop..HEAD | wc -l        # equals the backup's count
```

The difference must be develop's changes plus the repairs, nothing else.

## Step 6 — Hand over

Report: backup branch name, old head, new head, conflicts and how each was resolved, submodule commits created (and whether they are pushed), checks run with results, and the divergence from `origin/<branch>` with the options (new branch name + new PR, or the user force-pushes). Do not push a diverged branch, and do not follow git's "use git pull" hint (it merges the old history back in): a rebased pushed branch goes to a new branch name with its own PR. For a never-pushed branch or a merge, continue with `/ship-branch`.
