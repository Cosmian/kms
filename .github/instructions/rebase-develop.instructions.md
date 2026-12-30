---
name: 'Rebase onto develop'
description: 'Normative rules to bring a branch up to date with origin/develop: backup first, never rewrite pushed history without the user, submodule pointer and generated-file conflicts, semantic verification after the rebase'
applyTo: '.github/skills/rebase-develop/**'
---

# Rebase onto develop

Normative rules behind `/rebase-develop` (`.github/skills/rebase-develop/SKILL.md`). They sit on top of the force-push prohibition of `AGENTS.md` and of `ship-branch.instructions.md`.

## Decide whether to rebase at all

- A rebase rewrites every commit of the branch. If any of them is already on `origin/<branch>` (`git rev-list origin/<branch>..HEAD` shorter than `git rev-list origin/develop..HEAD`), publishing the result is a non-fast-forward push, and agents never force-push. In that case do not rebase silently: merge instead (`git merge --no-ff origin/develop`, conflicts resolved by the same rules below), or rebase only after the user has said so, and then stop before the push and hand the push decision back to the user.
- A branch that was never pushed, or a user request to rebase, are the cases where a rebase is fine. The request does not authorise a force-push.
- Work only on a clean tree. Unrelated local changes are stashed or left on another branch first, never carried into the rebase.

## Precautions (always, in this order)

1. `git fetch origin`, then record `git rev-parse HEAD` and `git rev-list --left-right --count origin/develop...HEAD`.
2. Create a local backup branch before touching history: `git branch backup/pre-rebase-<branch-slug>-<YYYYMMDD>`. Never delete it. Never push it.
3. List what comes in (`git log --oneline HEAD..origin/develop`) and which files both sides changed (`git diff --name-only $(git merge-base HEAD origin/develop) origin/develop` against the branch's own changed files). Anything touching the same files is a conflict candidate; read it before resolving.
4. `git rebase -i origin/develop` needs an editor. Agents run it non-interactively with `GIT_SEQUENCE_EDITOR=true git rebase -i origin/develop` (keeps every `pick`), or a prepared todo for `--autosquash`. Do not reorder, drop or squash commits without the user's approval; `git rebase --skip` is never used on a commit that holds work.
5. Never use `--no-verify`, `-X ours`/`-X theirs` or `--strategy-option` to make a conflict disappear: each conflict is read and resolved.

## Resolving conflicts

- Resolve in place, `git add`, `GIT_EDITOR=true git rebase --continue`. Keep both sides' intent: an import list or a match arm that both sides extended is merged, not replaced.
- **Submodule pointer (`test_data`, `kmip`)**: When the branch changed files under the old `test_data/vectors/` or `test_data/configs/`, run `mise run dev:migrate-test-data` instead: it moves them to `test_vectors/` / `test_configs/` and takes develop's pointer. Otherwise both sides moved the pointer. Do not pick one side (it silently drops the other side's vectors or specs). In the submodule, create a merge commit of the two commits, check that nothing of either side is missing: `comm -23 <(git ls-tree -r --name-only A | sort) <(git ls-tree -r --name-only M | sort)` must print nothing for A = each side and M = the merge, point the superproject at it with `git add <submodule>`. The submodule branch only moves forward: no force-push there either. Publishing that merge commit to the submodule remote is a push the user must be told about, because the superproject points at it.
- **Counts derived from `test_vectors/`** (vector counts in `crate/test_kms_server/README.md`, rule 4.10): the README is generated; after resolving any conflict under `test_vectors/`, run `mise run docs:sync-vectors` and stage the result. Never edit the counts by hand.
- **Bot files the branch does not change** (`nix/expected-hashes/`, SBOM reports, `[skip ci]` commits): take `origin/develop`'s version; never recompute a Nix hash by hand (sync rule 4.11).
- **Generated files the branch also changes** (for example `documentation/docs/configuration/log-reference.md`, CLI docs): taking develop's version would drop the branch's rows. Resolve the markers keeping both sides, then run the matching generator from the "Generated files" table of `docs.instructions.md` (for example `mise run docs:sync-logs`) and amend the result into the commit being replayed, so the file equals what the generator produces. A lock file the branch changed on purpose is re-resolved with the tool (`cargo update -p`/`pnpm install --lockfile-only`), not merged by hand.
- A conflict outside the files you understand, or more than a handful of conflicting commits, is a reason to stop and ask, not to guess.
- `rerere` may replay earlier resolutions (`Recorded preimage`); check them, they are not proof of correctness.

## Verify after the rebase (a clean rebase is not a correct one)

- Textual merges compile-break silently (a signature changed on `develop`, a test of the branch calls the old one). After the rebase run `cargo clippy-all`, then the tests of the branch's own areas and of the files `develop` changed (`cargo test -p <crate> --features non-fips -- <filter>`).
- Fix a break in a **new fixup commit** (`git commit --fixup=<sha-that-introduced-the-line>`), then `GIT_SEQUENCE_EDITOR=true git rebase -i --autosquash origin/develop`, so that every commit of the branch still builds. Never leave the repair only on top.
- Compare with the backup: `git range-diff origin/develop backup/<name> HEAD` (three arguments: it compares `origin/develop..backup` with `origin/develop..HEAD`; the symmetric `A...B` form would drag develop's new commits into both sides) and `git diff backup/<name> HEAD --stat` must show only develop's changes and the repairs. The commit count equals the backup's (plus fixups squashed away).
- Re-run the sync rules (`/kms-sync-rules`) and update the branch `CHANGELOG/<branch>.md` only if behaviour changed.

## Publish

- After a rebase of a pushed branch: stop. The rebased history can only be published to a NEW branch name with its own pull request. Never `--force` or `--force-with-lease`, and never follow git's "use git pull" hint after the rebase: it merges the old history back in. Report the old and new heads, that the branch has diverged from `origin/<branch>`, and the options (new branch and new PR, or the user force-pushes it themselves; the agent never does).
- A rebased branch that moved a submodule pointer needs the submodule merge commit pushed first (a plain fast-forward of the submodule branch), because the superproject points at it.
- After a merge instead of a rebase, or a rebase of a never-pushed branch: regular `git push` under `ship-branch.instructions.md` (hooks run, none bypassed).
- Keep the backup branch until the user confirms the result.
