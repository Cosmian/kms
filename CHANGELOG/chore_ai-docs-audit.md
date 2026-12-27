## Build

- AI instruction validator (`mise run docs:check-ai`, pre-commit `check-ai-docs`, CI): new check C8 fails on line caps for `AGENTS.md`, `.github/copilot-instructions.md`, skills and instruction files, skill descriptions longer than 1024 characters or without a "Use when/before/after/whenever" trigger, and near-duplicate skill descriptions.

## Documentation

- New `/ai-docs-audit` skill: semantic audit of the AI instruction files and skills (contradictions, stale facts checked against the code, `AGENTS.md` / copilot-instructions drift, duplicated rules, overlapping triggers, ambiguity, bloat). Sync rule 4.23 and `/kms-pr-review` request it when those files change. A first full run fixed stale paths, APIs and commands in several skills, `AGENTS.md` and `CONTRIBUTING.md`.
