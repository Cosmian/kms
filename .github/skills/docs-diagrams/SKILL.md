---
name: docs-diagrams
description: 'Add the introduction SVG diagram (and sequence diagrams where flows exist) to mdBook pages under documentation/docs/. Use when a page lacks a diagram before its first ## heading, or when writing a new documentation page.'
---

# Docs diagrams: introduction + sequence SVG per page

Usage: `/docs-diagrams [page.md | dir | all]`

Rules (contract, naming, palette, components): `.github/instructions/diagrams.instructions.md`, section "Page diagram sequence". Read it first, plus two reference diagrams it lists.

## Single page

1. **Worklist**: `python3 .mise/scripts/docs/check_svg_diagrams.py --coverage <page.md|dir>` lists the pages with no introduction diagram and no exemption marker. Generated pages are skipped automatically.
2. **Facts**: read the page and the code or config it documents. List every component, protocol, port, route, algorithm and step order the diagram will show. Nothing is invented: a fact not on the page or in the code stays out.
3. **Decide**:
   - Overview (`<page_stem>_overview.svg`): actors, ckms/clients, KMS, storage, HSM, external services, trust zones, protocols/ports the page names. If an architecture diagram already sits lower on the page, move its embed to the introduction (only when the prose around it does not depend on its position) instead of drawing a second one.
   - Sequence diagram per distinct interaction flow (≥ 2 parties, ≥ 3 messages), embedded in the section describing the flow, after its first paragraph. Skip when a diagram of that flow exists or the flow is a single call.
   - Nothing to draw (pure tables, link lists, audit/SBOM reports) or the diagram would only repeat the section's shared overview: add `<!-- diagrams: none: <reason> -->` before the first `##`.
4. **Draw** per `diagrams.instructions.md`; embed with `![<SVG title>](diagrams/<file>.svg)` between blank lines; prose is not changed. Sequence diagrams: run `python3 .mise/scripts/docs/number_sequence_steps.py <file.svg>` after drawing; never hand-place step badges.
5. **Check** each page:

```bash
python3 .mise/scripts/docs/number_sequence_steps.py --check documentation/docs/<dir>/diagrams/<file>.svg   # sequence diagrams only
python3 .mise/scripts/docs/check_svg_diagrams.py documentation/docs/<page>.md
rsvg-convert -w 1640 documentation/docs/<dir>/diagrams/<file>.svg -o /tmp/<file>.png
```

Read the PNG as an image; fix overflow, overlaps, edges crossing nodes, arrows not ending on a border; re-render until clean.

## Batch (directory or `all`)

Parent: run `--coverage`, split the worklist into slices of ≤ 12 pages per directory, one `task` subagent per slice. Each subagent receives: the contract (this file + the "Page diagram sequence" section), its page list, the exact check commands, and the rule to touch only its pages and their `diagrams/` folder (never `SUMMARY.md`, generated pages or other slices). Subagents skip builds; they run steps 1-5 for their pages.

Parent after the subagents return: rerun `--coverage` on the scope, run the default `check_svg_diagrams.py` (orphans, all SVG rules), render a contact sheet of the new diagrams and review it, then `mise run docs:mdbook-build` once.

## Done

`check_svg_diagrams.py --coverage <scope>` exits 0 and the default check prints OK.
