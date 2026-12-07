---
name: 'SVG Diagrams'
description: 'Hand-authored SVG diagrams for the mdBook docs: design tokens, layout rules, accessibility, self-contained SVG, render check'
applyTo: 'documentation/docs/**/diagrams/*.svg,documentation/diagram-kit/**,.mise/scripts/bench/architecture/*.svg'
---

# SVG diagrams for the mdBook

Every diagram of `documentation/docs/` is a hand-authored SVG file; the SVG is the source of truth.
Mermaid is not used in this book (see `mermaid.instructions.md` for Markdown outside `documentation/docs/`).

## Files and embedding

- One diagram = one file `<page_dir>/diagrams/<page_stem>_<slug>.svg`. `<page_stem>` is the page file name without `.md` and without a leading `_`; `<slug>` is 1–4 lowercase words joined by `-` (`tickets_server-checks.svg`). The folder is always named `diagrams/` (never `drawings/`, which holds draw.io exports).
- In the page, the whole Mermaid fence is replaced by one line surrounded by blank lines: `![<same text as the SVG <title>>](diagrams/<file>.svg)`. Prose around the block is not changed.
- Root element: `<svg xmlns="http://www.w3.org/2000/svg" width="W" height="H" viewBox="0 0 W H" role="img" aria-labelledby="t d">`, first child `<title id="t">` (≤ 80 chars, same text as the Markdown alt), second child `<desc id="d">` (1–3 sentences: actors, order of steps, outcome).
- `W` ≤ 820 (the content column is 820 px, so the diagram renders 1:1). `W` up to 960 only for sequence diagrams with ≥ 7 participants. `H` free. Integer pixel values, no units.
- Self-contained: no `<script>`, `<foreignObject>`, `<image>`, event attributes (`on*`), external `href`/`xlink:href` (only `#id`), `@import`, web fonts or `url(http…)`. `<foreignObject>` is also unsupported by `rsvg-convert`, which the PDF build uses.
- Transparent background (no full-canvas rect). The dark theme shows `.content img` on a `#f6f8fa` card (`documentation/theme/css/eviden.css`): design for a light surface only.
- Structure: `<defs>` (one `<style>`, markers, shadow filter, icon `<symbol>`s actually used), then `<g id="zones">`, `<g id="edges">`, `<g id="nodes">`, `<g id="labels">`. Use the CSS classes of the shared `<style>` block instead of repeating presentation attributes. 2-space indentation, one element per line, final newline, no editor metadata, no comments except a first-line `<!-- Source of truth: hand-authored, see .github/instructions/diagrams.instructions.md -->`.

## Typography

- `font-family: Inter, "Segoe UI", "Helvetica Neue", Arial, sans-serif` on the root via the `.d` class.
- Node title 14 px weight 600, ink `#1a1a1a`; node secondary line 12.5 px weight 400, muted `#57606a`; edge/message label 13 px weight 500; zone label 12 px weight 700 uppercase, `letter-spacing: .06em`; notes 12.5 px. Nothing below 12 px.
- Text never auto-wraps: break lines by hand with `<tspan x="…" dy="16">` (line pitch 16 px at 12.5–14 px). Width budget: 7.6 px per character at 14 px/600, 6.9 px at 13 px, 6.6 px at 12.5 px; a box is at least `chars × budget + 28` px wide (+ 26 px when it carries an icon). Max 5 lines per box; detail that does not fit stays in the page prose.
- `text-anchor="middle"` for centered labels; `dominant-baseline` is not used (inconsistent in rsvg): place baselines with explicit `y`.
- Cryptographic notation: write an output as the operation that produces it (`c = E_kek_pk(T)`, `K = KDF(ECDH(eph, transport_pk))`, `E^-1`, `KW`, `KWP` and their unwraps), with the key as a subscript and an inverse as an exponent; key names follow `hsm_support/tagging.md` (`kek` private, `kek_pk` public). Draw them with an offset `<tspan dy="4">` (subscript) or `<tspan dy="-5">` (exponent) followed by a tspan with the opposite `dy` to return to the baseline; never `baseline-shift`, which Chromium and rsvg render differently; same font size as the line (nothing below 12 px), never inside `<title>` or `<desc>` (plain text there). A subscript drops about 4 px below the baseline and an exponent rises about 5 px, so budget it: at least 10 px between the baseline of a line carrying a subscript and the bottom edge of its box, pill or note (6 px otherwise); make the box, pill (about 30 px) or note taller rather than moving text into the title; `check_svg_diagrams.py` fails a subscript line with less than 10 px below its baseline; line pitch 20 px, not 16, after a line that carries a subscript or exponent; a subscript must never touch the next line or a border. The same rule applies to generated diagrams: their generator scripts must apply it.

## Palette (roles; tint = fill, stroke = 1.5 px border and accent)

|Role|Stroke / accent|Tint fill|Used for|
|---|---|---|---|
|KMS (Eviden)|`#f14611`|`#fff1ec`|KMS server, KMS-owned components, primary data path|
|Client / caller|`#1565c0`|`#e8f0fb`|users, CLIs, apps, SDKs, external callers|
|Storage|`#2b8a94`|`#e6f3f5`|databases, caches, files, object stores|
|Hardware / trust anchor|`#37474f`|`#eceff1`|HSMs, smartcards, TPMs, offline roots, CAs|
|Third party / cloud|`#6e7781`|`#f6f8fa`|cloud services, external IdPs, OS, other vendors|
|Success|`#1a7f37`|`#e9f7ec`|accepted, OK, yes branches|
|Error / reject|`#cf222e`|`#ffebe9`|rejected, failure, no branches|
|Warning / note|`#9a6700` / border `#d4a72c`|`#fff8c5`|notes, caveats|
|Neutral lines|`#57606a` edges, `#8c959f` dashed lifelines/zones, `#d0d7de` borders|`#ffffff`|—|

When the Mermaid source used `classDef`/`style` colors, map each class to the role above that matches what the node is, not to the old hex value.

## Shared `<style>` block (copy, keep only used classes)

```css
.d{font-family:Inter,"Segoe UI","Helvetica Neue",Arial,sans-serif;fill:#1a1a1a}
.node{stroke-width:1.5;rx:10}
.t{font-size:14px;font-weight:600}
.s{font-size:12.5px;fill:#57606a}
.lbl{font-size:13px;font-weight:500}
.zone{fill-opacity:.45;stroke-dasharray:6 4;stroke-width:1.5}
.zl{font-size:12px;font-weight:700;letter-spacing:.06em}
.edge{fill:none;stroke:#57606a;stroke-width:1.6}
.ret{stroke-dasharray:5 4}
.hot{stroke:#f14611;stroke-width:2}
.pill{fill:#fff;stroke:#d0d7de}
.life{stroke:#8c959f;stroke-dasharray:4 4}
.note{fill:#fff8c5;stroke:#d4a72c}
```

`rx` in CSS is not honoured by rsvg: also set `rx="10"` as an attribute on node rects. `text-transform` is not honoured by rsvg either: write zone labels in uppercase in the source text.

## Components

- Node: rounded rect `rx=10`, tint fill, role stroke, drop shadow `filter="url(#sh)"` defined as `feGaussianBlur stdDeviation=1.5` on `SourceAlpha` + `feOffset dy=1` + `feComponentTransfer` alpha `slope=.18` + `feMerge` (not `feDropShadow`). A 4 px role-colored top band (rect clipped to the node) on participant headers and on the primary nodes of architecture diagrams. Icon (20×20, `<use href="#i-…">`) left of the title when the node is one of the icon kinds.
- Zone (Mermaid `subgraph`): rounded rect `rx=14`, class `zone`, fill = role tint, stroke = role accent, label top-left inside the zone (12 px inset) in the role accent color, class `zl`. Trust boundaries / network perimeters use the KMS orange dashed stroke.
- Decision (Mermaid `{…}`): diamond, white fill, `#1565c0` stroke, at most 3 short lines inside; outgoing labels as pills: yes = success colors, no = error colors.
- Terminal outcomes: rounded rect `rx=18` with success or error role colors.
- Edges: orthogonal polylines with 8 px rounded corners (`Q` segments), class `edge`, arrowhead marker `#ah` (filled triangle 9×8, `markerUnits="userSpaceOnUse"`, `orient="auto"`, fill `#57606a`); the primary data path uses class `hot` and marker `#ah-hot` (fill `#f14611`). Dashed (`ret`) for returns, async or optional. Edge labels sit on a `pill` (rect `rx=9`, 4 px vertical / 8 px horizontal padding) centered on the segment; edges never cross labels or nodes.
- Step badges: circle r=10, fill `#f14611`, white 12 px/700 digit (`.num{font-size:12px;font-weight:700;fill:#fff}`). Mandatory on sequence diagrams (see Sequence diagrams); optional on other diagrams, used for numbered labels (`1.`, `①`) or a clear ordered flow described as steps in the prose.
- Legend: only when colors encode something not obvious from labels; bottom-right, 12.5 px.

## Sequence diagrams

- Participant header cards at the top: 52 px high, width = max(130, text budget), 4 px top band in the role color, icon + name, optional second line muted. Repeat the header row at the bottom only when the diagram is taller than 900 px.
- Lifelines: class `life`, from card bottom to the last message + 24 px. Activation bars 10 px wide, role tint fill, role stroke, when the source had `activate`/`+`/`-` or a request/response pair spans the participant's work.
- Messages: 44 px vertical pitch; label centered above the arrow (13 px), up to 2 lines; sync = solid `edge` + `#ah`; reply (`-->>`) = `edge ret` + open arrowhead `#ah-open`; self-message = 36 px wide loop on the right of the lifeline. Every message carries a step badge (mandatory): circle r=10 fill `#f14611` on the arrow's y, centre 22 px outside the source lifeline on the side away from the target (self-message: 22 px left of the lifeline), white `.num` digit at y+4, numbered 1..n top to bottom, continuous across frames and notes; no `1.` prefix in labels. Never hand-place badges: run `python3 .mise/scripts/docs/number_sequence_steps.py <file.svg>` after drawing or editing messages (it also moves a label that collides with its badge); `check_svg_diagrams.py` rejects a sequence diagram whose badge count differs from its message count.
- `Note over/left of/right of`: class `note` rect `rx=6` spanning the named lifelines, 12.5 px text, up to 3 lines.
- `alt`/`opt`/`loop`/`par`/`critical`/`break`/`rect`: frame rect stroke `#8c959f` 1.2 px, white fill at 0 opacity; top-left tab (pentagon) with the keyword uppercase bold 12 px, guard text `[like this]` 12.5 px muted right of it; `else` separators dashed with their guard text.

## Icon kit

`documentation/diagram-kit/icons.svg` is the only icon source; copy the `<symbol>` elements you use into the diagram's `<defs>` unchanged. Ids: `i-user`, `i-terminal`, `i-app`, `i-server`, `i-kms`, `i-db`, `i-cache`, `i-hsm`, `i-smartcard`, `i-key`, `i-lock`, `i-cert`, `i-cloud`, `i-shield`, `i-gear`, `i-lb` (load balancer), `i-doc`, `i-clock`, `i-k8s` (generic container/pod, not the Kubernetes logo), `i-network`.

Assign: people → `i-user`; ckms/CLI/shell → `i-terminal`; applications/SDKs/agents → `i-app`; KMS server → `i-kms`; other servers/services → `i-server`; DB → `i-db`; cache → `i-cache`; HSM → `i-hsm`; tokens/smartcards/YubiKeys → `i-smartcard`; keys → `i-key`; certificates/CA → `i-cert`; cloud providers → `i-cloud`; IdP/auth → `i-shield`; HAProxy/LB → `i-lb`; files/JWE/JWT payloads → `i-doc`; schedulers/timers → `i-clock`; pods/containers → `i-k8s`.

## Content fidelity

- Every node, edge, edge label, participant, message, note, guard and frame of the Mermaid source appears in the SVG with the same meaning and order. Wording may change only to fix typos or to shorten a label whose detail is already in the adjacent prose.
- Richness comes from hierarchy, icons, zones, color roles, step badges, protocol pills, activation bars and notes. Never add a fact (protocol, port, algorithm, component) that is not in the Mermaid source or the same page's text.
- Reuse no product logos or third-party icons; icons come only from the kit.

## Check before finishing (each diagram)

```bash
python3 .mise/scripts/docs/check_svg_diagrams.py documentation/docs/<page>.md
rsvg-convert -w 1640 documentation/docs/<dir>/diagrams/<file>.svg -o /tmp/<file>.png
```

Open the PNG (read it as an image) and fix: text overflowing or touching its box, labels overlapping edges or other labels, edges crossing nodes, arrows not ending on a box border, inconsistent spacing (grid of 8 px), more than one orphan line in a box. Re-render until clean. Render at `-w 3200` and inspect every line that carries a subscript or exponent: nothing may touch a border, a pill edge or the next line.

## Reference diagrams

Open these before drawing; match their look.

- `documentation/docs/kmip_support/diagrams/tickets_login-flow.svg` (sequence, step badges, activation bars, note)
- `documentation/docs/kmip_support/diagrams/tickets_with-without.svg` (two zones, left-to-right flow)
- `documentation/docs/kmip_support/diagrams/tickets_server-checks.svg` (decision flowchart, yes/no pills, error outcomes)
- `documentation/docs/kmip_support/diagrams/tickets_ticket-decision.svg` (decision flowchart, branches left and right)
- `documentation/docs/installation/diagrams/high_availability_mode_overview.svg` (architecture, zone, icons, fan-out and fan-in)
- `documentation/docs/installation/diagrams/high_availability_mode_profile-chooser.svg` (large decision tree)
- `documentation/docs/installation/diagrams/high_availability_mode_cloud-lb.svg` (top-down architecture, primary path)
- `documentation/docs/installation/diagrams/high_availability_mode_keepalived.svg` (dashed edges, active and standby roles)
- `documentation/docs/installation/diagrams/high_availability_mode_multi-region.svg` (orange perimeter zones, double-headed replication edge)

## Page diagram sequence

Every page of `documentation/docs/` follows this contract; `/docs-diagrams` applies it.

1. **Introduction diagram (mandatory)**: placed after the H1 and the intro paragraph(s), before the first `##`. It is the architecture overview of the page topic: actors, ckms/clients, KMS, storage, HSM, external services, trust zones, and the protocols/ports the page names. File `<page_stem>_overview.svg`, embedded as in "Files and embedding". When an architecture diagram already exists lower on the page, move its embed to the introduction instead of drawing a second one (only when the prose around it does not depend on its position).
2. **Sequence diagram(s), when appropriate**: one per distinct interaction flow the page describes (≥ 2 parties, ≥ 3 messages: login, enrollment, wrap/unwrap, KMIP request handling, rotation…), embedded in the section describing the flow, after its first paragraph. Skip when the flow is a single call or a sequence diagram of that flow already exists.
3. **Exemption**: a page with nothing to draw (pure tables, lists of links, audit/SBOM reports), or whose diagram would only repeat the section's shared overview, carries `<!-- diagrams: none: <reason> -->` before the first `##`. Generated pages (`SUMMARY.md`, the docs pages of the "Generated files" table of `docs.instructions.md`) are exempt automatically; their generators own the layout (benchmark reports: `.mise/scripts/bench/plot_version_compare.py` puts the architecture diagram in the introduction).
4. **Fidelity**: every fact (component, protocol, port, route, algorithm, step order) comes from the page or the code it documents; nothing invented.
5. **Check**: `python3 .mise/scripts/docs/check_svg_diagrams.py --coverage [page.md | dir]` lists the pages that break rule 1 or 3 (headings inside code fences are ignored); exit 1 when any.
