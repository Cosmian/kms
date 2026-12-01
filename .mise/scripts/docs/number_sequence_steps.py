#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Give every message of the SVG sequence diagrams the standard step badge.

Usage: number_sequence_steps.py [--check] [file.svg ...]

Without file arguments every SVG under ``documentation/docs`` that draws
lifelines (``class="life"``) is processed. Rules (the single source of truth is
.github/instructions/diagrams.instructions.md, "Sequence diagrams"):

- one badge per ``<path class="edge...">`` message: red circle r=10 plus a white
  ``.num`` digit, numbered 1..n by ascending y (ties: left to right);
- centre on the arrow's y, 22 px outside the source lifeline, on the side away
  from the target (rightward and self-messages: left; leftward: right);
- badges live in ``<g id="labels">``, after the label text of their message;
- numeric ``1. `` prefixes of message labels are removed.

Existing badges are removed and recomputed, so the script is idempotent.
``--check`` writes nothing and exits 1 when a file would change.
"""

from __future__ import annotations

import html
import re
import sys
from pathlib import Path

DOCS = Path(__file__).resolve().parents[3] / 'documentation' / 'docs'
OFFSET = 22
LABEL_REACH = 40  # a label belongs to the message when its text sits at most this far above the arrow
LOOP_REACH = 30  # self-message labels sit beside the loop, below its start
NUM_CSS = '.num{font-size:12px;font-weight:700;fill:#fff}'

EDGE_RE = re.compile(r'<path class="edge[^"]*" d="([^"]+)"')
NUM_RE = re.compile(r'-?\d+(?:\.\d+)?')
BADGE_CIRCLE_RE = re.compile(r'\s*<circle [^>]*r="10"[^>]*/>\s*$')
NUM_TEXT_RE = re.compile(r'\s*<text class="num"[^>]*>[^<]*</text>\s*$')
TEXT_Y_RE = re.compile(r'<text [^>]*\by="(-?[\d.]+)"')
LBL_PREFIX_RE = re.compile(r'(<text class="lbl"[^>]*>)\d+[a-z]?[.)]\s+')
CHAR_W = 6.8  # average glyph width at 13px, used only to detect badge/label collisions
NUM_RULE_RE = re.compile(r'\.num\s*\{[^}]*\}')


def fmt(v: float) -> str:
    return str(int(v)) if v == int(v) else f"{v:.2f}".rstrip('0').rstrip('.')


def messages(text: str) -> list[tuple[float, float, float, bool]]:
    """(y, x_start, x_end, is_self) of every message path."""
    found = []
    for d in EDGE_RE.findall(text):
        nums = [float(n) for n in NUM_RE.findall(d)]
        x1, y1 = nums[0], nums[1]
        x_end = nums[-1] if re.search(r'H\s*-?[\d.]+\s*$', d) else nums[-2]
        found.append((y1, x1, x_end, abs(x1 - x_end) < 4))
    return found


def text_blocks(lines: list[str]) -> list[tuple[int, int]]:
    """(first, last) line index of every ``<text>`` element except the badge digits."""
    blocks, i = [], 0
    while i < len(lines):
        if lines[i].lstrip().startswith('<text ') and 'class="num"' not in lines[i]:
            j = i
            while '</text>' not in lines[j] and j + 1 < len(lines):
                j += 1
            blocks.append((i, j))
            i = j
        i += 1
    return blocks


def text_boxes(lines: list[str]) -> list[tuple[float, float, float, float]]:
    """Approximate (x0, x1, y0, y1) boxes of the label texts, tspan lines included."""
    boxes = []
    for i, j in text_blocks(lines):
        blob = ''.join(lines[i : j + 1])
        a = dict(
            re.findall(r'([\w-]+)="([^"]*)"', re.match(r'\s*<text ([^>]*)>', blob)[1])
        )
        rows = re.findall(r'<tspan[^>]*>([^<]*)</tspan>', blob) or [
            re.sub(r'<[^>]*>', '', blob)
        ]
        if 'x' not in a or 'y' not in a:
            continue
        w, x, y = (
            max(len(html.unescape(r)) for r in rows) * CHAR_W,
            float(a['x']),
            float(a['y']),
        )
        x0 = {'middle': x - w / 2, 'end': x - w}.get(a.get('text-anchor'), x)
        boxes.append((x0, x0 + w, y - 10, y + 16 * (len(rows) - 1) + 3))
    return boxes


def labels_span(lines: list[str]) -> tuple[int, int]:
    """Index of the ``<g id="labels">`` line and of its closing ``</g>``."""
    start = next((i for i, ln in enumerate(lines) if '<g id="labels"' in ln), -1)
    if start < 0:
        raise ValueError('no <g id="labels"> group')
    indent = lines[start][: len(lines[start]) - len(lines[start].lstrip())]
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == f"{indent}</g>")
    return start, end


def shift(line: str, attr: str, delta: float) -> str:
    return re.sub(
        rf'\b{attr}="(-?[\d.]+)"',
        lambda m: f'{attr}="{fmt(float(m.group(1)) + delta)}"',
        line,
        count=1,
    )


def make_room(kept: list[str], x: float, y: float, is_self: bool) -> None:
    """Clear the badge at (x, y): self-message labels (right-anchored) move left of it, others 6 px up."""

    def attr(ln: str, name: str) -> float:
        return float(re.search(rf'\b{name}="(-?[\d.]+)"', ln).group(1))

    def near(ln: str) -> bool:
        return (
            y - LABEL_REACH - 16 <= attr(ln, 'y') <= y + (LOOP_REACH if is_self else 0)
        )

    bg = [
        i
        for i, ln in enumerate(kept)
        if ln.lstrip().startswith('<rect') and 'fill="#fff"' in ln and near(ln)
    ]
    blocks = [
        (i, j)
        for i, j in text_blocks(kept)
        if 'class="lbl"' in kept[i] and near(kept[i])
    ]
    if not is_self:
        for i in bg + [i for i, _ in blocks]:
            kept[i] = shift(kept[i], 'y', -6)
        return
    ends = [(i, j) for i, j in blocks if 'text-anchor="end"' in kept[i]]
    delta = max((attr(kept[i], 'x') - (x - 12) for i, _ in ends), default=0)
    if delta <= 0:
        return
    for i in bg + [k for i, j in ends for k in range(i, j + 1)]:
        kept[i] = shift(kept[i], 'x', -delta)


def normalize(text: str, name: str = '') -> tuple[str, int, int]:
    """Return (new text, messages, badges before)."""
    msgs = messages(text)
    width = float(re.search(r'viewBox="0 0 (\d+)', text).group(1))
    if not msgs:
        raise ValueError("no <path class=\"edge\"> message found")
    lines = text.split('\n')
    start, end = labels_span(lines)
    body = lines[start + 1 : end]
    kept: list[str] = []
    before = 0
    for ln in body:
        if NUM_TEXT_RE.fullmatch(ln):
            before += 1
            continue
        kept.append(LBL_PREFIX_RE.sub(r'\1', ln))
    # drop the circles that preceded the removed digits (a badge circle is never anything else in labels)
    kept = [ln for ln in kept if not BADGE_CIRCLE_RE.fullmatch(ln)]

    boxes = text_boxes(kept)
    item_indent = re.match(r'\s*', body[0]).group() if body else '    '
    inserts: list[tuple[int, int, list[str]]] = []
    for n, (y, x1, x2, is_self) in enumerate(
        sorted(msgs, key=lambda m: (m[0], m[1])), 1
    ):
        x = x1 + OFFSET if x2 < x1 - 4 else x1 - OFFSET
        hit = lambda cx: any(
            cx + 10 > a and cx - 10 < b and y + 10 > c and y - 10 < d
            for a, b, c, d in boxes
        )  # noqa: E731
        if hit(x):  # a label covers the badge: move the label, never the badge
            make_room(kept, x, y, is_self)
            boxes = text_boxes(kept)
            if hit(x):
                print(
                    f"{name}: warning: badge {n} (y={fmt(y)}) overlaps a label; nudge the label by hand",
                    file=sys.stderr,
                )
        if not 10 <= x <= width - 10:
            print(
                f"{name}: warning: badge {n} at x={fmt(x)} leaves the viewBox",
                file=sys.stderr,
            )
        pair = [
            f'{item_indent}<circle cx="{fmt(x)}" cy="{fmt(y)}" r="10" fill="#f14611"/>',
            f'{item_indent}<text class="num" x="{fmt(x)}" y="{fmt(y + 4)}" text-anchor="middle">{n}</text>',
        ]
        at = len(kept)
        for i, ln in enumerate(kept):
            m = TEXT_Y_RE.search(ln)
            if m and y - LABEL_REACH <= float(m.group(1)) <= y + (
                LOOP_REACH if is_self else 0
            ):
                at = i + 1
                while '</text>' not in kept[at - 1] and at < len(
                    kept
                ):  # multi-line <text>: insert after its closing tag
                    at += 1
        inserts.append((at, n, pair))
    out: list[str] = []
    pending = sorted(inserts)
    for i in range(len(kept) + 1):
        for at, _, pair in pending:
            if at == i:
                out += pair
        if i < len(kept):
            out.append(kept[i])
    lines[start + 1 : end] = out
    new = '\n'.join(lines)

    if NUM_RULE_RE.search(new):
        new = NUM_RULE_RE.sub(NUM_CSS, new)
    else:
        new = re.sub(
            r'(\n)([ \t]*)</style>',
            lambda m: f"\n{m.group(2)}  {NUM_CSS}\n{m.group(2)}</style>",
            new,
            count=1,
        )
    return new, len(msgs), before


def main(argv: list[str]) -> int:
    check = '--check' in argv
    files = [Path(a) for a in argv if a != '--check'] or sorted(
        p for p in DOCS.rglob('*.svg') if 'class="life' in p.read_text(encoding='utf-8')
    )
    status = 0
    for path in files:
        old = path.read_text(encoding='utf-8')
        try:
            new, n, before = normalize(old, str(path))
        except ValueError as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            status = 1
            continue
        changed = new != old
        print(
            f"{path}: {n} messages, {before} badges before{' (would change)' if check and changed else ''}"
        )
        if changed:
            if check:
                status = 1
            else:
                path.write_text(new, encoding='utf-8')
    return status


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
