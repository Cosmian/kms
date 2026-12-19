#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Check the hand-authored SVG diagrams of the KMS mdBook.

Usage: check_svg_diagrams.py [page.md ...]
       check_svg_diagrams.py --coverage [page.md | dir ...]

Without arguments every page under ``documentation/docs`` is checked and every
``diagrams/*.svg`` must be referenced by a page. Rules:
.github/instructions/diagrams.instructions.md

``--coverage`` lists the pages that have no diagram before their first ``##``
heading and no ``<!-- diagrams: none: <reason> -->`` marker (exit 1 if any).
Generated pages (``SUMMARY.md`` and the docs pages of the "Generated files"
table of docs.instructions.md) are exempt.
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DOCS = Path(__file__).resolve().parents[3] / 'documentation' / 'docs'
SVG_NS = '{http://www.w3.org/2000/svg}'
XLINK_HREF = '{http://www.w3.org/1999/xlink}href'
IMAGE_RE = re.compile(r'!\[([^\]]*)\]\(([^)\s]+)\)')
DIAGRAM_RE = re.compile(r'(^|/)diagrams/[^/]+\.svg$')
EXEMPT_RE = re.compile(r'<!--\s*diagrams:\s*none:\s*\S')
FONT_SIZE_CSS_RE = re.compile(r'font-size:\s*([\d.]+)px')
FORBIDDEN_TAGS = {'script', 'foreignObject', 'image', 'iframe', 'audio', 'video'}
MAX_WIDTH = 960
MIN_FONT_PX = 12.0


def local(tag: str) -> str:
    return tag.rsplit('}', 1)[-1]


def check_svg(path: Path) -> list[str]:
    """Return the error messages of one SVG file."""
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        return [f"XML parse error: {exc}"]
    errors: list[str] = []
    if root.tag != f"{SVG_NS}svg":
        return [f"root element is {root.tag}, expected an SVG element"]
    view_box = re.fullmatch(r'0 0 (\d+) (\d+)', root.get('viewBox', ''))
    if not view_box:
        errors.append("viewBox must be '0 0 W H' with integers")
    else:
        w, h = view_box.groups()
        if root.get('width') != w or root.get('height') != h:
            errors.append(f"width/height must equal viewBox ({w}x{h})")
        if int(w) > MAX_WIDTH:
            errors.append(f"width {w} exceeds {MAX_WIDTH}")
    if root.get('role') != 'img':
        errors.append('root must have role="img"')
    children = list(root)
    if (
        not children
        or children[0].tag != f"{SVG_NS}title"
        or not (children[0].text or '').strip()
    ):
        errors.append('first child must be a non-empty <title>')
    if not any(c.tag == f"{SVG_NS}desc" and (c.text or '').strip() for c in children):
        errors.append('missing non-empty <desc>')
    for el in root.iter():
        name = local(el.tag)
        if name in FORBIDDEN_TAGS:
            errors.append(f"forbidden element <{name}>")
        if name == 'style':
            css = el.text or ''
            if 'url(http' in css or '@import' in css:
                errors.append('<style> loads external content')
            errors += [
                f"font-size {s}px < {MIN_FONT_PX:g}"
                for s in FONT_SIZE_CSS_RE.findall(css)
                if float(s) < MIN_FONT_PX
            ]
        for attr, value in el.attrib.items():
            attr_name = local(attr)
            if attr_name.startswith('on'):
                errors.append(f"event attribute {attr_name}")
            if attr_name == 'href' and not value.startswith('#'):
                errors.append(f"external href {value}")
            if 'url(http' in value or '@import' in value:
                errors.append(f"external reference in {attr_name}")
            if attr_name == 'font-size':
                num = re.match(r'[\d.]+', value)
                if num and float(num.group()) < MIN_FONT_PX:
                    errors.append(f"font-size {value} < {MIN_FONT_PX:g}")
    css = ''.join(e.text or '' for e in root.iter(f"{SVG_NS}style"))
    used = {c for e in root.iter() for c in e.get('class', '').split()}
    errors += [
        f"class .{c} used but not defined in <style>"
        for c in sorted(used - set(re.findall(r'\.([\w-]+)', css)))
    ]
    if 'life' in used:
        errors += check_step_badges(root, css)
    errors += check_shifted_text(root)
    return errors


SHIFT_CLEARANCE_PX = 10.0


def check_shifted_text(root: ET.Element) -> list[str]:
    """A line carrying a subscript or exponent (a `<tspan dy>` without `x`, or `baseline-shift`) needs room below its baseline:
    a subscript drops about 7 px with its descender (diagrams.instructions.md, Typography).
    """
    rects = [
        tuple(float(r.get(k, 0)) for k in ('x', 'y', 'width', 'height'))
        for r in root.iter(f"{SVG_NS}rect")
        if 'zone' not in r.get('class', '').split()
        and r.get('width')
        and r.get('height')
    ]
    errors = []
    for text in root.iter(f"{SVG_NS}text"):
        if not any(
            t.get('baseline-shift') or (t.get('dy') and not t.get('x')) for t in text
        ):
            continue
        try:
            tx, ty = float(text.get('x', 0)), float(text.get('y', 0))
        except ValueError:
            continue
        inside = [
            r for r in rects if r[0] <= tx <= r[0] + r[2] and r[1] <= ty <= r[1] + r[3]
        ]
        if not inside:
            continue
        x, y, w, h = min(inside, key=lambda r: r[2] * r[3])
        if y + h - ty < SHIFT_CLEARANCE_PX:
            label = ''.join(text.itertext()).strip()[:40]
            errors.append(
                f"subscript line '{label}' has {y + h - ty:g} px below its baseline, "
                f"needs {SHIFT_CLEARANCE_PX:g}"
            )
    return errors


def check_step_badges(root: ET.Element, css: str) -> list[str]:
    """Sequence diagrams: one standard badge per message (rules: diagrams.instructions.md)."""
    errors: list[str] = []
    messages = sum(
        1 for e in root.iter(f"{SVG_NS}path") if 'edge' in e.get('class', '').split()
    )
    badges = [e for e in root.iter(f"{SVG_NS}circle") if e.get('r') == '10']
    if len(badges) != messages:
        errors.append(
            f"sequence diagram: {len(badges)} step badges for {messages} messages"
        )
    if any(
        local(c.tag) in ('circle', 'text')
        for t in root.iter(f"{SVG_NS}text")
        for c in t
    ):
        errors.append(
            'step badge nested inside a <text> element (not drawn by browsers)'
        )
    if any(e.get('fill') != '#f14611' for e in badges):
        errors.append('step badge must be r=10 fill #f14611')
    if not re.search(
        r'\.num\s*\{\s*font-size:\s*12px;\s*font-weight:\s*700;\s*fill:\s*#fff\s*;?\s*\}',
        css,
    ):
        errors.append('.num must be font-size:12px;font-weight:700;fill:#fff')
    return errors


def generated_pages() -> set[Path]:
    """Pages owned by a generator: SUMMARY.md plus the docs paths of the "Generated files" table."""
    rules = (
        DOCS.parents[1] / '.github' / 'instructions' / 'docs.instructions.md'
    ).read_text(encoding='utf-8')
    table = rules.split('## Generated files', 1)[1].split('\n## ', 1)[0]
    pages = {DOCS / 'SUMMARY.md'}
    for rel in re.findall(r'`documentation/docs/([^`]+\.md)`', table):
        pages.add(DOCS / rel)
    return pages


def has_intro_diagram(page: Path) -> bool:
    """True when a diagram or the exemption marker precedes the first ``##`` outside code fences."""
    fenced = False
    for line in page.read_text(encoding='utf-8').splitlines():
        if line.lstrip().startswith('```'):
            fenced = not fenced
        elif fenced:
            continue
        elif line.startswith('## '):
            return False
        elif EXEMPT_RE.search(line) or any(
            DIAGRAM_RE.search(t) for _, t in IMAGE_RE.findall(line)
        ):
            return True
    return False


def coverage(targets: list[str]) -> int:
    """List the pages without introduction diagram; return the exit code."""
    roots = [Path(t).resolve() for t in targets] or [DOCS]
    pages = sorted({p for r in roots for p in (r.rglob('*.md') if r.is_dir() else [r])})
    skip = generated_pages()
    missing = [p for p in pages if p not in skip and not has_intro_diagram(p)]
    for page in missing:
        print(page.relative_to(DOCS))
    if missing:
        print(
            f"{len(missing)} page(s) without introduction diagram (see diagrams.instructions.md, 'Page diagram sequence')",
            file=sys.stderr,
        )
        return 1
    print('OK: every page has an introduction diagram or exemption')
    return 0


def main(argv: list[str]) -> int:
    full = not argv
    pages = sorted(DOCS.rglob('*.md')) if full else [Path(a).resolve() for a in argv]
    errors: list[str] = []
    svgs: set[Path] = set()
    pages_with_diagrams = 0
    for page in pages:
        used = False
        for lineno, line in enumerate(page.read_text(encoding='utf-8').splitlines(), 1):
            if line.strip().startswith('```mermaid'):
                errors.append(
                    f"{page}:{lineno}: Mermaid block, draw an SVG (see .github/instructions/diagrams.instructions.md)"
                )
            for alt, target in IMAGE_RE.findall(line):
                if not DIAGRAM_RE.search(target):
                    continue
                used = True
                if not alt.strip():
                    errors.append(f"{page}:{lineno}: empty alt text for {target}")
                svg = (page.parent / target).resolve()
                if svg.is_file():
                    svgs.add(svg)
                else:
                    errors.append(f"{page}:{lineno}: missing diagram {target}")
        pages_with_diagrams += used
    if full:
        for orphan in sorted(set(DOCS.rglob('diagrams/*.svg')) - svgs):
            errors.append(f"{orphan}: orphan diagram")
    for svg in sorted(svgs):
        errors += [f"{svg}: {msg}" for msg in check_svg(svg)]
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    print(f"OK: {len(svgs)} diagrams in {pages_with_diagrams} pages")
    return 0


if __name__ == '__main__':
    args = sys.argv[1:]
    sys.exit(coverage(args[1:]) if args[:1] == ['--coverage'] else main(args))
