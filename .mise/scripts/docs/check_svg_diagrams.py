#!/usr/bin/env python3
"""Check the hand-authored SVG diagrams of the KMS mdBook.

Usage: check_svg_diagrams.py [page.md ...]

Without arguments every page under ``documentation/docs`` is checked and every
``diagrams/*.svg`` must be referenced by a page. Rules:
.github/instructions/diagrams.instructions.md
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DOCS = Path(__file__).resolve().parents[3] / "documentation" / "docs"
SVG_NS = "{http://www.w3.org/2000/svg}"
XLINK_HREF = "{http://www.w3.org/1999/xlink}href"
IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")
DIAGRAM_RE = re.compile(r"(^|/)diagrams/[^/]+\.svg$")
FONT_SIZE_CSS_RE = re.compile(r"font-size:\s*([\d.]+)px")
FORBIDDEN_TAGS = {"script", "foreignObject", "image", "iframe", "audio", "video"}
MAX_WIDTH = 960
MIN_FONT_PX = 12.0


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def check_svg(path: Path) -> list[str]:
    """Return the error messages of one SVG file."""
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        return [f"XML parse error: {exc}"]
    errors: list[str] = []
    if root.tag != f"{SVG_NS}svg":
        return [f"root element is {root.tag}, expected an SVG element"]
    view_box = re.fullmatch(r"0 0 (\d+) (\d+)", root.get("viewBox", ""))
    if not view_box:
        errors.append("viewBox must be '0 0 W H' with integers")
    else:
        w, h = view_box.groups()
        if root.get("width") != w or root.get("height") != h:
            errors.append(f"width/height must equal viewBox ({w}x{h})")
        if int(w) > MAX_WIDTH:
            errors.append(f"width {w} exceeds {MAX_WIDTH}")
    if root.get("role") != "img":
        errors.append('root must have role="img"')
    children = list(root)
    if not children or children[0].tag != f"{SVG_NS}title" or not (children[0].text or "").strip():
        errors.append("first child must be a non-empty <title>")
    if not any(c.tag == f"{SVG_NS}desc" and (c.text or "").strip() for c in children):
        errors.append("missing non-empty <desc>")
    for el in root.iter():
        name = local(el.tag)
        if name in FORBIDDEN_TAGS:
            errors.append(f"forbidden element <{name}>")
        if name == "style":
            css = el.text or ""
            if "url(http" in css or "@import" in css:
                errors.append("<style> loads external content")
            errors += [f"font-size {s}px < {MIN_FONT_PX:g}" for s in FONT_SIZE_CSS_RE.findall(css) if float(s) < MIN_FONT_PX]
        for attr, value in el.attrib.items():
            attr_name = local(attr)
            if attr_name.startswith("on"):
                errors.append(f"event attribute {attr_name}")
            if attr_name == "href" and not value.startswith("#"):
                errors.append(f"external href {value}")
            if "url(http" in value or "@import" in value:
                errors.append(f"external reference in {attr_name}")
            if attr_name == "font-size":
                num = re.match(r"[\d.]+", value)
                if num and float(num.group()) < MIN_FONT_PX:
                    errors.append(f"font-size {value} < {MIN_FONT_PX:g}")
    return errors


def main(argv: list[str]) -> int:
    full = not argv
    pages = sorted(DOCS.rglob("*.md")) if full else [Path(a).resolve() for a in argv]
    errors: list[str] = []
    svgs: set[Path] = set()
    pages_with_diagrams = 0
    for page in pages:
        used = False
        for lineno, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip().startswith("```mermaid"):
                errors.append(f"{page}:{lineno}: Mermaid block, draw an SVG (see .github/instructions/diagrams.instructions.md)")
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
        for orphan in sorted(set(DOCS.rglob("diagrams/*.svg")) - svgs):
            errors.append(f"{orphan}: orphan diagram")
    for svg in sorted(svgs):
        errors += [f"{svg}: {msg}" for msg in check_svg(svg)]
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"OK: {len(svgs)} diagrams in {pages_with_diagrams} pages")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
