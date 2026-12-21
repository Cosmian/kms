#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fail when a vendor attribute name used in crate/ has no row in vendor_attributes.md."""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
DOC = 'documentation/docs/kmip_support/vendor_attributes.md'
CONST = re.compile(
    r'const\s+(VENDOR_ATTR_\w+|WRAPPING_KEY_ID|STORED_UID_ATTR|CRYPTO_OFFICER_CEREMONY_ATTR)\s*:\s*&str\s*=\s*"([^"]+)"',
    re.S,
)
LITERAL = re.compile(r'"(x-cosmian-[a-z0-9-]+)"')


def used_names() -> dict[str, str]:
    """Map each vendor attribute name to the first `path:line` defining or using it."""
    found: dict[str, str] = {}
    for path in sorted((ROOT / 'crate').rglob('*.rs')):
        rel = path.relative_to(ROOT).as_posix()
        if '/tests/' in rel or rel.endswith('_tests.rs'):
            continue
        text = path.read_text(encoding='utf-8')
        hits = [(m.start(), m.group(2)) for m in CONST.finditer(text)]
        hits += [(m.start(), m.group(1)) for m in LITERAL.finditer(text)]
        for pos, name in sorted(hits):
            found.setdefault(name, f"{rel}:{text.count(chr(10), 0, pos) + 1}")
    return found


def main() -> int:
    """Print the undocumented names and exit 1, or a summary and exit 0."""
    doc = (ROOT / DOC).read_text(encoding='utf-8')
    documented = set(re.findall(r'^\| `([^`]+)`', doc, re.M))
    used = used_names()
    missing = {n: loc for n, loc in used.items() if n not in documented}
    if missing:
        for name, loc in missing.items():
            print(f"{name}  ({loc})")
        print(
            f"Add a row per attribute to {DOC} (see .github/instructions/docs.instructions.md)"
        )
        return 1
    print(f"✓ {len(used)} vendor attributes documented")
    return 0


if __name__ == '__main__':
    sys.exit(main())
