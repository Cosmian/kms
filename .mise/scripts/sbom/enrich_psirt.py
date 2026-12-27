#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Add the Eviden PSIRT minimum SBOM fields (slide 11, "Eviden PSIRT Tooling V4").

Sets, without overwriting existing non-empty values:
  - metadata.authors[].name/email
  - component `group` = CPE vendor
  - component `supplier.name` (fallback: CPE vendor)

Must run after enrich_cpe.py: `group` and the `supplier.name` fallback come
from the final CPE.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PSIRT_AUTHORS = [
    {'name': 'Emmanuel Coste', 'email': 'emmanuel.coste@atos.ai'},
    {'name': 'Eviden KMS', 'email': 'emmanuel.coste@atos.ai'},
]


def cpe_vendor(cpe: str) -> str | None:
    """Vendor field of a CPE 2.3 string, or None when absent or `*` / `-`."""
    if not cpe.startswith('cpe:2.3:'):
        return None
    parts = cpe.split(':')
    if len(parts) <= 3 or parts[3] in ('*', '-', ''):
        return None
    return parts[3]


def enrich(bom: dict) -> tuple[int, int]:
    """Mutate `bom`; return (groups_added, suppliers_added)."""
    groups = suppliers = 0
    # sbomnix output is flat: nested components are not walked.
    for comp in bom.get('components', []):
        vendor = cpe_vendor(comp.get('cpe', ''))
        if vendor is None:
            continue
        if not comp.get('group'):
            comp['group'] = vendor
            groups += 1
        if not (comp.get('supplier') or {}).get('name'):
            if not comp.get('supplier'):
                comp['supplier'] = {}
            comp['supplier']['name'] = vendor
            suppliers += 1
    metadata = bom.setdefault('metadata', {})
    if not metadata.get('authors'):
        metadata['authors'] = [dict(a) for a in PSIRT_AUTHORS]
    return groups, suppliers


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--sbom', required=True, help='Path to a bom.cdx.json')
    path = Path(parser.parse_args().sbom)
    if not path.is_file():
        print(f'ERROR: {path} not found', file=sys.stderr)
        sys.exit(1)
    bom = json.loads(path.read_text(encoding='utf-8'))
    groups, suppliers = enrich(bom)
    with path.open('w', encoding='utf-8') as fh:
        json.dump(bom, fh, indent=2, ensure_ascii=False)
        fh.write('\n')
    print(
        f'  PSIRT fields: {groups} group, {suppliers} supplier.name added '
        f'({len(bom.get("components", []))} components)'
    )
    print(f'  ✓ Written: {path}')


if __name__ == '__main__':
    main()
