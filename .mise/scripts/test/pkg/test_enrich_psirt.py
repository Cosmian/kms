#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression: enrich_psirt.py adds the Eviden PSIRT minimum fields, idempotently and schema-valid."""

import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
SCRIPT = ROOT / '.mise/scripts/sbom/enrich_psirt.py'
SCHEMA = ROOT / '.mise/scripts/sbom/schema/bom-1.6.schema.json'


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def comp(name: str, **extra) -> dict:
    return {
        'type': 'library',
        'name': name,
        'version': '1.0.0',
        'purl': f'pkg:cargo/{name}@1.0.0',
        **extra,
    }


def cpe(vendor: str, name: str) -> str:
    return f'cpe:2.3:a:{vendor}:{name}:1.0.0:*:*:*:*:*:*:*'


class EnrichPsirtTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = load(SCRIPT, 'enrich_psirt')

    def test_group_and_supplier_from_cpe_vendor(self) -> None:
        bom = {'components': [comp('anstream', cpe=cpe('rust-cli', 'anstream'))]}
        self.assertEqual(self.mod.enrich(bom), (1, 1))
        c = bom['components'][0]
        self.assertEqual(c['group'], 'rust-cli')
        self.assertEqual(c['supplier'], {'name': 'rust-cli'})

    def test_existing_supplier_name_kept(self) -> None:
        sup = {'name': 'Free Software Foundation (GNU)'}
        bom = {'components': [comp('bash', cpe=cpe('gnu', 'bash'), supplier=sup)]}
        self.mod.enrich(bom)
        c = bom['components'][0]
        self.assertEqual(c['supplier'], {'name': 'Free Software Foundation (GNU)'})
        self.assertEqual(c['group'], 'gnu')

    def test_supplier_without_name_keeps_url(self) -> None:
        sup = {'url': ['https://x.org']}
        bom = {'components': [comp('x', cpe=cpe('xorg', 'x'), supplier=sup)]}
        self.mod.enrich(bom)
        self.assertEqual(
            bom['components'][0]['supplier'],
            {'url': ['https://x.org'], 'name': 'xorg'},
        )

    def test_component_without_cpe_untouched(self) -> None:
        bom = {'components': [comp('nocpe')]}
        self.assertEqual(self.mod.enrich(bom), (0, 0))
        self.assertNotIn('group', bom['components'][0])
        self.assertNotIn('supplier', bom['components'][0])

    def test_wildcard_vendor_skipped(self) -> None:
        bom = {'components': [comp('w', cpe=cpe('*', 'w'))]}
        self.assertEqual(self.mod.enrich(bom), (0, 0))

    def test_authors_added_or_kept(self) -> None:
        bom = {}
        self.mod.enrich(bom)
        self.assertEqual(bom['metadata']['authors'], self.mod.PSIRT_AUTHORS)
        own = [{'name': 'Someone', 'email': 's@example.org'}]
        bom = {'metadata': {'authors': own}}
        self.mod.enrich(bom)
        self.assertEqual(bom['metadata']['authors'], own)

    def test_idempotent_and_schema_valid(self) -> None:
        # Needs jsonschema: its absence must fail loudly, never skip the check.
        from jsonschema import Draft7Validator

        bom = {
            'bomFormat': 'CycloneDX',
            'specVersion': '1.6',
            'version': 1,
            'serialNumber': 'urn:uuid:00000000-0000-4000-8000-000000000000',
            'components': [
                comp('anstream', cpe=cpe('rust-cli', 'anstream')),
                comp('nocpe'),
            ],
        }
        self.mod.enrich(bom)
        snapshot = copy.deepcopy(bom)
        self.assertEqual(self.mod.enrich(bom), (0, 0))
        self.assertEqual(bom, snapshot)
        validator = Draft7Validator(json.loads(SCHEMA.read_text(encoding='utf-8')))
        self.assertEqual([e.message for e in validator.iter_errors(bom)], [])


if __name__ == '__main__':
    unittest.main()
