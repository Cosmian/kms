#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests of .mise/scripts/audit/rustsec_autofix.py.

Run: python3 -m unittest discover -s .mise/scripts/dev -p 'test_rustsec_autofix.py'   (or `mise run dev:ci-security`)
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'audit'))
import rustsec_autofix as fix  # noqa: E402


def finding(adv, name, version):
    return {'advisory': {'id': adv}, 'package': {'name': name, 'version': version}}


class VulnerabilitiesTest(unittest.TestCase):
    def test_groups_crate_versions_by_advisory(self):
        report = {
            'vulnerabilities': {
                'found': True,
                'count': 3,
                'list': [
                    finding('RUSTSEC-2026-0001', 'foo', '1.0.0'),
                    finding('RUSTSEC-2026-0001', 'foo', '2.0.0'),
                    finding('RUSTSEC-2026-0002', 'bar', '0.1.0'),
                ],
            },
            'warnings': {
                'unmaintained': [finding('RUSTSEC-2026-0003', 'baz', '1.0.0')]
            },
        }
        self.assertEqual(
            fix.vulnerabilities(report),
            {
                'RUSTSEC-2026-0001': {('foo', '1.0.0'), ('foo', '2.0.0')},
                'RUSTSEC-2026-0002': {('bar', '0.1.0')},
            },
        )

    def test_warnings_are_ignored(self):
        clean = {
            'vulnerabilities': {'found': False, 'count': 0, 'list': []},
            'warnings': {'yanked': [finding('X', 'a', '1')]},
        }
        self.assertEqual(fix.vulnerabilities(clean), {})


class BuildTimeTest(unittest.TestCase):
    def test_build_time_detection(self):
        self.assertTrue(fix.is_build_time('openssl-sys', set()))
        self.assertTrue(fix.is_build_time('serde_derive', {'proc-macro'}))
        self.assertTrue(fix.is_build_time('ring', {'lib', 'custom-build'}))
        self.assertFalse(fix.is_build_time('serde', {'lib'}))


class NotesTest(unittest.TestCase):
    def test_build_time_note_is_the_backlog_string(self):
        self.assertEqual(
            fix.exemption_notes(True, ['RUSTSEC-2026-0001']),
            'priority: build-time code (sys/proc-macro/build.rs) — needs manual audit, tracked as backlog per issue #1265',
        )

    def test_runtime_note_names_the_advisories(self):
        note = fix.exemption_notes(False, ['RUSTSEC-2026-0001', 'RUSTSEC-2026-0002'])
        self.assertIn('RUSTSEC-2026-0001, RUSTSEC-2026-0002', note)
        self.assertTrue(note.endswith('— unaudited, pending review'))

    def test_indirect_note_names_the_bump(self):
        note = fix.exemption_notes(False, ['RUSTSEC-2026-0001'], direct=False)
        self.assertTrue(
            note.startswith(
                'pulled in by maint-rustsec-autofix bumps for RUSTSEC-2026-0001'
            )
        )


class BodyTest(unittest.TestCase):
    def test_remaining_body(self):
        self.assertEqual(fix.remaining_body({}), '')
        body = fix.remaining_body(
            {
                'RUSTSEC-2026-0009': {('b', '2.0.0')},
                'RUSTSEC-2026-0002': {('a', '1.0.0')},
            }
        )
        self.assertTrue(body.startswith('## RustSec advisories needing a manual bump'))
        self.assertLess(
            body.index('- RUSTSEC-2026-0002: a@1.0.0'),
            body.index('- RUSTSEC-2026-0009: b@2.0.0'),
        )

    def test_pr_body(self):
        body = fix.pr_body(
            {'RUSTSEC-2026-0001': {('foo', '1.0.0')}},
            {'RUSTSEC-2026-0002': {('bar', '0.1.0')}},
            {'foo': (['1.0.0'], ['1.0.1'])},
            [('foo', '1.0.1', False)],
        )
        self.assertIn('| RUSTSEC-2026-0001 | foo | 1.0.0 | 1.0.1 |', body)
        self.assertIn(
            '## RustSec advisories needing a manual bump\n\n- RUSTSEC-2026-0002: bar@0.1.0',
            body,
        )
        self.assertIn('- foo 1.0.1', body)
        self.assertIn(
            'cargo vet exemptions above are unaudited: review them before merging (#1265).',
            body,
        )


if __name__ == '__main__':
    unittest.main()
