# -*- coding: utf-8 -*-
"""Tests for the feature LOC scanner."""

import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name('feature_loc.py')
SPEC = importlib.util.spec_from_file_location('feature_loc', SCRIPT)
assert SPEC is not None and SPEC.loader is not None
feature_loc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(feature_loc)


class FeatureLocTests(unittest.TestCase):
    def count_code(self, source: str) -> int:
        code_lines, mask = feature_loc._mask_comments_and_literals(source)
        test_lines = feature_loc._inline_test_lines(mask)
        return sum(
            has_code and line_number not in test_lines
            for line_number, has_code in enumerate(code_lines)
        )

    def test_ignores_nested_comments_and_comment_only_lines(self) -> None:
        source = 'let value = 1; /* outer\n /* inner */\n comment */\n// comment\n'
        self.assertEqual(self.count_code(source), 1)

    def test_counts_code_with_trailing_comment(self) -> None:
        self.assertEqual(self.count_code('let value = 1; // comment\n'), 1)

    def test_ignores_inline_cfg_test_module(self) -> None:
        source = '#[cfg(test)]\nmod tests {\n fn sample() { let x = 1; }\n}\n'
        self.assertEqual(self.count_code(source), 0)

    def test_ignores_test_only_combined_cfg(self) -> None:
        source = (
            '#[cfg(all(test, feature = "non-fips"))]\n'
            'fn helper() { let value = 1; }\n'
        )
        self.assertEqual(self.count_code(source), 0)

    def test_counts_raw_string_as_code_without_using_its_braces(self) -> None:
        source = (
            'const DATA: &str = r###"\n'
            '{ this is string data }\n'
            '"###;\n'
            '#[cfg(test)]\nmod tests {\n fn sample() {}\n}\n'
        )
        self.assertEqual(self.count_code(source), 3)

    def test_owns_hsm_loader_sources_by_crate(self) -> None:
        self.assertEqual(
            feature_loc._feature_for_path('crate/hsm/utimaco/src/lib.rs'),
            'hsm_utimaco',
        )

    def test_owns_postgres_audit_source_by_feature(self) -> None:
        self.assertEqual(
            feature_loc._feature_for_path(
                'crate/server_database/src/stores/audit/pgsql.rs'
            ),
            'audit_postgres',
        )


if __name__ == '__main__':
    unittest.main()
