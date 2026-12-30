# -*- coding: utf-8 -*-
"""Unit tests of pkcs11_library_check.py: fake C_GetFunctionList callbacks, and real libraries that are not PKCS#11 modules."""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pkcs11_library_check as chk  # noqa: E402

CKR_FUNCTION_NOT_SUPPORTED = 0x54
STUB = ctypes.CFUNCTYPE(ctypes.c_ulong)(lambda: CKR_FUNCTION_NOT_SUPPORTED)


class CheckTest(unittest.TestCase):
    def check_fake(
        self,
        rv: int = 0,
        version: tuple[int, int] = (2, 40),
        null: tuple[str, ...] = (),
        table: bool = True,
    ) -> tuple[str, list[str]]:
        functions = chk.CkFunctionList()
        functions.version.major, functions.version.minor = version
        stub = ctypes.cast(STUB, ctypes.c_void_p).value
        for name in chk.FUNCTIONS:
            setattr(functions, name, None if name in null else stub)

        def get_function_list(out: ctypes._Pointer) -> int:
            if table:
                out[0] = ctypes.pointer(functions)
            return rv

        callback = chk.GET_FUNCTION_LIST(get_function_list)
        return chk.check(callback)

    def test_complete_v2_and_v3_lists_pass(self):
        self.assertEqual(self.check_fake(), ('2.40', []))
        self.assertEqual(self.check_fake(version=(3, 0)), ('3.0', []))

    def test_null_entry_points_are_named(self):
        self.assertEqual(
            self.check_fake(null=('C_Initialize', 'C_WaitForSlotEvent')),
            (
                '2.40',
                ['2 of 68 entry points are NULL: C_Initialize C_WaitForSlotEvent'],
            ),
        )

    def test_unknown_version_is_rejected(self):
        self.assertEqual(
            self.check_fake(version=(4, 0))[1],
            ['function list version 4.0 is neither 2.x nor 3.x'],
        )

    def test_error_or_null_list_is_rejected(self):
        self.assertEqual(
            self.check_fake(rv=0x5)[1], ['C_GetFunctionList returned 0x5, not CKR_OK']
        )
        self.assertEqual(
            self.check_fake(table=False)[1],
            ['C_GetFunctionList returned CKR_OK and a NULL function list'],
        )


class MainTest(unittest.TestCase):
    def run_main(self, module: str) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = chk.main(['--module', module])
        return code, err.getvalue()

    def test_missing_or_empty_module_fails(self):
        code, err = self.run_main('/nonexistent/libpkcs11.so')
        self.assertEqual(code, 1)
        self.assertIn('cannot load /nonexistent/libpkcs11.so', err)
        self.assertEqual(self.run_main('')[0], 1)

    def test_library_without_c_getfunctionlist_fails(self):
        libc = ctypes.util.find_library('c')
        self.assertIsNotNone(libc)
        code, err = self.run_main(libc)
        self.assertEqual(code, 1)
        self.assertIn('does not export C_GetFunctionList', err)


if __name__ == '__main__':
    unittest.main()
