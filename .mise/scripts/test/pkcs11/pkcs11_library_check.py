#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Check that a PKCS#11 library loads and exposes a complete Cryptoki function list.

The library is loaded with ctypes and its `C_GetFunctionList` is called. The returned
CK_FUNCTION_LIST must carry a 2.x or 3.x version and an entry point for each of the 68
PKCS#11 v2.40 functions: the base specification (v2.40, section 3.6) says every function MUST
have one, a stub returning CKR_FUNCTION_NOT_SUPPORTED when the library does not support it.
C_Initialize is never called, so no token, PIN or reachable device is needed.

Usage: pkcs11_library_check.py --module /path/to/pkcs11-library
"""

from __future__ import annotations

import argparse
import ctypes
import sys

CKR_OK = 0

# CK_FUNCTION_LIST members, in order (PKCS#11 base specification v2.40, section 3.6).
FUNCTIONS = tuple(
    """
    C_Initialize C_Finalize C_GetInfo C_GetFunctionList C_GetSlotList C_GetSlotInfo
    C_GetTokenInfo C_GetMechanismList C_GetMechanismInfo C_InitToken C_InitPIN C_SetPIN
    C_OpenSession C_CloseSession C_CloseAllSessions C_GetSessionInfo C_GetOperationState
    C_SetOperationState C_Login C_Logout C_CreateObject C_CopyObject C_DestroyObject
    C_GetObjectSize C_GetAttributeValue C_SetAttributeValue C_FindObjectsInit C_FindObjects
    C_FindObjectsFinal C_EncryptInit C_Encrypt C_EncryptUpdate C_EncryptFinal C_DecryptInit
    C_Decrypt C_DecryptUpdate C_DecryptFinal C_DigestInit C_Digest C_DigestUpdate C_DigestKey
    C_DigestFinal C_SignInit C_Sign C_SignUpdate C_SignFinal C_SignRecoverInit C_SignRecover
    C_VerifyInit C_Verify C_VerifyUpdate C_VerifyFinal C_VerifyRecoverInit C_VerifyRecover
    C_DigestEncryptUpdate C_DecryptDigestUpdate C_SignEncryptUpdate C_DecryptVerifyUpdate
    C_GenerateKey C_GenerateKeyPair C_WrapKey C_UnwrapKey C_DeriveKey C_SeedRandom
    C_GenerateRandom C_GetFunctionStatus C_CancelFunction C_WaitForSlotEvent
    """.split()
)


class CkVersion(ctypes.Structure):
    _fields_ = [('major', ctypes.c_ubyte), ('minor', ctypes.c_ubyte)]


class CkFunctionList(ctypes.Structure):
    # Unix modules align Cryptoki structures naturally; Windows modules pack them to 1 byte.
    if sys.platform == 'win32':
        _pack_ = 1
    _fields_ = [('version', CkVersion)] + [
        (name, ctypes.c_void_p) for name in FUNCTIONS
    ]


GET_FUNCTION_LIST = ctypes.CFUNCTYPE(
    ctypes.c_ulong, ctypes.POINTER(ctypes.POINTER(CkFunctionList))
)


def check(get_function_list: ctypes._CFuncPtr) -> tuple[str, list[str]]:
    """The function list version and the problems found in the list `get_function_list` returns."""
    table = ctypes.POINTER(CkFunctionList)()
    rv = get_function_list(ctypes.byref(table))
    if rv != CKR_OK:
        return '', [f"C_GetFunctionList returned {rv:#x}, not CKR_OK"]
    if not table:
        return '', ['C_GetFunctionList returned CKR_OK and a NULL function list']
    functions = table.contents
    version = f"{functions.version.major}.{functions.version.minor}"
    problems = []
    if functions.version.major not in (2, 3):
        problems.append(f"function list version {version} is neither 2.x nor 3.x")
    missing = [name for name in FUNCTIONS if not getattr(functions, name)]
    if missing:
        problems.append(
            f"{len(missing)} of {len(FUNCTIONS)} entry points are NULL: {' '.join(missing)}"
        )
    return version, problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        '--module', required=True, help='path to the PKCS#11 shared library'
    )
    module = parser.parse_args(argv).module
    try:
        get_function_list = GET_FUNCTION_LIST(
            ('C_GetFunctionList', ctypes.CDLL(module))
        )
    except OSError as e:
        print(f"ERROR: cannot load {module}: {e}", file=sys.stderr)
        return 1
    except AttributeError:
        print(f"ERROR: {module} does not export C_GetFunctionList", file=sys.stderr)
        return 1
    version, problems = check(get_function_list)
    for problem in problems:
        print(f"ERROR: {module}: {problem}", file=sys.stderr)
    if problems:
        return 1
    print(
        f"{module}: function list version {version}, all {len(FUNCTIONS)} PKCS#11 v2.40 entry points present"
    )
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
