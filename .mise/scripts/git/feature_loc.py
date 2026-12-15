#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Count production Rust code lines by KMS server feature ownership."""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

FEATURES = (
    'db_sqlite',
    'db_postgres',
    'audit_postgres',
    'db_mysql',
    'db_redis_findex',
    'hsm_luna',
    'hsm_proteccio',
    'hsm_crypt2pay',
    'hsm_utimaco',
    'hsm_softhsm2',
    'hsm_smartcardhsm',
    'hsm_kryoptic',
    'hsm_aws',
    'hsm_azure',
    'hsm_gcp',
    'hsm_idemia',
    'route_aws_xks',
    'route_azure_ekm',
    'route_google_cse',
    'route_ms_dke',
    'route_vault_transit_pki',
    'route_vault_kv',
    'secret_vault_kv2',
    'secret_aws_ssm',
    'secret_azure_key_vault',
    'secret_kms',
    'crypto_covercrypt',
    'crypto_kem',
    'crypto_openpgp',
    'crypto_fpe_ff1',
    'crypto_tokenization',
    'crypto_ecies',
    'crypto_legacy_rsa_pkcs',
    'crypto_aes_xts',
    'crypto_aes_gcm_siv',
    'crypto_chacha20_poly1305',
    'crypto_ml_kem',
    'crypto_ml_dsa',
    'crypto_slh_dsa',
    'crypto_hybrid_kem',
    'crypto_split_key',
    'auth_api_token',
    'auth_external_verifier',
    'auth_jwt',
    'auth_client_cert',
    'auth_vault_token',
    'auth_session',
    'kmip_14',
    'kmip_21',
    'interop',
    'insecure_dev',
    'timeout',
)

HSM_CRATES = {
    'aws_cloudhsm': 'hsm_aws',
    'azure_cloud_hsm': 'hsm_azure',
    'crypt2pay': 'hsm_crypt2pay',
    'gcp_cloud_hsm': 'hsm_gcp',
    'idemia_sphere': 'hsm_idemia',
    'kryoptic': 'hsm_kryoptic',
    'luna': 'hsm_luna',
    'proteccio': 'hsm_proteccio',
    'smartcardhsm': 'hsm_smartcardhsm',
    'softhsm2': 'hsm_softhsm2',
    'utimaco': 'hsm_utimaco',
}

SECRET_FILES = {
    'aws.rs': 'secret_aws_ssm',
    'azure.rs': 'secret_azure_key_vault',
    'cosmian_kms.rs': 'secret_kms',
    'vault.rs': 'secret_vault_kv2',
}

AUTH_PREFIXES = {
    'crate/server/src/middlewares/api_token/': 'auth_api_token',
    'crate/server/src/middlewares/auth_verifier/': 'auth_external_verifier',
    'crate/server/src/middlewares/jwt/': 'auth_jwt',
    'crate/server/src/middlewares/session_auth.rs': 'auth_session',
    'crate/server/src/middlewares/ui_session.rs': 'auth_session',
    'crate/server/src/middlewares/tls_auth.rs': 'auth_client_cert',
    'crate/server/src/middlewares/spire_token.rs': 'auth_vault_token',
}

PREFIX_OWNERS = {
    'crate/server/src/routes/aws_xks/': 'route_aws_xks',
    'crate/server/src/routes/azure_ekm/': 'route_azure_ekm',
    'crate/server/src/routes/google_cse/': 'route_google_cse',
    'crate/server/src/routes/ms_dke/': 'route_ms_dke',
    'crate/server/src/routes/spire/': 'route_vault_transit_pki',
    'crate/server/src/routes/kv/': 'route_vault_kv',
    'crate/server/src/routes/tokenize/': 'crypto_tokenization',
    'crate/server/src/core/cover_crypt/': 'crypto_covercrypt',
    'crate/server/src/core/operations/pgp_ops.rs': 'crypto_openpgp',
    'crate/crypto/src/crypto/cover_crypt/': 'crypto_covercrypt',
    'crate/crypto/src/crypto/anonymization/': 'crypto_tokenization',
    'crate/crypto/src/crypto/fpe/': 'crypto_fpe_ff1',
    'crate/crypto/src/crypto/openpgp/': 'crypto_openpgp',
    'crate/crypto/src/crypto/kem.rs': 'crypto_kem',
    'crate/crypto/src/crypto/pqc/ml_kem.rs': 'crypto_ml_kem',
    'crate/crypto/src/crypto/pqc/ml_dsa.rs': 'crypto_ml_dsa',
    'crate/crypto/src/crypto/pqc/slh_dsa.rs': 'crypto_slh_dsa',
    'crate/crypto/src/crypto/pqc/hybrid_kem.rs': 'crypto_hybrid_kem',
    'crate/crypto/src/crypto/split_key/': 'crypto_split_key',
    'crate/crypto/src/crypto/elliptic_curves/ecies/': 'crypto_ecies',
    'crate/crypto/src/crypto/rsa/ckm_rsa_pkcs': 'crypto_legacy_rsa_pkcs',
    'crate/crypto/src/crypto/symmetric/aes_gcm_siv.rs': 'crypto_aes_gcm_siv',
    'crate/server_database/src/stores/sql/sqlite.rs': 'db_sqlite',
    'crate/server_database/src/stores/sql/pgsql.rs': 'db_postgres',
    'crate/server_database/src/stores/audit/pgsql.rs': 'audit_postgres',
    'crate/server_database/src/stores/sql/mysql.rs': 'db_mysql',
    'crate/server_database/src/stores/redis/': 'db_redis_findex',
}

TEST_FILE_RE = re.compile(r'(?:^|_)(?:test|tests)(?:_|\.rs)|_tests\.rs$')
CFG_TEST_RE = re.compile(
    r'#\s*\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]'
)


def _mask_comments_and_literals(source: str) -> tuple[list[bool], str]:
    """Return physical code-line flags and a syntax mask with comments/literals blanked."""
    code_lines = [False] * (source.count('\n') + 1)
    mask = list(source)
    index = 0
    line = 0
    block_depth = 0
    state = 'code'
    raw_terminator = ''

    def blank(position: int) -> None:
        if source[position] != '\n':
            mask[position] = ' '

    def mark(position: int) -> None:
        if source[position] != '\n' and not source[position].isspace():
            code_lines[line] = True

    while index < len(source):
        char = source[index]
        next_char = source[index + 1] if index + 1 < len(source) else ''

        if char == '\n':
            if state == 'line_comment':
                state = 'code'
            line += 1
            index += 1
            continue

        if state == 'line_comment':
            blank(index)
            index += 1
            continue
        if state == 'block_comment':
            blank(index)
            if char == '/' and next_char == '*':
                blank(index + 1)
                block_depth += 1
                index += 2
            elif char == '*' and next_char == '/':
                blank(index + 1)
                block_depth -= 1
                index += 2
                if block_depth == 0:
                    state = 'code'
            else:
                index += 1
            continue
        if state == 'string':
            mark(index)
            blank(index)
            if char == '\\':
                if next_char:
                    mark(index + 1)
                    blank(index + 1)
                    index += 2
                else:
                    index += 1
            elif char == '"':
                state = 'code'
                index += 1
            else:
                index += 1
            continue
        if state == 'raw_string':
            mark(index)
            blank(index)
            if source.startswith(raw_terminator, index):
                for offset in range(len(raw_terminator)):
                    blank(index + offset)
                index += len(raw_terminator)
                state = 'code'
            else:
                index += 1
            continue
        if state == 'char':
            mark(index)
            blank(index)
            if char == '\\':
                if next_char:
                    mark(index + 1)
                    blank(index + 1)
                    index += 2
                else:
                    index += 1
            elif char == "'":
                state = 'code'
                index += 1
            else:
                index += 1
            continue

        if char == '/' and next_char == '/':
            blank(index)
            blank(index + 1)
            state = 'line_comment'
            index += 2
            continue
        if char == '/' and next_char == '*':
            blank(index)
            blank(index + 1)
            block_depth = 1
            state = 'block_comment'
            index += 2
            continue
        if char == 'r':
            raw_start = index + 1
            while raw_start < len(source) and source[raw_start] == '#':
                raw_start += 1
            if raw_start < len(source) and source[raw_start] == '"':
                for position in range(index, raw_start + 1):
                    mark(position)
                    blank(position)
                raw_terminator = '"' + ('#' * (raw_start - index - 1))
                state = 'raw_string'
                index = raw_start + 1
                continue
        if char == '"':
            mark(index)
            blank(index)
            state = 'string'
            index += 1
            continue
        if char == "'":
            closing = index + 1
            escaped = False
            while closing < len(source) and source[closing] != '\n':
                if source[closing] == "'" and not escaped:
                    break
                if source[closing] == '\\' and not escaped:
                    escaped = True
                else:
                    escaped = False
                closing += 1
            if closing < len(source) and source[closing] == "'":
                state = 'char'
                mark(index)
                blank(index)
                index += 1
                continue

        mark(index)
        index += 1

    return code_lines, ''.join(mask)


def _inline_test_lines(mask: str) -> set[int]:
    """Find source lines inside `#[cfg(test)]` items, ignoring braces in literals/comments."""
    lines = mask.splitlines()
    skipped: set[int] = set()
    index = 0
    while index < len(lines):
        if not CFG_TEST_RE.search(lines[index]):
            index += 1
            continue

        start = index
        depth = 0
        opened = False
        cursor = index
        finished = False
        while cursor < len(lines):
            line_text = lines[cursor]
            for char in line_text:
                if char == '{':
                    depth += 1
                    opened = True
                elif char == '}' and opened:
                    depth -= 1
                    if depth == 0:
                        skipped.update(range(start, cursor + 1))
                        index = cursor + 1
                        finished = True
                        break
            if finished:
                break
            if cursor > start and not opened and ';' in line_text:
                skipped.update(range(start, cursor + 1))
                index = cursor + 1
                finished = True
                break
            cursor += 1

        if not finished:
            skipped.add(start)
            index = start + 1
    return skipped


def _is_test_file(path: Path) -> bool:
    return (
        'tests' in path.parts
        or 'benches' in path.parts
        or bool(TEST_FILE_RE.search(path.name))
    )


def _feature_for_path(relative_path: str) -> str:
    for prefix, feature in PREFIX_OWNERS.items():
        if relative_path.startswith(prefix):
            return feature
    for prefix, feature in AUTH_PREFIXES.items():
        if relative_path.startswith(prefix):
            return feature

    parts = relative_path.split('/')
    if len(parts) >= 3 and parts[0:2] == ['crate', 'hsm']:
        return HSM_CRATES.get(parts[2], 'shared')
    if parts[:2] == ['crate', 'secret_backends'] and len(parts) >= 4:
        return SECRET_FILES.get(parts[-1], 'shared')
    if (
        relative_path.startswith('crate/crypto/src/crypto/symmetric/')
        and 'aes_xts' in relative_path
    ):
        return 'crypto_aes_xts'
    if 'chacha' in relative_path.lower() and relative_path.startswith(
        'crate/crypto/src/crypto/'
    ):
        return 'crypto_chacha20_poly1305'
    return 'shared'


def _source_files(root: Path) -> list[Path]:
    roots = [
        root / 'crate/server/src',
        root / 'crate/server_database/src',
        root / 'crate/kmip/src',
        root / 'crate/crypto/src',
        root / 'crate/interfaces/src',
        root / 'crate/access/src',
        root / 'crate/secret_backends/src',
        root / 'crate/clients/client_utils/src',
    ]
    roots.extend((root / 'crate/hsm').glob('*/src'))
    files = {
        path
        for source_root in roots
        if source_root.exists()
        for path in source_root.rglob('*.rs')
        if path.is_file() and not _is_test_file(path.relative_to(root))
    }
    return sorted(files)


def count_file(path: Path) -> int:
    """Count nonblank, noncomment code lines, excluding inline cfg(test) items."""
    source = path.read_text(encoding='utf-8')
    code_lines, mask = _mask_comments_and_literals(source)
    test_lines = _inline_test_lines(mask)
    return sum(
        1
        for number, has_code in enumerate(code_lines)
        if has_code and number not in test_lines
    )


def collect_counts(root: Path) -> tuple[dict[str, int], dict[str, int]]:
    """Return feature LOC and source-file counts for first-party server dependencies."""
    loc = defaultdict(int)
    files = defaultdict(int)
    for path in _source_files(root):
        relative_path = path.relative_to(root).as_posix()
        feature = _feature_for_path(relative_path)
        loc[feature] += count_file(path)
        files[feature] += 1
    return dict(loc), dict(files)


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    loc, files = collect_counts(root)
    total_loc = sum(loc.values())
    total_files = sum(files.values())

    print('| Feature | Production LOC | Source files |')
    print('|---|---:|---:|')
    for feature in FEATURES:
        print(f"| `{feature}` | {loc.get(feature, 0)} | {files.get(feature, 0)} |")
    print(f"| `shared` | {loc.get('shared', 0)} | {files.get('shared', 0)} |")
    print(f"| **Total** | **{total_loc}** | **{total_files}** |")
    print()
    print(
        'Attribution is by exclusive source-file ownership. Mixed/shared files are counted '
        'once under `shared`; tests, inline `#[cfg(test)]` items, third-party crates, and '
        'client products are excluded. A zero means no exclusive file matched that feature; '
        'feature code embedded in shared files remains in `shared`.'
    )
    return 0


if __name__ == '__main__':
    sys.exit(main())
