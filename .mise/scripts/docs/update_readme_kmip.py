#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Generate KMIP support documentation by analyzing the actual KMS server implementation.

This script:
1. Scans crate/server/src/core/operations to detect implemented operations
2. Parses crate/kmip/src/kmip_2_1/kmip_attributes.rs to identify defined attributes
3. Reads KMIP specification HTML files from kmip/v*/ to determine exact version support
3. Parses OASIS KMIP specification HTML files to determine exact version support
4. Determines baseline profile compliance
5. Generates comprehensive tables showing support across KMIP versions
6. Updates documentation/docs/kmip_support/support.md

Usage:
  python3 .mise/scripts/docs/update_readme_kmip.py

Requirements:
  pip install --require-hashes -r .mise/scripts/docs/requirements.txt
  (beautifulsoup4 — REQUIRED, not optional: without it, this script silently
  falls back to a hardcoded, less accurate dataset, producing flaky/inconsistent
  KMIP support tables depending on the running environment)
"""
from __future__ import annotations

import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Set, Tuple

try:
    from bs4 import BeautifulSoup

    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False
    print(
        'Warning: beautifulsoup4 not found. Install with: pip install beautifulsoup4 lxml',
        file=sys.stderr,
    )

ROOT = Path(__file__).resolve().parents[3]
OPS_DIR = ROOT / 'crate' / 'server' / 'src' / 'core' / 'operations'
ATTRS_FILE = ROOT / 'crate' / 'kmip' / 'src' / 'kmip_2_1' / 'kmip_attributes.rs'
SUPPORT_MD = ROOT / 'documentation' / 'docs' / 'kmip_support' / 'support.md'
KMIP_DIR = ROOT / 'kmip'

# Map version to HTML file (relative to KMIP_DIR)
SPEC_FILES = {
    '1.0': 'v1.0/kmip-spec-1.0-os.html',
    '1.1': 'v1.1/kmip-spec-v1.1-os.html',
    '1.2': 'v1.2/kmip-spec-v1.2-os.html',
    '1.3': 'v1.3/kmip-spec-v1.3-os.html',
    '1.4': 'v1.4/kmip-spec-v1.4-os.html',
    '2.0': 'v2.0/kmip-spec-v2.0-os.html',
    '2.1': 'v2.1/kmip-spec-v2.1-os.html',
    '3.0': 'v3.0/kmip-spec-v3.0-csd02.html',
}

# The items of the KMIP 2.x "Certificate Attributes" section (2.0 §4.6). They are rows of a
# table, not section headings, so the heading parser does not see them; KMIP 1.4 only assigns
# them tags.
CERTIFICATE_ATTRIBUTE_ITEMS = frozenset(
    f'Certificate {role} {item}'
    for role in ('Subject', 'Issuer')
    for item in (
        'CN',
        'O',
        'OU',
        'Email',
        'C',
        'ST',
        'L',
        'UID',
        'Serial Number',
        'Title',
        'DC',
        'DN Qualifier',
    )
)


def normalize_operation_name(op_name: str) -> str:
    """
    Normalize operation names from KMIP specs to match our implementation naming.
    The specs use variations like "Derive Key", "Re-key", "Rekey Key Pair", etc.
    We normalize these to match the canonical names used in the code.

    Key normalizations:
    - "Derive Key" (KMIP 2.x) -> "DeriveKey" (matches 1.x and implementation)
    - "Rekey" variants -> "Re-key" with hyphen
    - "Set Attribute" -> "Set Attribute (Modify)"
    """
    # Map of spec variations to canonical names
    normalization_map = {
        'Derive Key': 'DeriveKey',  # KMIP 2.x uses "Derive Key", 1.x uses "DeriveKey"
        'Re key': 'Re-key',
        'Re key Key Pair': 'Re-key Key Pair',
        'Rekey': 'Re-key',  # KMIP 2.x "Rekey" -> "Re-key"
        'Rekey Key Pair': 'Re-key Key Pair',  # KMIP 2.x "Rekey Key Pair" -> "Re-key Key Pair"
        'Re certify': 'Re-certify',
        'Recertify': 'Re-certify',  # KMIP 2.x "Recertify" -> "Re-certify"
        'Set Attribute': 'Set Attribute (Modify)',
    }

    # Direct mapping
    if op_name in normalization_map:
        return normalization_map[op_name]

    # Return as-is if no normalization needed
    return op_name


def parse_kmip_spec_with_bs4(version: str) -> Dict[str, Set[str]]:
    """
    Parse KMIP specification HTML file using BeautifulSoup4 for accurate extraction.
    Extracts operations, attributes, managed objects, and key structures.
    """
    spec_file = KMIP_DIR / SPEC_FILES.get(version, '')

    if not spec_file.exists():
        print(
            f'  Warning: Spec file not found for version {version}: {spec_file}',
            file=sys.stderr,
        )
        return get_fallback_version_data(version)

    if not HAS_BS4:
        print(
            f'  Warning: BeautifulSoup4 not available, using fallback data',
            file=sys.stderr,
        )
        return get_fallback_version_data(version)

    try:
        content = spec_file.read_text(encoding='utf-8', errors='ignore')
        soup = BeautifulSoup(content, 'html.parser')

        operations = set()
        attributes = set()
        managed_objects = set()
        key_structures = set()
        base_objects = set()

        # Extract operations from section headings
        # In KMIP 1.x specs, operations are in section 4.x
        # In KMIP 2.x specs, operations are in section 6.x
        # Note: Some specs have no space between section number and name (e.g., "4.5Derive Key")

        # Determine which section contains operations based on version
        major_version = version.split('.')[0]
        operation_section = '6' if major_version in ('2', '3') else '4'

        # Operation names are matched strictly against the heading text (never as a
        # substring): "Get" must not match "Get Constraints", nor "Login" "Delegated Login".
        # Headings are <h2> in KMIP 1.x ("4.1 Create") and <h3> in KMIP 2.x ("6.1.8 Create").
        # The spec text splits some words ("H ash", "Re-key"/"Rekey"): compare without
        # whitespace and hyphens.
        def heading_key(name: str) -> str:
            return re.sub(r'[\s\-]', '', name).lower()

        known_ops = {
            heading_key(name): name
            for name in (
                'Activate',
                'Add Attribute',
                'Adjust Attribute',
                'Archive',
                'Cancel',
                'Certify',
                'Check',
                'Create',
                'Create Key Pair',
                'Create Split Key',
                'Decrypt',
                'Delegated Login',
                'Delete Attribute',
                'Derive Key',
                'DeriveKey',
                'Destroy',
                'Discover Versions',
                'Encrypt',
                'Export',
                'Get',
                'Get Attribute List',
                'Get Attributes',
                'Get Constraints',
                'Get Usage Allocation',
                'Hash',
                'Import',
                'Join Split Key',
                'Locate',
                'Log',
                'Login',
                'Logout',
                'MAC',
                'MAC Verify',
                'Modify Attribute',
                'Notify',
                'Obtain Lease',
                'Ping',
                'Poll',
                'Put',
                'Query',
                'RNG Retrieve',
                'RNG Seed',
                'Re-certify',
                'Recertify',
                'Re-key',
                'Rekey',
                'Re-key Key Pair',
                'Rekey Key Pair',
                'Recover',
                'Register',
                'Revoke',
                'Set Attribute',
                'Set Constraints',
                'Set Defaults',
                'Sign',
                'Signature Verify',
                'Validate',
            )
        }

        # KMIP 1.x: client-to-server operations are section 4, Notify and Put section 5.
        # KMIP 2.x: section 6 (6.1 client-to-server, 6.2 server-to-client).
        major_version = version.split('.')[0]
        operation_sections = '6' if major_version in ('2', '3') else '45'
        heading_re = re.compile(
            rf'^[{operation_sections}](?:\.\d+)+\s*(.+)$', re.DOTALL
        )

        for heading in soup.find_all(['h2', 'h3']):
            match = heading_re.match(heading.get_text(' ', strip=True))
            if not match:
                continue
            known_op = known_ops.get(heading_key(match.group(1)))
            if known_op:
                operations.add(normalize_operation_name(known_op))

        full_text = soup.get_text()
        # Derivation Method Asymmetric Key (0x00000008) exists since KMIP 1.4.
        if 'DeriveKey' in operations and re.search(
            r'Asymmetric\s+Key\s+0*8\b', full_text
        ):
            operations.add(DERIVE_KEY_ASYMMETRIC)

        if not operations:
            # A silent fallback to hard-coded data would make the support tables
            # drift from the specification: fail instead.
            print(
                f'Error: no operation heading found in {spec_file}; '
                'the spec layout changed, fix parse_kmip_spec_with_bs4',
                file=sys.stderr,
            )
            sys.exit(1)

        # Extract attributes from tables
        # Look for attribute definition tables
        for table in soup.find_all('table'):
            table_text = table.get_text()
            if 'Attribute' in table_text or 'Tag' in table_text:
                for row in table.find_all('tr'):
                    cells = row.find_all(['td', 'th'])
                    for cell in cells:
                        cell_text = cell.get_text(strip=True)
                        # Look for attribute names (typically start with capital, contain spaces/specific words)
                        if re.match(r'^[A-Z]', cell_text) and any(
                            word in cell_text
                            for word in [
                                'Date',
                                'Name',
                                'Type',
                                'Mask',
                                'Length',
                                'Algorithm',
                                'State',
                                'Identifier',
                                'Subject',
                                'Issuer',
                                'Usage',
                                'Link',
                            ]
                        ):
                            if 3 < len(cell_text) < 50:
                                attributes.add(cell_text)

        # Extract managed object types from the specification
        object_patterns = [
            'Certificate',
            'Symmetric Key',
            'Public Key',
            'Private Key',
            'Split Key',
            'Template',
            'Secret Data',
            'Opaque Data',
            'PGP Key',
        ]
        for obj in object_patterns:
            if obj in full_text:
                managed_objects.add(obj)

        # Extract key structures
        structure_patterns = [
            'Symmetric Key',
            'DSA Private Key',
            'DSA Public Key',
            'RSA Private Key',
            'RSA Public Key',
            'DH Private Key',
            'DH Public Key',
            'ECDSA Private Key',
            'ECDSA Public Key',
            'ECDH Private Key',
            'ECDH Public Key',
            'ECMQV Private Key',
            'ECMQV Public Key',
            'EC Private Key',
            'EC Public Key',
        ]
        for struct in structure_patterns:
            if struct in full_text:
                key_structures.add(struct)

        # Extract base objects presence by simple pattern search in spec text
        base_object_patterns = [
            'Attribute',
            'Credential',
            'Key Block',
            'Key Value',
            'Key Wrapping Data',
            'Key Wrapping Specification',
            'Transparent Key Structures',
            'Template-Attribute Structures',
            'Server Information',
            'Extension Information',
            'Data',
            'Data Length',
            'Signature Data',
            'MAC Data',
            'Nonce',
            'Correlation Value',
            'Init Indicator',
            'Final Indicator',
            'RNG Parameters',
            'Profile Information',
            'Validation Information',
            'Capability Information',
            'Authenticated Encryption Additional Data',
            'Authenticated Encryption Tag',
        ]
        for bo in base_object_patterns:
            if bo in full_text:
                base_objects.add(bo)

        # Combine with fallback data to ensure we don't miss anything
        fallback = get_fallback_version_data(version)

        final_operations = operations  # never empty: checked above

        return {
            'operations': final_operations,
            'attributes': attributes if attributes else fallback['attributes'],
            'managed_objects': (
                managed_objects if managed_objects else fallback['managed_objects']
            ),
            'base_objects': base_objects if base_objects else fallback['base_objects'],
            'key_structures': (
                key_structures if key_structures else fallback['key_structures']
            ),
        }
    except Exception as e:
        print(f'  Error parsing spec file {spec_file}: {e}', file=sys.stderr)
        import traceback

        traceback.print_exc()
        return get_fallback_version_data(version)


@lru_cache(maxsize=None)
def parse_kmip_spec(version: str) -> Dict[str, Set[str]]:
    """Parse KMIP specification HTML file for a specific version."""
    return parse_kmip_spec_with_bs4(version)


DERIVE_KEY_ASYMMETRIC = 'Derive Key (Derivation Method Asymmetric Key)'


def get_fallback_version_data(version: str) -> Dict[str, Set[str]]:
    """
    Provide fallback data for KMIP version support based on known specification evolution.
    This is used when spec parsing fails or as a baseline.
    All operation names use normalized forms to match implementation.
    """
    # KMIP 1.0 baseline operations (using normalized names)
    ops_v1_0 = {
        'Create',
        'Create Key Pair',
        'Register',
        'Re-key',
        'DeriveKey',  # Normalized: DeriveKey
        'Certify',
        'Re-certify',
        'Locate',
        'Check',
        'Get',
        'Get Attributes',  # Normalized: Re-certify
        'Get Attribute List',
        'Add Attribute',
        'Modify Attribute',
        'Delete Attribute',
        'Obtain Lease',
        'Get Usage Allocation',
        'Activate',
        'Revoke',
        'Destroy',
        'Archive',
        'Recover',
        'Validate',
        'Query',
        'Cancel',
        'Poll',
        'Notify',
        'Put',
        'Discover Versions',
    }

    # KMIP 1.1 added cryptographic operations
    ops_v1_1 = ops_v1_0 | {
        'Encrypt',
        'Decrypt',
        'Sign',
        'Signature Verify',
        'MAC',
        'MAC Verify',
        'RNG Retrieve',
        'RNG Seed',
        'Hash',
    }

    # KMIP 1.2 added Set Attribute and Re-key Key Pair (normalized)
    ops_v1_2 = ops_v1_1 | {'Set Attribute (Modify)', 'Re-key Key Pair'}  # Normalized

    # KMIP 1.3 added Split Key operations
    ops_v1_3 = ops_v1_2 | {'Create Split Key', 'Join Split Key'}

    # KMIP 1.4 added Import and Export
    ops_v1_4 = ops_v1_3 | {'Import', 'Export'}

    # KMIP 2.0 (same as 1.4)
    ops_v2_0 = ops_v1_4.copy()

    # KMIP 2.1 (same as 2.0)
    ops_v2_1 = ops_v2_0.copy()

    # KMIP 3.0 (same as 2.1)
    ops_v3_0 = ops_v2_1.copy()

    ops_by_version = {
        '1.0': ops_v1_0,
        '1.1': ops_v1_1,
        '1.2': ops_v1_2,
        '1.3': ops_v1_3,
        '1.4': ops_v1_4,
        '2.0': ops_v2_0,
        '2.1': ops_v2_1,
        '3.0': ops_v3_0,
    }

    # Managed objects (all versions support these core types)
    managed_objects = {
        'Certificate',
        'Symmetric Key',
        'Public Key',
        'Private Key',
        'Split Key',
        'Template',
        'Secret Data',
        'Opaque Data',
    }

    # Key structures (all versions)
    key_structures = {
        'Symmetric Key',
        'DSA Private Key',
        'DSA Public Key',
        'RSA Private Key',
        'RSA Public Key',
        'EC Private Key',
        'EC Public Key',
    }

    return {
        'operations': ops_by_version.get(version, ops_v3_0),
        'attributes': set(),  # Attributes are harder to track by version
        'managed_objects': managed_objects,
        'base_objects': set(),
        'key_structures': key_structures,
    }


def get_supported_versions() -> List[Tuple[int, int]]:
    """Extract supported KMIP versions from discover_versions.rs."""
    discover_file = OPS_DIR / 'discover_versions.rs'
    if not discover_file.exists():
        print(f'Warning: discover_versions.rs not found', file=sys.stderr)
        return [(2, 1)]

    content = discover_file.read_text(encoding='utf-8')
    versions = []

    # Parse the supported versions list
    version_pattern = (
        r'protocol_version_major:\s*(\d+),\s*protocol_version_minor:\s*(\d+)'
    )
    for match in re.finditer(version_pattern, content):
        major = int(match.group(1))
        minor = int(match.group(2))
        versions.append((major, minor))

    return versions if versions else [(2, 1)]


def get_operations_by_version() -> Dict[str, Set[str]]:
    """
    Determine which operations are available in each KMIP version.
    Parses actual OASIS KMIP specification HTML files.
    """
    print('Parsing KMIP specifications for operation support...')
    ops_by_version = {}

    for version in ['1.0', '1.1', '1.2', '1.3', '1.4', '2.0', '2.1', '3.0']:
        print(f'  Parsing KMIP {version}...')
        spec_data = parse_kmip_spec(version)
        ops_by_version[version] = spec_data['operations']
        print(f"    Found {len(spec_data['operations'])} operations")

    return ops_by_version


def determine_baseline_profile_compliance(implemented_ops: Set[str]) -> Dict[str, str]:
    """
    Determine baseline profile compliance based on KMIP profiles spec.

    Returns dict mapping profile names to compliance status.
    """
    # Baseline Server profile requirements (from KMIP Profiles v2.1 Section 4.1)
    baseline_required_ops = {
        'Discover Versions',
        'Query',
        'Create',
        'Register',
        'Get',
        'Destroy',
        'Locate',
        'Activate',
        'Revoke',
    }

    baseline_optional_ops = {
        'Get Attributes',
        'Add Attribute',
        'Delete Attribute',
        'Set Attribute (Modify)',
        'Encrypt',
        'Decrypt',
        'Sign',
        'Signature Verify',
        'MAC',
        'Export',
        'Import',
        'Create Key Pair',
        'Re-key',
        'Re-key Key Pair',
        'DeriveKey',
        'Certify',
        'Validate',
        'Hash',
    }

    profiles = {}

    # Check Baseline Server Profile
    required_missing = baseline_required_ops - implemented_ops
    optional_supported = baseline_optional_ops & implemented_ops

    if not required_missing:
        profiles['Baseline Server'] = (
            f'✅ Compliant (all {len(baseline_required_ops)} required + {len(optional_supported)}/{len(baseline_optional_ops)} optional)'
        )
    else:
        profiles['Baseline Server'] = (
            f"❌ Non-compliant (missing required: {', '.join(sorted(required_missing))})"
        )

    return profiles


def detect_implemented_operations() -> Set[str]:
    """
    Scan the operations directory and return set of implemented operation names.
    Dynamically detects operations by walking the directory structure:
    - .rs files represent single operations
    - directories contain files related to one operation
    """
    ops = set()

    if not OPS_DIR.exists():
        print(f'Warning: Operations directory not found: {OPS_DIR}', file=sys.stderr)
        return ops

    # Files to skip (utility modules, not KMIP operations)
    skip_files = {
        'mod.rs',
        'utils.rs',
        'error.rs',
        'dispatch.rs',
        'message.rs',
        'export_get.rs',  # Helper for export/get operations
        'digest.rs',  # Utility for digest operations
    }

    # Ping and Log have no module of their own: detect them from their dispatch arms.
    dispatch_file = OPS_DIR / 'dispatch.rs'
    if dispatch_file.exists():
        ops.update(
            _detect_ops_from_rust_content(
                dispatch_file.read_text(encoding='utf-8', errors='ignore')
            )
        )

    def name_to_operation(name: str) -> str:
        """Convert a file/directory name to KMIP operation name."""
        # Remove .rs extension if present
        name = name.replace('.rs', '')

        # Special cases for compound names and abbreviations
        special_cases = {
            'activate': 'Activate',
            'add_attribute': 'Add Attribute',
            'certify': 'Certify',
            'create': 'Create',
            'create_key_pair': 'Create Key Pair',
            'decrypt': 'Decrypt',
            'delete_attribute': 'Delete Attribute',
            'derive_key': 'DeriveKey',
            'destroy': 'Destroy',
            'discover_versions': 'Discover Versions',
            'encrypt': 'Encrypt',
            'export': 'Export',
            'get': 'Get',
            'get_attributes': 'Get Attributes',
            'get_attribute_list': 'Get Attribute List',
            'hash': 'Hash',
            'import': 'Import',
            'locate': 'Locate',
            'mac': 'MAC',
            'modify_attribute': 'Modify Attribute',
            'rng_retrieve': 'RNG Retrieve',
            'rng_seed': 'RNG Seed',
            'query': 'Query',
            'register': 'Register',
            'recertify': 'Re-certify',
            'rekey': 'Re-key',
            'rekey_keypair': 'Re-key Key Pair',
            'revoke': 'Revoke',
            'set_attribute': 'Set Attribute (Modify)',
            'sign': 'Sign',
            'signature_verify': 'Signature Verify',
            'validate': 'Validate',
        }

        if name in special_cases:
            return special_cases[name]

        # Generic conversion: snake_case to Title Case
        parts = name.split('_')
        return ' '.join(word.capitalize() for word in parts)

    # Walk through the operations directory
    for item in OPS_DIR.iterdir():
        # Skip hidden files and files in the skip list
        if item.name.startswith('.') or item.name in skip_files:
            continue

        if item.is_file() and item.suffix == '.rs':
            # It's a .rs file - represents a single operation
            op_name = name_to_operation(item.stem)
            ops.add(op_name)
            # Additionally, scan file content for embedded operation types (e.g., MACVerify in mac.rs)
            try:
                txt = item.read_text(encoding='utf-8', errors='ignore')
            except Exception:
                txt = ''

            ops.update(_detect_ops_from_rust_content(txt))
        elif item.is_dir():
            # It's a directory - check if it contains operation-related files
            # A directory represents one operation if it contains actual implementation files
            has_implementation = False
            for subitem in item.iterdir():
                if (
                    subitem.is_file()
                    and subitem.suffix == '.rs'
                    and subitem.name != 'mod.rs'
                ):
                    has_implementation = True
                    break

            if has_implementation:
                op_name = name_to_operation(item.name)
                ops.add(op_name)
                # Scan sub-files for embedded operation types
                for subitem in item.iterdir():
                    if subitem.is_file() and subitem.suffix == '.rs':
                        try:
                            txt = subitem.read_text(encoding='utf-8', errors='ignore')
                        except Exception:
                            txt = ''
                        ops.update(_detect_ops_from_rust_content(txt))

    return ops


def _detect_ops_from_rust_content(rust_source: str) -> Set[str]:
    """Heuristically detect KMIP operations used/implemented inside a Rust source file.

    This complements filename-based detection to catch cases where multiple operations
    live in the same module (e.g., MAC and MAC Verify in mac.rs).

    Strategy:
    - Look for kmip_operations::{ ... } imports and collect request types
    - Look for async function handlers with well-known names (e.g., mac_verify)
    - Map Rust request type names to display names used in the README
    """
    detected: Set[str] = set()

    rust_to_op = {
        'Activate': 'Activate',
        'AddAttribute': 'Add Attribute',
        'AdjustAttribute': 'Adjust Attribute',
        'Archive': 'Archive',
        'Certify': 'Certify',
        'Check': 'Check',
        'Create': 'Create',
        'CreateKeyPair': 'Create Key Pair',
        'Decrypt': 'Decrypt',
        'DeleteAttribute': 'Delete Attribute',
        'DeriveKey': 'DeriveKey',
        'Destroy': 'Destroy',
        'DiscoverVersions': 'Discover Versions',
        'Encrypt': 'Encrypt',
        'Export': 'Export',
        'Get': 'Get',
        'GetAttributeList': 'Get Attribute List',
        'GetAttributes': 'Get Attributes',
        'GetConstraints': 'Get Constraints',
        'GetUsageAllocation': 'Get Usage Allocation',
        'Hash': 'Hash',
        'Import': 'Import',
        'Locate': 'Locate',
        'Log': 'Log',
        'Login': 'Login',
        'Logout': 'Logout',
        'MAC': 'MAC',
        'MACVerify': 'MAC Verify',
        'ModifyAttribute': 'Modify Attribute',
        'PKCS11': 'PKCS11',  # non-standard KMIP extension, may be omitted in spec-based table
        'Ping': 'Ping',
        'Query': 'Query',
        'ReKey': 'Re-key',
        'ReCertify': 'Re-certify',
        'ReKeyKeyPair': 'Re-key Key Pair',
        'Recover': 'Recover',
        'Register': 'Register',
        'Revoke': 'Revoke',
        'RNGRetrieve': 'RNG Retrieve',
        'RNGSeed': 'RNG Seed',
        'SetAttribute': 'Set Attribute (Modify)',
        'SetConstraints': 'Set Constraints',
        'SetDefaults': 'Set Defaults',
        'Sign': 'Sign',
        'SignatureVerify': 'Signature Verify',
        'Validate': 'Validate',
    }

    # 1) Parse kmip_operations import lists
    for m in re.finditer(r'kmip_operations::\{([^}]+)\}', rust_source):
        items = [s.strip() for s in m.group(1).split(',')]
        for it in items:
            # Remove generic type suffixes or trailing tokens
            it = re.sub(r'\s+as\s+\w+$', '', it)  # strip aliases
            it = it.strip()
            if not it:
                continue
            # Only consider request type names (Response variants are ignored)
            if it.endswith('Response'):
                continue
            disp = rust_to_op.get(it)
            if disp:
                detected.add(disp)

    # 2) Look for well-known handler function names when imports are absent
    handler_map = {
        r'\bmac_verify\s*\(': 'MAC Verify',
        r'\bsignature_verify\s*\(': 'Signature Verify',
        r'\brng_retrieve\s*\(': 'RNG Retrieve',
        r'\brng_seed\s*\(': 'RNG Seed',
        r'\bmodify_attribute\s*\(': 'Modify Attribute',
        r'\bset_attribute\s*\(': 'Set Attribute (Modify)',
        r'\bget_constraints\s*\(': 'Get Constraints',
        r'\bderive_key_asymmetric\s*\(': DERIVE_KEY_ASYMMETRIC,
    }
    for pattern, disp in handler_map.items():
        if re.search(pattern, rust_source):
            detected.add(disp)

    return detected


def parse_attributes() -> List[str]:
    """Parse the Attribute enum from kmip_attributes.rs and return list of attribute names."""
    if not ATTRS_FILE.exists():
        print(f'Warning: Attributes file not found: {ATTRS_FILE}', file=sys.stderr)
        return []

    content = ATTRS_FILE.read_text(encoding='utf-8')

    # Find the enum Attribute { ... } block
    enum_match = re.search(r'pub enum Attribute\s*\{(.*?)\n\}', content, re.DOTALL)
    if not enum_match:
        print(
            "Warning: Could not find 'pub enum Attribute' in attributes file",
            file=sys.stderr,
        )
        return []

    enum_body = enum_match.group(1)

    # Extract variant names (handle both simple and complex variants)
    # Patterns: VariantName(...), VariantName(type), VariantName
    variants = []
    for line in enum_body.split('\n'):
        line = line.strip()
        if not line or line.startswith('///') or line.startswith('//'):
            continue

        # Match variant declaration
        match = re.match(r'([A-Z][A-Za-z0-9]*)\s*[\(,]', line)
        if match:
            variant_name = match.group(1)
            # Convert camelCase to readable format with special handling for X509
            if variant_name.startswith('X509Certificate'):
                # Handle X509CertificateIdentifier -> X.509 Certificate Identifier
                rest = variant_name[15:]  # Remove X509Certificate
                readable_name = 'X.509 Certificate ' + re.sub(
                    r'([a-z])([A-Z])', r'\1 \2', rest
                )
            elif variant_name == 'Pkcs12FriendlyName':
                readable_name = 'PKCS#12 Friendly Name'
            else:
                readable_name = re.sub(r'([a-z])([A-Z])', r'\1 \2', variant_name)
                readable_name = re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1 \2', readable_name)

            variants.append(readable_name)

    return sorted(set(variants))


def _normalize_attr_name(name: str) -> str:
    """Normalize an attribute name for fuzzy comparison (spec ↔ server).

    Lowercases, strips punctuation/extra spaces, and strips a trailing 's' so
    that e.g. "Protection Storage Mask" and "Protection Storage Masks" match.
    """
    name = re.sub(r'\s+', ' ', name).strip().lower()
    name = re.sub(r'[^a-z0-9 ]', '', name)  # drop . # etc.
    name = name.rstrip('s')  # mask vs masks, parameter vs parameters …
    return name


def get_attributes_in_spec_version(version: str) -> Set[str]:
    """Return attribute names defined in the given KMIP version specification.

    Extracts section headings from the attributes chapter (chapter 3 in KMIP
    1.x; chapter 4 in KMIP 2.x/3.x) using BeautifulSoup.  Falls back to a
    hardcoded table when BS4 is unavailable or the spec file is missing.

    Names are returned in their canonical spec form (e.g. "Always Sensitive").
    """
    spec_file = KMIP_DIR / SPEC_FILES.get(version, '')

    if HAS_BS4 and spec_file.exists():
        try:
            content = spec_file.read_text(encoding='utf-8', errors='ignore')
            soup = BeautifulSoup(content, 'html.parser')
            major = version.split('.')[0]
            chapter = '3' if major == '1' else '4'
            attrs: Set[str] = set()
            for h in soup.find_all(['h2', 'h3']):
                # Normalise whitespace first so multi-line headings (e.g.
                # "Application Specific\nInformation") are collapsed before
                # the regex runs.
                raw_text = h.get_text(' ', strip=True)
                text = re.sub(r'\s+', ' ', raw_text).strip()
                m = re.match(rf'^{chapter}\.(\d+)\s*(.*)', text)
                if not m:
                    continue
                name = re.sub(r'\s+', ' ', m.group(2)).strip()
                # Skip empty names, pure-numeric sub-section noise, and
                # sentence fragments that start with lowercase / digit
                if not name or re.match(r'^[0-9\.]', name):
                    continue
                if not name[0].isupper():
                    continue
                attrs.add(name)
            if attrs:
                if 'Certificate Attributes' in attrs:
                    attrs |= CERTIFICATE_ATTRIBUTE_ITEMS
                return attrs
        except Exception as exc:
            print(f'  Warning: Failed to parse spec {version}: {exc}', file=sys.stderr)

    # ------------------------------------------------------------------
    # Fallback: hardcoded data derived from reading the specification
    # ------------------------------------------------------------------
    # Base set present in KMIP 1.0
    base: Set[str] = {
        'Unique Identifier',
        'Name',
        'Object Type',
        'Cryptographic Algorithm',
        'Cryptographic Length',
        'Cryptographic Parameters',
        'Cryptographic Domain Parameters',
        'Certificate Type',
        'Certificate Identifier',
        'Certificate Subject',
        'Certificate Issuer',
        'Digest',
        'Operation Policy Name',
        'Cryptographic Usage Mask',
        'Lease Time',
        'Usage Limits',
        'State',
        'Activation Date',
        'Process Start Date',
        'Protect Stop Date',
        'Deactivation Date',
        'Destroy Date',
        'Compromise Occurrence Date',
        'Compromise Date',
        'Revocation Reason',
        'Archive Date',
        'Object Group',
        'Link',
        'Application Specific Information',
        'Contact Information',
        'Last Change Date',
        'Custom Attribute',
    }
    v11: Set[str] = {
        'Fresh',
        'Alternative Name',
        'Certificate Length',
        'X.509 Certificate Identifier',
        'X.509 Certificate Subject',
        'X.509 Certificate Issuer',
        'Digital Signature Algorithm',
        'Initial Date',
        'Compromise Occurrence Date',
        'Revocation Reason',
        'Archive Date',
        'Destroy Date',
        'Deactivation Date',
        'Application Specific Information',
        'Process Start Date',
        'Protect Stop Date',
        'Activation Date',
        'Random Number Generator',
    }
    v12: Set[str] = {
        'Key Value Location',
        'Key Value Present',
        'Original Creation Date',
    }
    v13: Set[str] = {'Compromise Occurrence Date', 'Random Number Generator'}
    v14: Set[str] = {
        'Always Sensitive',
        'Never Extractable',
        'Extractable',
        'Sensitive',
        'Digital Signature Algorithm',
        'Description',
        'Comment',
        'PKCS#12 Friendly Name',
        'X.509 Certificate Identifier',
    }
    v20: Set[str] = {
        'Key Format Type',
        'Certificate Attributes',
        *CERTIFICATE_ATTRIBUTE_ITEMS,
        'Opaque Data Type',
        'Short Unique Identifier',
        'NIST Key Type',
        'Protection Level',
        'Protection Period',
        'Protection Storage Mask',
        'Quantum Safe',
        'Vendor Attribute',
    }
    v21: Set[str] = {
        'Rotate Automatic',
        'Rotate Date',
        'Rotate Generation',
        'Rotate Interval',
        'Rotate Latest',
        'Rotate Name',
        'Rotate Offset',
    }

    major_i, minor_i = (int(x) for x in version.split('.'))
    result = set(base)
    if (major_i, minor_i) >= (1, 1):
        result |= v11
    if (major_i, minor_i) >= (1, 2):
        result |= v12
    if (major_i, minor_i) >= (1, 3):
        result |= v13
    if (major_i, minor_i) >= (1, 4):
        result |= v14
    if (major_i, minor_i) >= (2, 0):
        result |= v20
    if (major_i, minor_i) >= (2, 1):
        result |= v21
    return result


def get_attribute_version_matrix(
    attrs: List[str],
    attrs_support: Dict[str, str],
    versions: List[str],
) -> Dict[str, Dict[str, str]]:
    """Build a per-attribute, per-KMIP-version support matrix.

    Each cell contains one of:
      ✅  attribute defined in that KMIP version AND implemented by the server
      ❌  attribute defined in that KMIP version but NOT implemented
      N/A attribute NOT defined in that KMIP version (spec gap)
      🔧  Cosmian-specific extension absent from every standard version

    The function normalises names for matching because the KMIP spec may use
    "NIST Key Type" while the server Rust code produces "Nist Key Type", and
    "Protection Storage Mask" vs "Protection Storage Masks", etc.
    """
    # Build {version: {normalised_name: canonical_spec_name}}
    spec_by_version: Dict[str, Dict[str, str]] = {}
    for v in versions:
        spec_attrs = get_attributes_in_spec_version(v)
        spec_by_version[v] = {_normalize_attr_name(a): a for a in spec_attrs}

    # Normalised names of ALL spec attributes across all tracked versions
    all_spec_normalised: Set[str] = {nk for d in spec_by_version.values() for nk in d}

    matrix: Dict[str, Dict[str, str]] = {}
    for attr in attrs:
        norm = _normalize_attr_name(attr)
        implemented = attrs_support.get(attr, '❌') == '✅'
        # Is this attribute present in at least one KMIP version?
        in_any_spec = norm in all_spec_normalised
        row: Dict[str, str] = {}
        for v in versions:
            in_spec = norm in spec_by_version[v]
            if not in_spec:
                if not in_any_spec:
                    # Cosmian extension – mark all columns as 🔧
                    row[v] = '🔧'
                else:
                    row[v] = 'N/A'
            else:
                row[v] = '✅' if implemented else '❌'
        matrix[attr] = row

    return matrix


def map_operation_support(ops: Set[str]) -> Dict[str, str]:
    """Map operation names to support status (✅ or ❌)."""
    # Complete list of KMIP operations from the spec
    all_operations = [
        'Create',
        'Create Key Pair',
        'Register',
        'Re-key',
        'Re-key Key Pair',
        'DeriveKey',
        DERIVE_KEY_ASYMMETRIC,
        'Certify',
        'Re-certify',
        'Locate',
        'Check',
        'Get',
        'Get Attributes',
        'Get Attribute List',
        'Get Constraints',
        'Add Attribute',
        'Adjust Attribute',
        'Set Attribute (Modify)',
        'Delete Attribute',
        'Obtain Lease',
        'Get Usage Allocation',
        'Activate',
        'Revoke',
        'Destroy',
        'Archive',
        'Recover',
        'Validate',
        'Query',
        'Cancel',
        'Poll',
        'Notify',
        'Put',
        'Discover Versions',
        'Encrypt',
        'Decrypt',
        'Sign',
        'Signature Verify',
        'MAC',
        'MAC Verify',
        'RNG Retrieve',
        'RNG Seed',
        'Hash',
        'Create Split Key',
        'Join Split Key',
        'Export',
        'Import',
        'Login',
        'Logout',
        'Delegated Login',
        'Set Constraints',
        'Set Defaults',
        'Log',
        'Ping',
    ]

    return {op: '✅' if op in ops else '❌' for op in all_operations}


def get_version_support_for_operation(
    op_name: str, ops_by_version: Dict[str, Set[str]], implemented: bool
) -> Dict[str, str]:
    """
    Determine support status for an operation across KMIP versions.
    Returns dict mapping version to status symbol.
    """
    result = {}
    for version in ['1.0', '1.1', '1.2', '1.3', '1.4', '2.0', '2.1', '3.0']:
        if op_name in ops_by_version.get(version, set()):
            # Operation exists in this KMIP version
            result[version] = '✅' if implemented else '❌'
        else:
            # Operation doesn't exist in this version
            result[version] = 'N/A'
    return result


def group_version_columns(version_support: Dict[str, str]) -> List[Tuple[str, str]]:
    """
    Group consecutive KMIP versions with identical support status.
    Returns list of (version_range, status) tuples.

    Example: {'1.0': '✅', '1.1': '✅', '1.2': '✅'} -> [('1.0-1.2', '✅')]
    """
    versions = ['1.0', '1.1', '1.2', '1.3', '1.4', '2.0', '2.1', '3.0']
    if not version_support:
        return []

    groups = []
    start_ver = None
    prev_status = None
    start_idx = 0

    for i, ver in enumerate(versions):
        status = version_support.get(ver, 'N/A')

        if prev_status is None:
            # First version
            start_ver = ver
            start_idx = i
            prev_status = status
        elif status != prev_status:
            # Status changed, save previous group
            end_ver = versions[i - 1]

            if start_ver == end_ver:
                groups.append((start_ver, prev_status))
            else:
                groups.append((f'{start_ver}-{end_ver}', prev_status))

            start_ver = ver
            start_idx = i
            prev_status = status

    # Add final group
    if start_ver:
        end_ver = versions[-1]
        if start_ver == end_ver:
            groups.append((start_ver, prev_status))
        else:
            groups.append((f'{start_ver}-{end_ver}', prev_status))

    return groups


# Attributes named in operation code without being implemented: `lease_time` there is the Login
# ticket parameter; the server never sets the Lease Time attribute and Obtain Lease is missing.
UNSUPPORTED_ATTRIBUTES = {'Lease Time'}


def map_attribute_support(attrs: List[str]) -> Dict[str, str]:
    """Map attributes to support status by scanning server operations for usage.

    A ✅ indicates the attribute appears in at least one operation implementation under
    `crate/server/src/core/operations`, including the attribute handlers (Add/Delete/Set/Get Attribute).
    """

    ops_dir = OPS_DIR
    # Don't exclude attribute handlers anymore; they indicate real support for those attributes
    exclude_files: Set[str] = set()

    # Build a map from readable attribute name -> possible field identifiers in code
    def camel_to_snake(name: str) -> str:
        # Special cases
        if name.startswith('X.509'):
            # e.g., X.509 Certificate Identifier -> x_509_certificate_identifier
            tail = name.replace('X.509 ', '')
            snake_tail = re.sub(r'[^A-Za-z0-9]+', ' ', tail)
            snake_tail = re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1 \2', snake_tail)
            snake_tail = re.sub(r'([a-z])([A-Z])', r'\1 \2', snake_tail)
            snake_tail = '_'.join(snake_tail.lower().split())
            return 'x_509_' + snake_tail
        if name.startswith('PKCS#12'):
            tail = name.replace('PKCS#12 ', '')
            snake_tail = re.sub(r'[^A-Za-z0-9]+', ' ', tail)
            snake_tail = re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1 \2', snake_tail)
            snake_tail = re.sub(r'([a-z])([A-Z])', r'\1 \2', snake_tail)
            snake_tail = '_'.join(snake_tail.lower().split())
            return 'pkcs_12_' + snake_tail

        # Generic conversion
        cleaned = re.sub(r'[^A-Za-z0-9]+', ' ', name)
        cleaned = re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1 \2', cleaned)
        cleaned = re.sub(r'([a-z])([A-Z])', r'\1 \2', cleaned)
        return '_'.join(cleaned.lower().split())

    # Scan operations for occurrences
    ops_texts: List[Tuple[str, str]] = []
    if ops_dir.exists():
        for item in ops_dir.iterdir():
            if (
                item.is_file()
                and item.suffix == '.rs'
                and item.name not in exclude_files
            ):
                try:
                    ops_texts.append((item.name, item.read_text(encoding='utf-8')))
                except Exception:
                    continue
            elif item.is_dir():
                for sub in item.iterdir():
                    if (
                        sub.is_file()
                        and sub.suffix == '.rs'
                        and sub.name not in exclude_files
                    ):
                        try:
                            ops_texts.append(
                                (sub.name, sub.read_text(encoding='utf-8'))
                            )
                        except Exception:
                            continue

    result: Dict[str, str] = {}
    for readable in attrs:
        if readable in UNSUPPORTED_ATTRIBUTES:
            result[readable] = '❌'
            continue
        snake = camel_to_snake(readable)
        supported = False

        # Special-case: Vendor Attribute
        # The server supports Vendor Attributes via Add/Set/Delete/Get Attribute, and also
        # references them in other paths (message filtering, cover_crypt utilities, etc.).
        # The token often appears as `vendor_attributes` (plural) or `VendorAttribute` type.
        if readable.lower().strip() == 'vendor attribute':
            vendor_patterns = [
                re.compile(r'\bvendor_attribute\b'),
                re.compile(r'\bvendor_attributes\b'),
                re.compile(r'\bVendorAttribute\b'),
                re.compile(r'\bVendorAttributeReference\b'),
            ]
            for _, text in ops_texts:
                if any(p.search(text) for p in vendor_patterns):
                    supported = True
                    break
            result[readable] = '✅' if supported else '❌'
            continue

        pattern = re.compile(rf'\b{re.escape(snake)}s?\b')
        for _, text in ops_texts:
            if pattern.search(text):
                supported = True
                break
        result[readable] = '✅' if supported else '❌'

    return result


# Behaviour of the operations that carry server-side state; verified against
# crate/server/src/core/operations/{login,constraints}.rs and core/ticket handling.
LOGIN_CONSTRAINTS_SECTION = """
### Login tickets and constraints

- **Login** issues a 32-byte random ticket (Ticket Type `Login`) bound to the user that the
  transport authenticated (TLS client certificate, JWT, API token or default user). A Request
  Message whose header carries a `Ticket` credential is processed only if the ticket is known,
  unexpired and issued to that same user (else `Invalid Ticket`) and has requests left (else
  `Usage Limit Exceeded`); each message consumes one request. Tickets never replace transport
  authentication.
    - Lease Time: an Interval in seconds; 0 or absent selects 1 hour; capped at 24 hours. The
    Date Time form is not supported.
    - Request Count: absent means unlimited within the lease; zero or negative is
    `Invalid Field`. Usage Limits are not supported (`Feature Not Supported`).
    - At most 10,000 live tickets, 64 per user (`Server Limit Exceeded` beyond).
- **Logout** invalidates a ticket issued to the same user, whatever requests it has left
  (else `Invalid Ticket`). Delegated Login (rights-restricted tickets) is not supported.
- A Request Message carrying a Hashed Password credential is refused with `Feature Not Supported`:
  the server holds no client password and cannot return the Server Hashed Password.
- A KMIP 2.x Request Message carrying `Asynchronous Indicator = Mandatory` is refused with
  `Feature Not Supported` (without consuming `Login` tickets), since asynchronous operations
  (`Poll`, `Cancel`) are not implemented; `Optional` and `Prohibited` execute synchronously.
- **Set Constraints** replaces the server-wide constraint set; a request without Constraints
  clears it. **Get Constraints** returns it as set. Set Constraints requires the Crypto Officer
  role; when no Crypto Officer is configured the request is refused with `Permission Denied`
  (fail-closed since 5.30.0).
- While constraints are set, every object stored by Create, Create Key Pair, Register,
  Import, Derive Key, Re-key, Re-key Key Pair (including automatic rotation), Re-certify,
  Certify, Create Split Key and Join Split Key must satisfy at least one constraint (Object
  Type listed, Object Group listed, every listed attribute value present), otherwise the
  operation fails with `Constraint Violation`. Attribute changes on existing objects are not
  checked.
- Tickets and constraints are held in memory only: they are lost on restart and not shared
  between server instances.

### Archive, Adjust Attribute, usage allocations and defaults

- **[Archive and Recover](_archive.md)**: Archive records the request only: it sets the
  Archive Date and the Last Change Date, and the object stays on-line and usable (see the
  [managed-object lifecycle](lifecycle.md)). Only the owner or an active Crypto Officer may archive
  (else `Permission Denied`); archiving an archived object returns `Object Archived`.
  **Recover** deletes the Archive Date; on an object that is not archived it succeeds without
  change. Objects stored on an HSM return `Feature Not Supported`, destroyed objects
  `Item Not Found`. An Archive Date sent in a Create, Create Key Pair or Register request is
  ignored, and a Re-key or Re-certify replacement starts without one.
- **Adjust Attribute** follows the Set Attribute rules (Set Attribute grant, owner or Crypto
  Officer; attribute and lifecycle checks) and is atomic:
    - intervals (Protection Period, Rotate Interval, Rotate Offset): Increment or Decrement by
    the Adjustment Value (default 1, absent attribute starts at 0); a result outside 0 to
    2^32-1 returns `Numeric Range`;
    - dates (Activation, Deactivation, Process Start and Protect Stop Date): Increment or Decrement
    by a number of seconds; an absent date returns `Item Not Found`;
    - booleans (Sensitive, Extractable, Quantum Safe, Rotate Automatic): Negate only (absent is
    false);
    - any other combination returns `Invalid Data Type`, a read-only attribute (including Lease
    Time, not modifiable by clients) `Read Only Attribute`, a vendor attribute or HSM object
    `Feature Not Supported`.
- **Get Usage Allocation** takes a positive Usage Limits Count (else `Invalid Field`) from the
  Usage Limits of an Active symmetric, private or public key that has an Encrypt, Sign, MAC
  Generate or Wrap Key usage, before its Protect Stop Date (else `Wrong Key Lifecycle State`).
  The Count is shared with server-side Encrypt, Sign and MAC. It needs the owner, the Crypto
  Officer or an Encrypt/MAC (symmetric), Sign (private) or Encrypt (public) grant; a Get grant
  implies them. A key without Usage Limits returns `Attribute Not Found`; a count above the
  remaining one `Usage Limit Exceeded`.
- **Set Defaults** requires the Crypto Officer role (`Permission Denied` otherwise or when none is
  configured); missing or empty Defaults Information clears them. Allowed attributes:
  Cryptographic Algorithm, Length, Domain Parameters and Parameters, Cryptographic Usage Mask,
  Sensitive, Extractable, Object Group, Usage Limits, Protection Level, Protection Period and
  Quantum Safe (else `Invalid Field`). Defaults fill omitted attributes of Create and Create Key
  Pair requests only (Object Group defaults apply to the listed groups only; an empty Object
  Groups structure returns `Invalid Field`) and are re-checked against the algorithm policy.
  Query with Query Defaults Information returns them. They are held in memory only: lost on
  restart and not shared between server instances (in a cluster, set them on every node: see
  [State kept on each node](../installation/cluster_coordination.md#state-kept-on-each-node)).

PKCS#11 needs an HSM and a configured Crypto Officer; Query lists it only when both are configured.

- **Query Profiles** returns one Profile Information: Baseline Server (KMIP 2.0, 2.1); KMIP
  1.3/1.4 clients receive the vendor extension `KMIP21` (`0x80000001`) instead.
- **Query Validations** returns, in FIPS builds, the NIST CMVP certificate #5586 of the OpenSSL
  FIPS Provider 3.5.9 (FIPS 140-3, level 1, software), fixed at build time even when
  `OPENSSL_MODULES` points to another FIPS provider; non-FIPS builds return no Validation
  Information (KMIP 2.1 §6.1.40 allows it).
- **Ping** (KMIP 2.1 only) answers with an empty response; **Log** (KMIP 2.0 and 2.1) records
  the message in the server log.
- **Derive Key** with Derivation Method `Asymmetric Key` is available in non-FIPS builds only;
  FIPS builds refuse it with `Feature Not Supported`.
- **Derive Key** Derivation Methods: FIPS builds support `PBKDF2`, `HKDF`, `NIST800-108-C` (in the HSM
  for an HSM base key, else in software) and `NIST800-108-F`; non-FIPS builds also support
  `NIST800-108-DPI`, `ENCRYPT`, `AWS Signature Version 4`, `HASH`, `HMAC` and `Asymmetric Key`. See
  [Key derivation](../certifications_and_compliance/cryptographic_algorithms/algorithms.md#key-derivation-kmip-derivekey).
"""

# Behaviours that knowingly differ from the KMIP specification. Each quote is copied from
# kmip/v2.1/kmip-spec-v2.1-os.html or from the OASIS KMIP Profiles v2.1 HTML.
DEVIATIONS_SECTION = """
## Deviations from the KMIP specification

- **Sign and Signature Verify without Cryptographic Parameters.** KMIP 2.1 §6.1.55 (Table 334)
  and §6.1.56 (Table 337): "If there are no Cryptographic Parameters associated with the Managed
  Cryptographic Object and the algorithm requires parameters then the operation SHALL return with
  a Result Status of Operation Failed." When neither the request nor the key names a scheme, the
  server signs with defaults instead: RSASSA-PSS for software RSA keys, ECDSA for software EC
  keys, and PKCS#1 v1.5 for RSA keys on an HSM, with SHA-256. For pre-digested data, RSA uses the
  hash matching the digest length, and ECDSA signs the supplied digest as given. See
  [signature scheme selection](https://docs.cosmian.com/key_management_system/kmip_support/_signature.html#signature-scheme-selection).
- **Rotate Automatic is modifiable by the client.** KMIP 2.1 §4.48 (Table 126) lists
  "Modifiable by client" and "Deletable by client" as "No". The server refuses Add Attribute and
  Delete Attribute for it, but accepts Set Attribute and Modify Attribute, which the `ckms`
  rotation policy relies on.
- **Rotate Name must equal the key's Unique Identifier at Create.** This is a server rule, not a
  deviation: KMIP 2.1 §4.53 says "The key management system MAY specify rules by which the
  client creates valid rotate names." A Create whose Rotate Name differs from the new object's
  Unique Identifier is refused with `Invalid_Field`; set the Unique Identifier to the key set
  name when creating the first key of a rotated set.
- **Post-quantum algorithms use KMIP 3.0 values in KMIP 2.x.** KMIP 2.1 §11: "Values not listed
  (outside the range 80000000 to 8FFFFFFF) are reserved for future KMIP versions." Until KMIP 3.0
  is supported ([#952](https://github.com/Cosmian/kms/issues/952)), KMIP 2.0 and 2.1 requests use
  the KMIP 3.0 Cryptographic Algorithm values: ML-KEM `0x00000039` to `0x0000003B`, ML-DSA
  `0x0000003C` to `0x0000003E` and SLH-DSA `0x0000003F` to `0x0000004A`.
- **Register of a Certificate Request is refused.** KMIP 2.1 §6.1.43 (Table 291) accepts "Any
  Object (Section 2)", and §2.2 defines the Certificate Request as "A Managed Cryptographic Object
  containing the Certificate Request." The server returns `Feature Not Supported`: send the
  PKCS#10 request inline in Certify.
- **Register of a Split Key is refused.** §2.8 defines the Split Key as "A Managed Cryptographic
  Object that is a Split Key." The server returns `Feature Not Supported`: Split Keys come from
  Create Split Key only.
- **3DES Cryptographic Length 112 is accepted.** KMIP Profiles 2.1 §5.7.4 (Symmetric Key Foundry
  Server) lists "168 (3DES)" as the only 3DES value of Cryptographic Length. Create also accepts
  112 (two-key 3DES); any other length, including 192, returns `Invalid Attribute Value`.
- **3DES Encrypt is refused.** NIST SP 800-131A Rev. 2 disallows Triple-DES encryption, so an
  Encrypt with a 3DES key returns `Unsupported Cryptographic Parameters`.
- **Set Constraints requires the Crypto Officer role.** KMIP 2.1 §6.1.52 sets no authorization
  rule for it; requiring a configured Crypto Officer is an implementation choice.
- **Set Defaults requires the Crypto Officer role.** KMIP 2.1 §6.1.53 sets no authorization
  rule for it; requiring a configured Crypto Officer is an implementation choice.
- **Archived objects stay on-line.** KMIP 2.1 §6.1.4: Archive "is used to specify that a Managed
  Object MAY be archived." The server only records the Archive Date; a Locate with only
  Archival Storage in its Storage Status Mask returns no object. See
  [Archive and Recover](_archive.md) and the [managed-object lifecycle](lifecycle.md).
- **Adjust Attribute does not adjust vendor attributes.** They return `Feature Not Supported`.
- **JSON mask strings are not supported yet.** KMIP Profiles 2.1 §5.5.1.6.4: "Integer mask
  values can also be encoded as a String containing mask components. JSON uses | as the
  separator." The server accepts only a JSON number or a `0x` hex string for Cryptographic Usage
  Mask and Storage Status Mask; a string such as `"Encrypt|Decrypt"` fails with
  `Invalid value for integer hex String`.
"""


def generate_support_markdown(
    ops_support: Dict[str, str],
    attrs_support: Dict[str, str],
    ops_by_version: Dict[str, Set[str]],
    implemented_ops: Set[str],
    profile_compliance: Dict[str, str],
    server_versions: List[Tuple[int, int]],
    field_support: Dict[str, Dict[str, Set[str]]] = None,
    attrs_version_matrix: Dict[str, Dict[str, str]] = None,
) -> str:
    """Generate the complete support.md content with version-aware tables."""

    # Format server supported versions
    versions = [f'{maj}.{min}' for maj, min in server_versions]
    version_str = ', '.join(versions)

    # Reverse to show oldest to newest (1.0 to 2.1) in tables
    versions = list(reversed(versions))

    md = f"""# KMIP support by Eviden KMS

This page summarizes the KMIP coverage in Eviden KMS. The support status is
derived from the actual implementation in `crate/server/src/core/operations`.

**Eviden KMS Server supports KMIP versions:** {version_str}

Legend:

- ✅ Fully supported
- ❌ Not implemented
- 🚫 Deprecated
- N/A Not applicable (operation/attribute not defined in that KMIP version)

## KMIP Baseline Profile Compliance
"""

    # Add profile compliance section
    for profile_name, status in profile_compliance.items():
        md += f'\n**{profile_name}:** {status}\n\n'

    md += """The Baseline Server profile (defined in KMIP Profiles v2.1 Section 4.1) requires:

- **Required operations:** Discover Versions, Query, Create, Register, Get, Destroy, Locate, Activate, Revoke
- **Optional operations:** Many additional operations for extended functionality

## KMIP Coverage

### Messages

| Message          | Support |
| ---------------- | ------: |
| Request Message  |      ✅ |
| Response Message |      ✅ |

### Operations by KMIP Version

The following table shows operation support across all KMIP versions.

"""

    # Build operations table with all version columns
    # Get all operations from ops_support (which are the canonical operation names)
    all_operations = sorted(ops_support.keys())

    # Create table header with version columns
    md += '| Operation |'
    for version in versions:
        md += f' {version} |'
    md += '\n'

    md += '| --------- |'
    for _ in versions:
        md += ' :-----: |'
    md += '\n'

    # Add operation rows
    for op in all_operations:
        is_implemented = ops_support[op] == '✅'
        version_support = get_version_support_for_operation(
            op, ops_by_version, is_implemented
        )

        md += f'| {op:<22} |'
        for version in versions:
            status = version_support.get(version, 'N/A')
            md += f' {status:^7} |'
        md += '\n'

    md += LOGIN_CONSTRAINTS_SECTION
    md += """\n### Methodology

- Operations marked ✅ are backed by a Rust implementation file under `crate/server/src/core/operations`.
- Operations marked ❌ are defined in the KMIP specification but not implemented in Eviden KMS.
- Operations marked N/A do not exist in that particular KMIP version.
- This documentation is auto-generated by analyzing source code and KMIP specifications.

If you spot a mismatch or want to extend coverage, please open an issue or PR.

### Managed Objects

The following table shows managed object support across all KMIP versions.

"""

    # Build managed objects table with version columns
    managed_objects_list = [
        'Certificate',
        'Symmetric Key',
        'Public Key',
        'Private Key',
        'Split Key',
        'Template',
        'Secret Data',
        'Opaque Data',
        'PGP Key',
    ]

    # Determine implementation status for each object
    implemented_objects = {
        'Certificate': True,
        'Symmetric Key': True,
        'Public Key': True,
        'Private Key': True,
        'Split Key': True,
        'Template': False,  # Deprecated
        'Secret Data': True,
        'Opaque Data': True,
        'PGP Key': True,
    }

    # Build version support matrix for managed objects
    obj_version_matrix = {}
    for obj in managed_objects_list:
        version_support = {}
        for version in versions:
            # Check if object exists in this version's spec
            spec_data = parse_kmip_spec(version)
            obj_in_spec = obj in spec_data.get('managed_objects', set())

            if obj_in_spec:
                # Object exists in spec
                is_implemented = implemented_objects.get(obj, False)
                is_deprecated = obj == 'Template'
                if is_deprecated:
                    version_support[version] = '🚫'
                elif is_implemented:
                    version_support[version] = '✅'
                else:
                    version_support[version] = '❌'
            else:
                # Object doesn't exist in this version
                version_support[version] = 'N/A'

        obj_version_matrix[obj] = version_support

    # Create table header
    header_row = '| Managed Object |'
    separator_row = '| -------------- |'
    for version in versions:
        header_row += f' {version} |'
        separator_row += ' :-----: |'

    md += header_row + '\n'
    md += separator_row + '\n'

    # Add object rows
    for obj in managed_objects_list:
        row = f'| {obj:<14} |'
        for version in versions:
            status = obj_version_matrix[obj].get(version, 'N/A')
            row += f' {status:^7} |'
        md += row + '\n'

    md += """\nNotes:\n\n- Opaque Object import support is present (see `import.rs`).
- Split Key objects are produced by Create Split Key with Split Key Method `XOR` (n-of-n) only;
  the polynomial sharing methods return `Feature Not Supported`
  ([#1362](https://github.com/Cosmian/kms/issues/1362)). Register of a Split Key is refused.
- Certificate Request objects cannot be registered: send the PKCS#10 request inline in Certify.
- PGP Key objects are supported (Create, Import, Export, Encrypt, Decrypt, Sign, SignatureVerify) in non-FIPS mode.
- Template objects are deprecated in newer KMIP versions.

### Base Objects

The following table shows base object support across all KMIP versions.

"""

    # Base objects list (from spec patterns); we will filter by presence in spec text per version
    all_base_objects = [
        'Attribute',
        'Credential',
        'Key Block',
        'Key Value',
        'Key Wrapping Data',
        'Key Wrapping Specification',
        'Transparent Key Structures',
        'Template-Attribute Structures',
        'Server Information',
        'Extension Information',
        'Data',
        'Data Length',
        'Signature Data',
        'MAC Data',
        'Nonce',
        'Correlation Value',
        'Init Indicator',
        'Final Indicator',
        'RNG Parameters',
        'Profile Information',
        'Validation Information',
        'Capability Information',
        'Authenticated Encryption Additional Data',
        'Authenticated Encryption Tag',
    ]

    # Detect implementation by scanning types/operations for relevant tokens
    base_object_tokens = {
        'Attribute': ['struct Attributes', 'enum Attribute '],
        'Credential': ['struct Credential'],
        'Key Block': ['struct KeyBlock', 'KeyBlock ='],
        'Key Value': ['struct KeyValue'],
        'Key Wrapping Data': ['KeyWrappingData'],
        'Key Wrapping Specification': ['KeyWrappingSpecification'],
        'Transparent Key Structures': [
            'TransparentRSAPrivateKey',
            'TransparentRSAPublicKey',
            'TransparentECPublicKey',
            'TransparentECPrivateKey',
            'TransparentSymmetricKey',
            'TransparentDSAPrivateKey',
            'TransparentDSAPublicKey',
            'TransparentDHPublicKey',
            'TransparentDHPrivateKey',
        ],
        'Template-Attribute Structures': ['TemplateAttribute'],
        # Server Information is distinct from Extension Information in KMIP Query
        'Server Information': ['ServerInformation'],
        'Extension Information': ['ExtensionInformation'],
        'Data': ['Data = 0x42', 'OpaqueDataValue'],
        'Data Length': ['DataLength', 'length:'],
        'Signature Data': ['signature data', 'SignatureData', 'signature_data'],
        'MAC Data': ['MacData', 'MACData', 'mac_data'],
        'Nonce': ['Nonce', 'IVCounterNonce'],
        'Correlation Value': ['CorrelationValue'],
        'Init Indicator': ['InitIndicator'],
        'Final Indicator': ['FinalIndicator'],
        'RNG Parameters': ['RNGParameters'],
        'Profile Information': ['ProfileInformation'],
        'Validation Information': ['ValidationInformation'],
        'Capability Information': ['CapabilityInformation'],
        'Authenticated Encryption Additional Data': [
            'authenticated_encryption_additional_data'
        ],
        'Authenticated Encryption Tag': ['authenticated_encryption_tag'],
    }

    # Aggregate Rust source text to search
    def read_all(paths: List[Path]) -> str:
        buf = []
        for p in paths:
            if p.exists():
                if p.is_file():
                    try:
                        buf.append(p.read_text(encoding='utf-8', errors='ignore'))
                    except Exception:
                        pass
                else:
                    for sub in p.rglob('*.rs'):
                        try:
                            buf.append(sub.read_text(encoding='utf-8', errors='ignore'))
                        except Exception:
                            pass
        return '\n'.join(buf)

    # Only scan the server crate to assert actual usage by the KMS implementation.
    # Scanning the KMIP crate would mark types as "implemented" merely because they exist,
    # which is not the goal of this section.
    rust_text = read_all(
        [
            ROOT / 'crate' / 'server' / 'src',
        ]
    )

    implemented_base_objects: Dict[str, bool] = {}
    for bo, tokens in base_object_tokens.items():
        implemented_base_objects[bo] = any(token in rust_text for token in tokens)

    # Strengthen base object detection using parsed operation fields from KMIP structs
    # so we don't miss snake_case field usages in server code (init_indicator, final_indicator, etc.).
    if field_support:
        # Map KMIP struct names to display op names
        struct_to_op = {
            'Activate': 'Activate',
            'AddAttribute': 'Add Attribute',
            'Certify': 'Certify',
            'Check': 'Check',
            'Create': 'Create',
            'CreateKeyPair': 'Create Key Pair',
            'Decrypt': 'Decrypt',
            'DeleteAttribute': 'Delete Attribute',
            'DeriveKey': 'DeriveKey',
            'Destroy': 'Destroy',
            'DiscoverVersions': 'Discover Versions',
            'Encrypt': 'Encrypt',
            'Export': 'Export',
            'Get': 'Get',
            'GetAttributeList': 'Get Attribute List',
            'GetAttributes': 'Get Attributes',
            'Hash': 'Hash',
            'Import': 'Import',
            'Locate': 'Locate',
            'MAC': 'MAC',
            'MACVerify': 'MAC Verify',
            'ModifyAttribute': 'Modify Attribute',
            'Query': 'Query',
            'ReKey': 'Re-key',
            'ReKeyKeyPair': 'Re-key Key Pair',
            'Register': 'Register',
            'Revoke': 'Revoke',
            'RNGRetrieve': 'RNG Retrieve',
            'RNGSeed': 'RNG Seed',
            'SetAttribute': 'Set Attribute (Modify)',
            'Sign': 'Sign',
            'SignatureVerify': 'Signature Verify',
            'Validate': 'Validate',
        }

        # Aggregate fields by op across the parsed versions (1.4 and 2.1 proxies)
        op_to_fields: Dict[str, Set[str]] = {}
        for ver, structs in field_support.items():
            for struct_name, fields in structs.items():
                # Ignore Response structs
                if struct_name.endswith('Response'):
                    continue
                op_name = struct_to_op.get(struct_name)
                if not op_name:
                    # Fallback: insert spaces before capitals (SignatureVerify -> Signature Verify)
                    fallback = re.sub(r'([a-z])([A-Z])', r'\1 \2', struct_name)
                    op_name = fallback
                # Merge fields
                if op_name not in op_to_fields:
                    op_to_fields[op_name] = set()
                op_to_fields[op_name].update(fields)

        # Helper to check if any implemented op uses a given field name
        def any_impl_uses(field_name: str) -> bool:
            for op in implemented_ops:
                fields = op_to_fields.get(op)
                if fields and field_name in fields:
                    return True
            return False

        # Map specific base objects to expected KMIP request field names
        field_backed_bo = {
            'Data': ['data'],
            'Data Length': ['data_length'],
            'Correlation Value': ['correlation_value'],
            'Init Indicator': ['init_indicator'],
            'Final Indicator': ['final_indicator'],
        }

        for bo, field_list in field_backed_bo.items():
            if implemented_base_objects.get(bo):
                continue  # already detected via direct tokens
            for fld in field_list:
                if any_impl_uses(fld):
                    implemented_base_objects[bo] = True
                    break

    # For base objects, we'll assume they're present in all versions
    # (they're fundamental structures)
    header_row = '| Base Object |'
    separator_row = '| ----------- |'
    for version in versions:
        header_row += f' {version} |'
        separator_row += ' :-----: |'

    md += header_row + '\n'
    md += separator_row + '\n'

    # Determine base objects present per version
    base_obj_version_matrix: Dict[str, Dict[str, str]] = {}
    for obj in all_base_objects:
        version_support = {}
        for version in versions:
            spec_data = parse_kmip_spec(version)
            # Consider base objects generally present across versions; fall back to simple heuristic using spec text
            in_spec = True
            if spec_data and spec_data.get('base_objects'):
                in_spec = obj in spec_data['base_objects']
            status = '✅' if implemented_base_objects.get(obj, False) else '❌'
            version_support[version] = status if in_spec else 'N/A'
        base_obj_version_matrix[obj] = version_support

    for obj in all_base_objects:
        is_implemented = implemented_base_objects.get(obj, False)
        status = '✅' if is_implemented else '❌'
        row = f'| {obj:<40} |'
        for version in versions:
            row += f' {base_obj_version_matrix[obj].get(version, status):^7} |'
        md += row + '\n'

    md += """\nNotes:\n\n- AEAD Additional Data and Tag are supported in encrypt/decrypt APIs.
- Nonce and RNG Parameter are used by symmetric encryption paths.
- Base objects are fundamental structures present across all KMIP versions.

### Transparent Key Structures

The following table shows transparent key structure support across all KMIP versions.

"""

    # Transparent key structures
    key_structures_list = [
        'Symmetric Key',
        'DSA Private Key',
        'DSA Public Key',
        'RSA Private Key',
        'RSA Public Key',
        'DH Private Key',
        'DH Public Key',
        'EC Private Key',
        'EC Public Key',
        # EC variants explicitly listed in KMIP 1.x specs
        'ECDSA Private Key',
        'ECDSA Public Key',
        'ECDH Private Key',
        'ECDH Public Key',
        'ECMQV Private Key',
        'ECMQV Public Key',
    ]

    # Dynamically detect implemented transparent key structures from server code
    transp_token_to_name = {
        'TransparentSymmetricKey': 'Symmetric Key',
        'TransparentDSAPrivateKey': 'DSA Private Key',
        'TransparentDSAPublicKey': 'DSA Public Key',
        'TransparentRSAPrivateKey': 'RSA Private Key',
        'TransparentRSAPublicKey': 'RSA Public Key',
        'TransparentDHPrivateKey': 'DH Private Key',
        'TransparentDHPublicKey': 'DH Public Key',
        'TransparentECPrivateKey': 'EC Private Key',
        'TransparentECPublicKey': 'EC Public Key',
    }

    server_src = (ROOT / 'crate' / 'server' / 'src').rglob('*.rs')
    transp_in_code: Set[str] = set()
    for f in server_src:
        try:
            txt = f.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        for token, disp in transp_token_to_name.items():
            if token in txt:
                transp_in_code.add(disp)

    implemented_structures = {
        name: (name in transp_in_code) for name in key_structures_list
    }
    # Mirror EC implementation for ECDSA and ECDH variants; leave ECMQV as unimplemented unless tokens are present (they won't be)
    if 'EC Private Key' in implemented_structures:
        implemented_structures['ECDSA Private Key'] = implemented_structures[
            'EC Private Key'
        ]
        implemented_structures['ECDH Private Key'] = implemented_structures[
            'EC Private Key'
        ]
    if 'EC Public Key' in implemented_structures:
        implemented_structures['ECDSA Public Key'] = implemented_structures[
            'EC Public Key'
        ]
        implemented_structures['ECDH Public Key'] = implemented_structures[
            'EC Public Key'
        ]
    # Ensure defaults for ECMQV are False if not explicitly detected
    for alias_name in [
        'ECMQV Private Key',
        'ECMQV Public Key',
    ]:
        implemented_structures.setdefault(alias_name, False)

    # Build version support matrix
    struct_version_matrix = {}
    for struct in key_structures_list:
        version_support = {}
        for version in versions:
            spec_data = parse_kmip_spec(version)
            struct_in_spec = struct in spec_data.get('key_structures', set())

            if struct_in_spec:
                is_implemented = implemented_structures.get(struct, False)
                version_support[version] = '✅' if is_implemented else '❌'
            else:
                version_support[version] = 'N/A'

        struct_version_matrix[struct] = version_support

    header_row = '| Structure |'
    separator_row = '| --------- |'
    for version in versions:
        header_row += f' {version} |'
        separator_row += ' :-----: |'

    md += header_row + '\n'
    md += separator_row + '\n'

    for struct in key_structures_list:
        row = f'| {struct:<24} |'
        for version in versions:
            status = struct_version_matrix[struct].get(version, 'N/A')
            row += f' {status:^7} |'
        md += row + '\n'

    md += """\nNote: EC/ECDSA/ECDH and transparent DSA structures are supported; transparent DH structures are supported in non-FIPS builds only; ECMQV is not implemented.

### Attributes

"""

    # Attributes table: per-KMIP-version matrix when available, simple table otherwise.
    if attrs_version_matrix:
        # Header
        col_hdr = ' | '.join(f'{v:^5}' for v in versions)
        separator = ' | '.join(':---:' for _ in versions)
        md += f'| {"Attribute":<40} | {col_hdr} |\n'
        md += f'| {"-"*40} | {separator} |\n'
        for attr in sorted(attrs_version_matrix.keys()):
            row_data = attrs_version_matrix[attr]
            cells = ' | '.join(f'{row_data.get(v, "N/A"):^5}' for v in versions)
            md += f'| {attr:<40} | {cells} |\n'
    else:
        # Fallback: simple 2-column table (attributes are version-agnostic)
        md += '| Attribute | Current |\n'
        md += '| --------- | ------: |\n'
        for attr in sorted(attrs_support.keys()):
            status = attrs_support[attr]
            md += f'| {attr:<35} | {status:>7} |\n'

    md += """\nNotes:

- ✅ = attribute defined in that KMIP version **and** implemented by this server.
- ❌ = attribute defined in that KMIP version but **not yet implemented**.
- N/A = attribute was **not defined** in that KMIP version (protocol gap, not a server limitation).
- 🔧 = **Cosmian-specific extension** — attribute is absent from all standard KMIP versions.
- GetAttributes returns a union of metadata attributes and those embedded in KeyBlock structures.
- "Vendor Attributes" are available via the Cosmian vendor namespace and are accessible via GetAttributes.
- `AlwaysSensitive`, `NeverExtractable`, `Extractable`, and `Sensitive` were introduced in **KMIP 1.4**
  and must not appear in responses to KMIP 1.0–1.3 clients (the server enforces this automatically).
- `Rotate*` attributes were introduced in **KMIP 2.1** and are automatically omitted from
  responses to KMIP 2.0 clients.
- `Rotate Name` uses the KMIP 2.1 §4.53 structure (`Rotate Name Value` and `Rotate Name Type`)
  with `Uninterpreted Text String` (`Rotate Name Type` = `URI` is refused with
  `Feature Not Supported` when written, and a `Locate` filter with `URI` matches no object). A
  `Locate` filter may omit `Rotate Name Value` (§6.1.28) and then matches every object that has a
  rotate name; on Redis-with-Findex such a type-only filter has no index entry and must be
  combined with another attribute filter. A `Rotate Name` without value is refused when written
  (`Invalid Attribute Value`). On SQL backends the rotate name of a generation-0 object must equal
  its `Unique Identifier`; on HSM backends it must equal the key's base UID (`hsm::<slot>::<id>`),
  and `@` is reserved for generation addressing.
- A key registered without its Key Value gets `Key Value Present` = false and keeps its
  `Key Value Location` (one instance); Get returns it as registered, and a Get or Export asking
  for a Key Format Type or key wrapping fails with `Key Value Not Present`.
- `Lease Time` is not supported: the server never sets or enforces it, and Obtain Lease is not
  implemented. A value set by a client is only stored and returned by Get Attributes.
"""
    md += DEVIATIONS_SECTION

    return md


def update_support_md(content: str) -> int:
    """Write the generated content to support.md."""
    SUPPORT_MD.write_text(content, encoding='utf-8')
    print(f'✓ Updated {SUPPORT_MD}')
    return 0


def parse_rust_operation_structs(version: str) -> Dict[str, Set[str]]:
    """
    Parse Rust KMIP operation structs to extract field support.
    Returns dict mapping operation names to sets of supported field names.

    Args:
        version: KMIP version like '1.4' or '2.1'

    Returns:
        Dict mapping operation names to sets of field names
    """
    version_dir = ROOT / 'crate' / 'kmip' / 'src' / f'kmip_{version.replace(".", "_")}'
    operations_file = version_dir / 'kmip_operations.rs'

    if not operations_file.exists():
        print(
            f'  Warning: Operations file not found: {operations_file}', file=sys.stderr
        )
        return {}

    operation_fields = {}

    try:
        content = operations_file.read_text(encoding='utf-8')

        # Parse struct definitions using regex
        # Pattern matches: pub struct OperationName { ... }
        struct_pattern = (
            r'(?:^|\n)(?:#\[.*?\]\s*)*pub struct (\w+(?:Response)?)\s*\{([^}]+)\}'
        )

        for match in re.finditer(struct_pattern, content, re.MULTILINE | re.DOTALL):
            struct_name = match.group(1)
            struct_body = match.group(2)

            # Extract field names from the struct body
            # Look for lines like: pub field_name: Type or #[serde(...)] \n pub field_name: Type
            # Match field declarations, handling attributes and pub keywords
            lines = struct_body.split('\n')
            fields = set()

            for line in lines:
                line = line.strip()
                # Skip comments, attributes, and empty lines
                if (
                    not line
                    or line.startswith('//')
                    or line.startswith('#[')
                    or line.startswith('/*')
                ):
                    continue

                # Match: pub field_name: Type, or field_name: Type,
                field_match = re.match(r'(?:pub\s+)?(\w+)\s*:\s*', line)
                if field_match:
                    field_name = field_match.group(1)
                    # Skip type names and keywords that might appear
                    if field_name not in (
                        'serde',
                        'skip_serializing_if',
                        'rename_all',
                        'pub',
                    ):
                        fields.add(field_name)

            if fields:
                operation_fields[struct_name] = fields

        return operation_fields

    except Exception as e:
        print(f'  Warning: Error parsing {operations_file}: {e}', file=sys.stderr)
        return {}


def get_operation_field_support(versions: List[str]) -> Dict[str, Dict[str, Set[str]]]:
    """
    Get operation field support across all KMIP versions.

    Args:
        versions: List of KMIP versions like ['1.0', '1.1', ..., '2.1']

    Returns:
        Dict mapping version -> operation name -> set of field names
    """
    print('Parsing Rust operation structs for field-level support...')

    field_support_by_version = {}

    # Map versions to actual implementation files
    # 1.0-1.3 don't have separate implementations, they use 1.4
    # 2.0 uses 2.1
    # 3.0 has its own implementation
    version_to_impl = {
        '1.0': '1.4',
        '1.1': '1.4',
        '1.2': '1.4',
        '1.3': '1.4',
        '1.4': '1.4',
        '2.0': '2.1',
        '2.1': '2.1',
        '3.0': '3.0',
    }

    parsed_impls = {}  # Cache parsed implementations

    for version in versions:
        impl_version = version_to_impl.get(version)
        if not impl_version:
            continue

        # Parse implementation if not already cached
        if impl_version not in parsed_impls:
            print(f'  Parsing KMIP {impl_version} operation structs...')
            parsed_impls[impl_version] = parse_rust_operation_structs(impl_version)

        field_support_by_version[version] = parsed_impls[impl_version]

    return field_support_by_version


def main() -> int:
    """Main entry point."""
    print('Analyzing KMS implementation...')

    # Get server supported versions
    server_versions = get_supported_versions()
    print(
        f"  Server supports KMIP versions: {', '.join([f'{maj}.{min}' for maj, min in server_versions])}"
    )

    # Detect implemented operations
    ops = detect_implemented_operations()
    print(f'  Found {len(ops)} implemented operations')

    # Parse attributes
    attrs = parse_attributes()
    print(f'  Found {len(attrs)} defined attributes')

    # Get operations by version
    ops_by_version = get_operations_by_version()

    # Determine profile compliance
    profile_compliance = determine_baseline_profile_compliance(ops)

    # Get field support
    versions = [f'{maj}.{min}' for maj, min in server_versions]
    field_support = get_operation_field_support(versions)

    # Map support
    ops_support = map_operation_support(ops)
    attrs_support = map_attribute_support(attrs)

    # Build per-version attribute matrix (versions in oldest-to-newest order)
    versions_ordered = list(reversed([f'{maj}.{min}' for maj, min in server_versions]))
    print('  Building attribute version matrix...')
    attrs_version_matrix = get_attribute_version_matrix(
        attrs, attrs_support, versions_ordered
    )

    # Generate markdown
    print('Generating documentation...')
    support_md = generate_support_markdown(
        ops_support,
        attrs_support,
        ops_by_version,
        ops,
        profile_compliance,
        server_versions,
        field_support,
        attrs_version_matrix,
    )

    # Update files
    result = update_support_md(support_md)
    if result != 0:
        return result

    print('✓ All files updated successfully')
    return 0


if __name__ == '__main__':
    sys.exit(main())
