#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate a CycloneDX 1.6 CBOM (Cryptographic Bill of Materials) for Cosmian KMS.

Usage
-----
    python3 scripts/generate_cbom.py [--output cbom/cbom.cdx.json]

How it works
------------
1. Runs ``cargo metadata --features non-fips`` to resolve implementing-library
   versions from Cargo.lock (reproducible, no network required).
2. Scans Rust source files under ``crate/`` for grep patterns that confirm each
   algorithm is actively referenced in the code base.
3. Emits a CycloneDX 1.6 CBOM JSON document.

Updating after a code change
-----------------------------
Re-run the script.  Library versions and source-scan results are refreshed
automatically; the algorithm catalog below (ALGORITHMS) is the only part that
requires manual maintenance when a new algorithm is added or removed.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Repo root is four levels up from the script file
#   .mise/scripts/sbom/generate_cbom.py → sbom/ → scripts/ → .mise/ → repo root
REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent


def _read_kms_version_from_cargo(repo_root: Path) -> str:
    """Read the KMS version from the workspace Cargo.toml using regex (no toml dep needed)."""
    cargo_toml = repo_root / 'Cargo.toml'
    if cargo_toml.exists():
        text = cargo_toml.read_text(encoding='utf-8')
        m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if m:
            return m.group(1)
    return 'unknown'


# ---------------------------------------------------------------------------
# Implementing-library catalogue
# ---------------------------------------------------------------------------
# key       → used in ALGORITHMS[].implementing_libs
# display   → human-readable name in the CBOM
# purl_name → the cargo crate name for the pkg:cargo/… PURL
LIBRARIES: dict[str, dict[str, str]] = {
    'openssl': {
        'display': 'openssl (Rust bindings to OpenSSL FIPS provider)',
        'purl_name': 'openssl',
    },
    'aes-gcm-siv': {
        'display': 'aes-gcm-siv (RustCrypto)',
        'purl_name': 'aes-gcm-siv',
    },
    'chacha20poly1305': {
        'display': 'chacha20poly1305 (RustCrypto)',
        'purl_name': 'chacha20poly1305',
    },
    'argon2': {'display': 'argon2 (RustCrypto)', 'purl_name': 'argon2'},
    'k256': {'display': 'k256 (RustCrypto / secp256k1)', 'purl_name': 'k256'},
    'ml-kem': {'display': 'ml-kem (RustCrypto / FIPS 203)', 'purl_name': 'ml-kem'},
    'sha1': {'display': 'sha1 (RustCrypto)', 'purl_name': 'sha1'},
    'sha2': {'display': 'sha2 (RustCrypto)', 'purl_name': 'sha2'},
    'sha3': {'display': 'sha3 (RustCrypto)', 'purl_name': 'sha3'},
    'cosmian_cover_crypt': {
        'display': 'cosmian_cover_crypt (Cosmian ABE + hybrid KEM)',
        'purl_name': 'cosmian_cover_crypt',
    },
    'cosmian_crypto_core': {
        'display': 'cosmian_crypto_core (Cosmian KEM combiner + traits)',
        'purl_name': 'cosmian_crypto_core',
    },
    'cosmian_openssl_provider': {
        'display': 'cosmian_openssl_provider (P-256 KEM via OpenSSL)',
        'purl_name': 'cosmian_openssl_provider',
    },
    'cosmian_rust_curve25519_provider': {
        'display': 'cosmian_rust_curve25519_provider (X25519 / R25519 KEM)',
        'purl_name': 'cosmian_rust_curve25519_provider',
    },
}

# ---------------------------------------------------------------------------
# Algorithm catalogue
# ---------------------------------------------------------------------------
# Each entry describes one cryptographic algorithm as used in Cosmian KMS.
#
# Fields
#   bom_ref          unique bom-ref identifier
#   name             human-readable name (e.g. "AES-256-GCM")
#   primitive        CycloneDX 1.6 primitive:
#                      ae, block-cipher, stream-cipher, hash, kdf, kem,
#                      signature, key-agree, xof, combiner, pke
#   mode             block-cipher mode: gcm cbc ecb ctr cfb ofb ccm xts kw kwp  (optional)
#   padding          padding scheme: oaep pkcs1v15 pss raw none (optional)
#   key_size         key size in bits; None = variable / curve-dependent
#   classical_security  classical security level in bits
#   nist_pqc_level   NIST PQC category (0 = classical, 1/3/5 = PQC, None = PQC without category)
#   fips             True = FIPS 140-3 approved
#                    False = non-FIPS only (feature-flagged at compile time)
#                    "restricted" = conditionally approved (e.g. SHA-1)
#   functions        CycloneDX cryptoFunctions list
#   implementing_libs  list of keys from LIBRARIES above
#   usage            plain-English description of where this is used in KMS
#   oid              ASN.1 OID (optional)
#   patterns         list of Python regex patterns (re.search) that should
#                    match in crate/ source when the algorithm is active;
#                    used to validate the catalogue
ALGORITHMS: list[dict[str, Any]] = [
    # ── Symmetric authenticated encryption ──────────────────────────────────
    {
        'bom_ref': 'algo-aes-128-gcm',
        'name': 'AES-128-GCM',
        'primitive': 'ae',
        'mode': 'gcm',
        'key_size': 128,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'DEM in ECIES P-256; KMIP Encrypt/Decrypt; CoverCrypt data encapsulation',
        'oid': '2.16.840.1.101.3.4.1.6',
        'patterns': [r'aes_128_gcm|Aes128Gcm'],
    },
    {
        'bom_ref': 'algo-aes-192-gcm',
        'name': 'AES-192-GCM',
        'primitive': 'ae',
        'mode': 'gcm',
        'key_size': 192,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt (192-bit symmetric keys)',
        'oid': '2.16.840.1.101.3.4.1.26',
        'patterns': [r'aes_192_gcm|Aes192Gcm'],
    },
    {
        'bom_ref': 'algo-aes-256-gcm',
        'name': 'AES-256-GCM',
        'primitive': 'ae',
        'mode': 'gcm',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'DEM in ECIES P-384/P-521; KMIP Encrypt/Decrypt; CoverCrypt data encapsulation',
        'oid': '2.16.840.1.101.3.4.1.46',
        'patterns': [r'aes_256_gcm|Aes256Gcm'],
    },
    {
        'bom_ref': 'algo-aes-128-cbc',
        'name': 'AES-128-CBC',
        'primitive': 'block-cipher',
        'mode': 'cbc',
        'key_size': 128,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt',
        'oid': '2.16.840.1.101.3.4.1.2',
        'patterns': [r'aes_128_cbc|Aes128Cbc'],
    },
    {
        'bom_ref': 'algo-aes-192-cbc',
        'name': 'AES-192-CBC',
        'primitive': 'block-cipher',
        'mode': 'cbc',
        'key_size': 192,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt',
        'oid': '2.16.840.1.101.3.4.1.22',
        'patterns': [r'aes_192_cbc|Aes192Cbc'],
    },
    {
        'bom_ref': 'algo-aes-256-cbc',
        'name': 'AES-256-CBC',
        'primitive': 'block-cipher',
        'mode': 'cbc',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt',
        'oid': '2.16.840.1.101.3.4.1.42',
        'patterns': [r'aes_256_cbc|Aes256Cbc'],
    },
    {
        'bom_ref': 'algo-aes-128-ecb',
        'name': 'AES-128-ECB',
        'primitive': 'block-cipher',
        'mode': 'ecb',
        'key_size': 128,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt (not recommended for new data-at-rest encryption)',
        'oid': '2.16.840.1.101.3.4.1.1',
        'patterns': [r'aes_128_ecb|Aes128Ecb'],
    },
    {
        'bom_ref': 'algo-aes-192-ecb',
        'name': 'AES-192-ECB',
        'primitive': 'block-cipher',
        'mode': 'ecb',
        'key_size': 192,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt',
        'oid': '2.16.840.1.101.3.4.1.21',
        'patterns': [r'aes_192_ecb|Aes192Ecb'],
    },
    {
        'bom_ref': 'algo-aes-256-ecb',
        'name': 'AES-256-ECB',
        'primitive': 'block-cipher',
        'mode': 'ecb',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt',
        'oid': '2.16.840.1.101.3.4.1.41',
        'patterns': [r'aes_256_ecb|Aes256Ecb'],
    },
    {
        'bom_ref': 'algo-aes-128-xts',
        'name': 'AES-128-XTS',
        'primitive': 'block-cipher',
        'mode': 'xts',
        'key_size': 128,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt (storage / disk encryption)',
        'patterns': [r'aes_128_xts|Aes128Xts'],
    },
    {
        'bom_ref': 'algo-aes-256-xts',
        'name': 'AES-256-XTS',
        'primitive': 'block-cipher',
        'mode': 'xts',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt (storage / disk encryption)',
        'patterns': [r'aes_256_xts|Aes256Xts'],
    },
    # ── Non-FIPS symmetric (feature = non-fips) ──────────────────────────────
    {
        'bom_ref': 'algo-aes-128-gcm-siv',
        'name': 'AES-128-GCM-SIV',
        'primitive': 'ae',
        'mode': 'gcm',
        'key_size': 128,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['aes-gcm-siv'],
        'usage': 'KMIP Encrypt/Decrypt; nonce-misuse-resistant AEAD (non-FIPS only)',
        'patterns': [r'GcmSiv|gcm_siv'],
    },
    {
        'bom_ref': 'algo-aes-256-gcm-siv',
        'name': 'AES-256-GCM-SIV',
        'primitive': 'ae',
        'mode': 'gcm',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['aes-gcm-siv'],
        'usage': 'KMIP Encrypt/Decrypt; nonce-misuse-resistant AEAD (non-FIPS only)',
        'patterns': [r'GcmSiv|gcm_siv'],
    },
    {
        'bom_ref': 'algo-aes-128-ctr',
        'name': 'AES-128-CTR',
        'primitive': 'block-cipher',
        'mode': 'ctr',
        'key_size': 128,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38A counter mode, unauthenticated (non-FIPS only)',
        'patterns': [r'aes_128_ctr|Aes128Ctr'],
    },
    {
        'bom_ref': 'algo-aes-192-ctr',
        'name': 'AES-192-CTR',
        'primitive': 'block-cipher',
        'mode': 'ctr',
        'key_size': 192,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38A counter mode, unauthenticated (non-FIPS only)',
        'patterns': [r'aes_192_ctr|Aes192Ctr'],
    },
    {
        'bom_ref': 'algo-aes-256-ctr',
        'name': 'AES-256-CTR',
        'primitive': 'block-cipher',
        'mode': 'ctr',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38A counter mode, unauthenticated (non-FIPS only)',
        'patterns': [r'aes_256_ctr|Aes256Ctr'],
    },
    {
        'bom_ref': 'algo-aes-128-cfb',
        'name': 'AES-128-CFB',
        'primitive': 'block-cipher',
        'mode': 'cfb',
        'key_size': 128,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38A CFB-128, unauthenticated (non-FIPS only)',
        'patterns': [r'aes_128_cfb128|Aes128Cfb'],
    },
    {
        'bom_ref': 'algo-aes-192-cfb',
        'name': 'AES-192-CFB',
        'primitive': 'block-cipher',
        'mode': 'cfb',
        'key_size': 192,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38A CFB-128, unauthenticated (non-FIPS only)',
        'patterns': [r'aes_192_cfb128|Aes192Cfb'],
    },
    {
        'bom_ref': 'algo-aes-256-cfb',
        'name': 'AES-256-CFB',
        'primitive': 'block-cipher',
        'mode': 'cfb',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38A CFB-128, unauthenticated (non-FIPS only)',
        'patterns': [r'aes_256_cfb128|Aes256Cfb'],
    },
    {
        'bom_ref': 'algo-aes-128-ofb',
        'name': 'AES-128-OFB',
        'primitive': 'block-cipher',
        'mode': 'ofb',
        'key_size': 128,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38A output feedback mode, unauthenticated (non-FIPS only)',
        'patterns': [r'aes_128_ofb|Aes128Ofb'],
    },
    {
        'bom_ref': 'algo-aes-192-ofb',
        'name': 'AES-192-OFB',
        'primitive': 'block-cipher',
        'mode': 'ofb',
        'key_size': 192,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38A output feedback mode, unauthenticated (non-FIPS only)',
        'patterns': [r'aes_192_ofb|Aes192Ofb'],
    },
    {
        'bom_ref': 'algo-aes-256-ofb',
        'name': 'AES-256-OFB',
        'primitive': 'block-cipher',
        'mode': 'ofb',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38A output feedback mode, unauthenticated (non-FIPS only)',
        'patterns': [r'aes_256_ofb|Aes256Ofb'],
    },
    {
        'bom_ref': 'algo-aes-128-ccm',
        'name': 'AES-128-CCM',
        'primitive': 'ae',
        'mode': 'ccm',
        'key_size': 128,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38C, 96-bit nonce and 128-bit tag (non-FIPS only)',
        'patterns': [r'aes_128_ccm|Aes128Ccm'],
    },
    {
        'bom_ref': 'algo-aes-192-ccm',
        'name': 'AES-192-CCM',
        'primitive': 'ae',
        'mode': 'ccm',
        'key_size': 192,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38C, 96-bit nonce and 128-bit tag (non-FIPS only)',
        'patterns': [r'aes_192_ccm|Aes192Ccm'],
    },
    {
        'bom_ref': 'algo-aes-256-ccm',
        'name': 'AES-256-CCM',
        'primitive': 'ae',
        'mode': 'ccm',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, NIST SP 800-38C, 96-bit nonce and 128-bit tag (non-FIPS only)',
        'patterns': [r'aes_256_ccm|Aes256Ccm'],
    },
    {
        'bom_ref': 'algo-chacha20-poly1305',
        'name': 'ChaCha20-Poly1305',
        'primitive': 'ae',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['chacha20poly1305'],
        'usage': 'KMIP Encrypt/Decrypt (non-FIPS only)',
        'patterns': [r'ChaCha20Poly1305|chacha20poly1305|Chacha20Poly1305'],
    },
    # ── AES key wrapping ─────────────────────────────────────────────────────
    {
        'bom_ref': 'algo-aes-kw',
        'name': 'AES-KW',
        'primitive': 'block-cipher',
        'mode': 'kw',
        'key_size': None,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['wrap', 'unwrap'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Import/Export key wrapping without padding (RFC 3394 / NIST SP 800-38F)',
        'oid': '2.16.840.1.101.3.4.1.5',
        'patterns': [r'Rfc3394|rfc3394'],
    },
    {
        'bom_ref': 'algo-aes-kwp',
        'name': 'AES-KWP',
        'primitive': 'block-cipher',
        'mode': 'kwp',
        'key_size': None,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['wrap', 'unwrap'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Import/Export key wrapping with padding (RFC 5649); used inside CKM_RSA_AES_KEY_WRAP',
        'oid': '2.16.840.1.101.3.4.1.8',
        'patterns': [r'Rfc5649|rfc5649'],
    },
    # ── RSA ──────────────────────────────────────────────────────────────────
    {
        'bom_ref': 'algo-rsa-oaep',
        'name': 'RSA-OAEP',
        'primitive': 'pke',
        'padding': 'oaep',
        'key_size': None,
        'classical_security': 112,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['encrypt', 'decrypt', 'wrap', 'unwrap'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP key wrapping (CKM_RSA_PKCS_OAEP); RSA key sizes 2048 / 3072 / 4096 bits',
        'oid': '1.2.840.113549.1.1.7',
        'patterns': [r'CkmRsaPkcsOaep|Oaep|oaep'],
    },
    {
        'bom_ref': 'algo-ckm-rsa-aes-key-wrap',
        'name': 'CKM_RSA_AES_KEY_WRAP',
        'primitive': 'pke',
        'padding': 'oaep',
        'key_size': None,
        'classical_security': 112,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['wrap', 'unwrap'],
        'implementing_libs': ['openssl'],
        'usage': 'PKCS#11-compatible hybrid key wrapping: RSA-OAEP wraps a per-session AES key; AES-KWP wraps the target key',
        'patterns': [r'CkmRsaAesKeyWrap|RsaAesKeyWrap'],
    },
    {
        'bom_ref': 'algo-rsa-pkcs1v15',
        'name': 'RSA-PKCS1-v1.5',
        'primitive': 'pke',
        'padding': 'pkcs1v15',
        'key_size': None,
        'classical_security': 112,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt', 'wrap', 'unwrap'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP key wrapping (CKM_RSA_PKCS) — deprecated; removed from FIPS 140-3 approved list',
        'oid': '1.2.840.113549.1.1.1',
        'patterns': [r'CkmRsaPkcs\b|PkcsV1_5|Pkcs1v15'],
    },
    # ── ECIES (non-FIPS) ─────────────────────────────────────────────────────
    {
        'bom_ref': 'algo-ecies-p256',
        'name': 'ECIES-P256',
        'primitive': 'ae',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt', 'wrap', 'unwrap'],
        'implementing_libs': ['openssl'],
        'usage': 'Hybrid encrypt/wrap with P-256: ECDH + SHAKE-128 (KDF+IV) + AES-128-GCM; non-FIPS only',
        'patterns': [r'ecies_encrypt|ecies_decrypt'],
    },
    {
        'bom_ref': 'algo-ecies-p384',
        'name': 'ECIES-P384',
        'primitive': 'ae',
        'key_size': 384,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt', 'wrap', 'unwrap'],
        'implementing_libs': ['openssl'],
        'usage': 'Hybrid encrypt/wrap with P-384: ECDH + SHAKE-256 (KDF+IV) + AES-256-GCM; non-FIPS only',
        'patterns': [r'ecies_encrypt|ecies_decrypt|Secp384R1|secp384r1'],
    },
    {
        'bom_ref': 'algo-ecies-p521',
        'name': 'ECIES-P521',
        'primitive': 'ae',
        'key_size': 521,
        'classical_security': 260,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt', 'wrap', 'unwrap'],
        'implementing_libs': ['openssl'],
        'usage': 'Hybrid encrypt/wrap with P-521: ECDH + SHAKE-256 (KDF+IV) + AES-256-GCM; non-FIPS only',
        'patterns': [r'ecies_encrypt|ecies_decrypt|Secp521R1|secp521r1'],
    },
    {
        'bom_ref': 'algo-ecies-salsa',
        'name': 'ECIES-X25519-XSalsa20-Poly1305',
        'primitive': 'ae',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt', 'wrap', 'unwrap'],
        'implementing_libs': ['cosmian_rust_curve25519_provider'],
        'usage': 'Salsa Sealed Box: libsodium-compatible (X25519 ECDH + XSalsa20-Poly1305); non-FIPS only',
        'patterns': [r'salsa_sealbox|SalsaSealbox|sealed_box|SealedBox|crypto_box'],
    },
    # ── KEM ──────────────────────────────────────────────────────────────────
    {
        'bom_ref': 'algo-kem-p256',
        'name': 'P256-KEM',
        'primitive': 'kem',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['cosmian_openssl_provider'],
        'usage': 'Pre-quantum KEM over P-256: MonadicKEM<32, P256, SHA-256>; shared secret 32 bytes; used in CoverCrypt (non-FIPS only)',
        'patterns': [
            r'cover_crypt|Covercrypt'
        ],  # P256 KEM is internal to cosmian_cover_crypt; used via Covercrypt API
    },
    {
        'bom_ref': 'algo-kem-r25519',
        'name': 'R25519-KEM',
        'primitive': 'kem',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['cosmian_rust_curve25519_provider'],
        'usage': 'Pre-quantum KEM over Ristretto255/X25519: GenericKEM<32, R25519, SHA-256>; non-FIPS',
        'patterns': [
            r'cover_crypt|Covercrypt'
        ],  # R25519 KEM is internal to cosmian_cover_crypt; used via Covercrypt API
    },
    {
        'bom_ref': 'algo-ml-kem-512',
        'name': 'ML-KEM-512',
        'primitive': 'kem',
        'key_size': 800,
        'classical_security': 128,
        'nist_pqc_level': 1,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['openssl', 'ml-kem'],
        'usage': 'Post-quantum KEM (NIST FIPS 203 Level 1): OpenSSL ML-KEM provider (crate/crypto pqc module) and RustCrypto ml-kem inside the CoverCrypt hybrid KEM; non-FIPS only',
        'oid': '2.16.840.1.101.3.4.4.1',
        'patterns': [r'MlKem512|ml_kem.*512'],
    },
    {
        'bom_ref': 'algo-ml-kem-768',
        'name': 'ML-KEM-768',
        'primitive': 'kem',
        'key_size': 1184,
        'classical_security': 192,
        'nist_pqc_level': 3,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['openssl', 'ml-kem'],
        'usage': 'Post-quantum KEM (NIST FIPS 203 Level 3): OpenSSL ML-KEM provider (crate/crypto pqc module) and RustCrypto ml-kem inside the CoverCrypt hybrid KEM; non-FIPS only',
        'oid': '2.16.840.1.101.3.4.4.2',
        'patterns': [r'MlKem768|ml_kem.*768'],
    },
    {
        'bom_ref': 'algo-hybrid-kem-p256-mlkem512',
        'name': 'P256+ML-KEM-512 Hybrid KEM',
        'primitive': 'kem',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 1,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['cosmian_cover_crypt'],
        'usage': 'Hybrid KEM: P256-KEM ⊕ ML-KEM-512 via KemCombiner<SHA-256>; CoverCrypt ABE policy encryption; non-FIPS only',
        'patterns': [r'cover_crypt|Covercrypt'],
    },
    {
        'bom_ref': 'algo-hybrid-kem-p256-mlkem768',
        'name': 'P256+ML-KEM-768 Hybrid KEM',
        'primitive': 'kem',
        'key_size': 256,
        'classical_security': 192,
        'nist_pqc_level': 3,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['cosmian_cover_crypt'],
        'usage': 'Hybrid KEM: P256-KEM ⊕ ML-KEM-768 via KemCombiner<SHA-256>; CoverCrypt ABE policy encryption; non-FIPS only',
        'patterns': [r'cover_crypt|Covercrypt'],
    },
    {
        'bom_ref': 'algo-hybrid-kem-r25519-mlkem512',
        'name': 'R25519+ML-KEM-512 Hybrid KEM',
        'primitive': 'kem',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 1,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['cosmian_cover_crypt'],
        'usage': 'Hybrid KEM: R25519-KEM ⊕ ML-KEM-512 via KemCombiner<SHA-256>; non-FIPS',
        'patterns': [r'cover_crypt|Covercrypt'],
    },
    {
        'bom_ref': 'algo-hybrid-kem-r25519-mlkem768',
        'name': 'R25519+ML-KEM-768 Hybrid KEM',
        'primitive': 'kem',
        'key_size': 256,
        'classical_security': 192,
        'nist_pqc_level': 3,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['cosmian_cover_crypt'],
        'usage': 'Hybrid KEM: R25519-KEM ⊕ ML-KEM-768 via KemCombiner<SHA-256>; non-FIPS',
        'patterns': [r'cover_crypt|Covercrypt'],
    },
    {
        'bom_ref': 'algo-kem-combiner',
        'name': 'KEM Combiner (SHA-256)',
        'primitive': 'combiner',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['cosmian_crypto_core'],
        'usage': 'Combines two KEM outputs: SHA-256(ek ‖ ss₁ ‖ ss₂ ‖ enc₁ ‖ enc₂); CCA-secure if either KEM is secure; only reachable through the non-FIPS CoverCrypt/KEM modules',
        'patterns': [
            r'cover_crypt|Covercrypt'
        ],  # combiner is internal to cosmian_cover_crypt / cosmian_crypto_core
    },
    # ── Digital signatures ───────────────────────────────────────────────────
    {
        'bom_ref': 'algo-rsassa-pss-2048',
        'name': 'RSASSA-PSS-2048',
        'primitive': 'signature',
        'padding': 'pss',
        'key_size': 2048,
        'classical_security': 112,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Sign/Verify — RSA-2048 with PSS padding (FIPS 186-5)',
        'oid': '1.2.840.113549.1.1.10',
        'patterns': [
            r'RsaPss|RSASSAPSS'
        ],  # crate uses RsaPss (PKCS11) and RSASSAPSS (DigitalSignatureAlgorithm)
    },
    {
        'bom_ref': 'algo-rsassa-pss-3072',
        'name': 'RSASSA-PSS-3072',
        'primitive': 'signature',
        'padding': 'pss',
        'key_size': 3072,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Sign/Verify — RSA-3072 with PSS padding (FIPS 186-5)',
        'oid': '1.2.840.113549.1.1.10',
        'patterns': [r'RsaPss|RSASSAPSS'],
    },
    {
        'bom_ref': 'algo-rsassa-pss-4096',
        'name': 'RSASSA-PSS-4096',
        'primitive': 'signature',
        'padding': 'pss',
        'key_size': 4096,
        'classical_security': 140,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Sign/Verify — RSA-4096 with PSS padding (FIPS 186-5)',
        'oid': '1.2.840.113549.1.1.10',
        'patterns': [r'RsaPss|RSASSAPSS'],
    },
    {
        'bom_ref': 'algo-ecdsa-p256',
        'name': 'ECDSA-P256',
        'primitive': 'signature',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Sign/Verify — NIST P-256 (FIPS 186-5 / SP 800-186)',
        'oid': '1.2.840.10045.4.3.2',
        'patterns': [r'ecdsa|Ecdsa|ECDSA'],
    },
    {
        'bom_ref': 'algo-ecdsa-p384',
        'name': 'ECDSA-P384',
        'primitive': 'signature',
        'key_size': 384,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Sign/Verify — NIST P-384 (FIPS 186-5 / SP 800-186)',
        'oid': '1.2.840.10045.4.3.3',
        'patterns': [r'ecdsa|Ecdsa|ECDSA'],
    },
    {
        'bom_ref': 'algo-ecdsa-p521',
        'name': 'ECDSA-P521',
        'primitive': 'signature',
        'key_size': 521,
        'classical_security': 260,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Sign/Verify — NIST P-521 (FIPS 186-5 / SP 800-186)',
        'oid': '1.2.840.10045.4.3.4',
        'patterns': [r'ecdsa|Ecdsa|ECDSA'],
    },
    {
        'bom_ref': 'algo-ecdsa-secp256k1',
        'name': 'ECDSA-secp256k1',
        'primitive': 'signature',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['k256'],
        'usage': 'KMIP Sign/Verify — secp256k1 with RFC 6979 deterministic signing; non-FIPS only',
        'patterns': [r'k256|secp256k1|Secp256k1'],
    },
    {
        'bom_ref': 'algo-eddsa-ed25519',
        'name': 'EdDSA-Ed25519',
        'primitive': 'signature',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Sign/Verify — Ed25519 (FIPS 186-5)',
        'oid': '1.3.101.112',
        'patterns': [r'Ed25519|ed25519'],
    },
    {
        'bom_ref': 'algo-eddsa-ed448',
        'name': 'EdDSA-Ed448',
        'primitive': 'signature',
        'key_size': 448,
        'classical_security': 224,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Sign/Verify — Ed448 (FIPS 186-5)',
        'oid': '1.3.101.113',
        'patterns': [r'Ed448|ed448'],
    },
    # ── Key agreement ────────────────────────────────────────────────────────
    {
        'bom_ref': 'algo-ecdh-p256',
        'name': 'ECDH-P256',
        'primitive': 'key-agree',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['generate'],
        'implementing_libs': ['openssl'],
        'usage': 'ECDH key agreement step inside ECIES P-256',
        'oid': '1.2.840.10045.3.1.7',
        'patterns': [r'ecies_encrypt|ecies_decrypt|standard_curves'],
    },
    {
        'bom_ref': 'algo-ecdh-p384',
        'name': 'ECDH-P384',
        'primitive': 'key-agree',
        'key_size': 384,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['generate'],
        'implementing_libs': ['openssl'],
        'usage': 'ECDH key agreement step inside ECIES P-384',
        'oid': '1.3.132.0.34',
        'patterns': [r'ecies_encrypt|ecies_decrypt|Secp384R1'],
    },
    {
        'bom_ref': 'algo-ecdh-p521',
        'name': 'ECDH-P521',
        'primitive': 'key-agree',
        'key_size': 521,
        'classical_security': 260,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['generate'],
        'implementing_libs': ['openssl'],
        'usage': 'ECDH key agreement step inside ECIES P-521',
        'oid': '1.3.132.0.35',
        'patterns': [r'ecies_encrypt|ecies_decrypt|Secp521R1'],
    },
    {
        'bom_ref': 'algo-x25519',
        'name': 'X25519',
        'primitive': 'key-agree',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['generate'],
        'implementing_libs': ['cosmian_rust_curve25519_provider'],
        'usage': 'ECDH key agreement inside ECIES Salsa Sealed Box; X25519 KMIP key type',
        'oid': '1.3.101.110',
        'patterns': [r'X25519|x25519'],
    },
    # ── Key derivation ───────────────────────────────────────────────────────
    {
        'bom_ref': 'algo-pbkdf2-sha256',
        'name': 'PBKDF2-HMAC-SHA-256',
        'primitive': 'kdf',
        'key_size': None,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['keyderive'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP DeriveKey (PBKDF2 method, default hash, default 600 000 iterations)',
        'oid': '1.2.840.113549.1.5.12',
        'patterns': [r'pbkdf2_hmac|Pbkdf2|PBKDF2'],
    },
    {
        'bom_ref': 'algo-pbkdf2-sha384',
        'name': 'PBKDF2-HMAC-SHA-384',
        'primitive': 'kdf',
        'key_size': None,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['keyderive'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP DeriveKey (PBKDF2 method)',
        'oid': '1.2.840.113549.1.5.12',
        'patterns': [r'pbkdf2_hmac|Pbkdf2|PBKDF2'],
    },
    {
        'bom_ref': 'algo-pbkdf2-sha512',
        'name': 'PBKDF2-HMAC-SHA-512',
        'primitive': 'kdf',
        'key_size': None,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['keyderive'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP DeriveKey (PBKDF2 method); password-based key derivation in FIPS mode (210 000 iterations, random 128-bit salt)',
        'oid': '1.2.840.113549.1.5.12',
        'patterns': [r'pbkdf2_hmac|FIPS_MIN_ITER'],
    },
    {
        'bom_ref': 'algo-hkdf-sha256',
        'name': 'HKDF-SHA-256',
        'primitive': 'kdf',
        'key_size': None,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['keyderive'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP DeriveKey (HKDF method, default hash)',
        'patterns': [r'Id::HKDF|HKDF\b|hkdf'],
    },
    {
        'bom_ref': 'algo-hkdf-sha384',
        'name': 'HKDF-SHA-384',
        'primitive': 'kdf',
        'key_size': None,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['keyderive'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP DeriveKey (HKDF method)',
        'patterns': [r'Id::HKDF|HKDF\b|hkdf'],
    },
    {
        'bom_ref': 'algo-hkdf-sha512',
        'name': 'HKDF-SHA-512',
        'primitive': 'kdf',
        'key_size': None,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['keyderive'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP DeriveKey (HKDF method)',
        'patterns': [r'Id::HKDF|HKDF\b|hkdf'],
    },
    {
        'bom_ref': 'algo-argon2id',
        'name': 'Argon2id',
        'primitive': 'kdf',
        'key_size': None,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['keyderive'],
        'implementing_libs': ['argon2'],
        'usage': 'Password-based key derivation in non-FIPS mode (random 128-bit salt; computationally hard)',
        'oid': '1.3.6.1.4.1.40885.1.1.2',
        'patterns': [r'Argon2|argon2'],
    },
    # ── Hash functions ───────────────────────────────────────────────────────
    {
        'bom_ref': 'algo-sha-1',
        'name': 'SHA-1',
        'primitive': 'hash',
        'key_size': None,
        'classical_security': 80,
        'nist_pqc_level': 0,
        'fips': 'restricted',
        'functions': ['digest'],
        'implementing_libs': ['openssl', 'sha1'],
        'usage': 'Accepted only as optional hash argument for PBKDF2 and HKDF; not used by default',
        'oid': '1.3.14.3.2.26',
        'patterns': [r'\bsha1\b|\bSha1\b|\bSHA1\b|sha_1'],
    },
    {
        'bom_ref': 'algo-sha-224',
        'name': 'SHA-224',
        'primitive': 'hash',
        'key_size': None,
        'classical_security': 112,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['digest'],
        'implementing_libs': ['openssl'],
        'usage': 'Supported hash for RSASSA-PSS, PBKDF2, HKDF, RSA-OAEP',
        'oid': '2.16.840.1.101.3.4.2.4',
        'patterns': [r'sha224|Sha224|sha_224'],
    },
    {
        'bom_ref': 'algo-sha-256',
        'name': 'SHA-256',
        'primitive': 'hash',
        'key_size': None,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['digest'],
        'implementing_libs': ['openssl', 'sha2'],
        'usage': 'Default hash in RSASSA-PSS, PBKDF2, HKDF, RSA-OAEP; KEM combiner KDF',
        'oid': '2.16.840.1.101.3.4.2.1',
        'patterns': [r'sha256|Sha256|sha_256'],
    },
    {
        'bom_ref': 'algo-sha-384',
        'name': 'SHA-384',
        'primitive': 'hash',
        'key_size': None,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['digest'],
        'implementing_libs': ['openssl'],
        'usage': 'Supported hash for RSASSA-PSS, PBKDF2, HKDF, RSA-OAEP',
        'oid': '2.16.840.1.101.3.4.2.2',
        'patterns': [r'sha384|Sha384|sha_384'],
    },
    {
        'bom_ref': 'algo-sha-512',
        'name': 'SHA-512',
        'primitive': 'hash',
        'key_size': None,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['digest'],
        'implementing_libs': ['openssl'],
        'usage': 'Supported hash for RSASSA-PSS, PBKDF2, HKDF, RSA-OAEP; FIPS-mode password derivation',
        'oid': '2.16.840.1.101.3.4.2.3',
        'patterns': [r'sha512|Sha512|sha_512|FIPS_MIN_ITER'],
    },
    {
        'bom_ref': 'algo-sha3-224',
        'name': 'SHA3-224',
        'primitive': 'hash',
        'key_size': None,
        'classical_security': 112,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['digest'],
        'implementing_libs': ['openssl', 'sha3'],
        'usage': 'Supported hash for RSA-OAEP and general KMIP hash operations',
        'oid': '2.16.840.1.101.3.4.2.7',
        'patterns': [r'sha3_224|Sha3_224|sha3.*224'],
    },
    {
        'bom_ref': 'algo-sha3-256',
        'name': 'SHA3-256',
        'primitive': 'hash',
        'key_size': None,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['digest'],
        'implementing_libs': ['openssl', 'sha3'],
        'usage': 'Supported hash for RSA-OAEP and general KMIP hash operations',
        'oid': '2.16.840.1.101.3.4.2.8',
        'patterns': [r'sha3_256|Sha3_256|sha3.*256'],
    },
    {
        'bom_ref': 'algo-sha3-384',
        'name': 'SHA3-384',
        'primitive': 'hash',
        'key_size': None,
        'classical_security': 192,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['digest'],
        'implementing_libs': ['openssl', 'sha3'],
        'usage': 'Supported hash for RSA-OAEP and general KMIP hash operations',
        'oid': '2.16.840.1.101.3.4.2.9',
        'patterns': [r'sha3_384|Sha3_384|sha3.*384'],
    },
    {
        'bom_ref': 'algo-sha3-512',
        'name': 'SHA3-512',
        'primitive': 'hash',
        'key_size': None,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': True,
        'functions': ['digest'],
        'implementing_libs': ['openssl', 'sha3'],
        'usage': 'Supported hash for RSA-OAEP and general KMIP hash operations',
        'oid': '2.16.840.1.101.3.4.2.10',
        'patterns': [r'sha3_512|Sha3_512|sha3.*512'],
    },
    # ── Extendable-output functions (XOF) ────────────────────────────────────
    {
        'bom_ref': 'algo-shake-128',
        'name': 'SHAKE-128',
        'primitive': 'xof',
        'key_size': None,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['digest'],
        'implementing_libs': ['openssl'],
        'usage': 'KDF + IV derivation in ECIES P-256 (non-FIPS context; NIST FIPS 202)',
        'patterns': [r'shake_128|shake128|SHAKE128|Shake128'],
    },
    {
        'bom_ref': 'algo-shake-256',
        'name': 'SHAKE-256',
        'primitive': 'xof',
        'key_size': None,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['digest'],
        'implementing_libs': ['openssl'],
        'usage': 'KDF + IV derivation in ECIES P-384 / P-521 (non-FIPS context; NIST FIPS 202)',
        'patterns': [r'shake_256|shake256|SHAKE256|Shake256'],
    },
    # ── Entries below: algorithms implemented in crate/crypto but previously missing ──
    {
        'bom_ref': 'algo-chacha20',
        'name': 'ChaCha20',
        'primitive': 'stream-cipher',
        'key_size': 256,
        'classical_security': 256,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt, unauthenticated stream cipher (non-FIPS only)',
        'patterns': [r'Cipher::chacha20\(\)'],
    },
    {
        'bom_ref': 'algo-x448',
        'name': 'X448',
        'primitive': 'key-agree',
        'key_size': 448,
        'classical_security': 224,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['generate'],
        'implementing_libs': ['openssl'],
        'usage': 'X448 KMIP key type and key-pair generation (non-FIPS only)',
        'oid': '1.3.101.111',
        'patterns': [r'create_x448_key_pair'],
    },
    {
        'bom_ref': 'algo-ml-kem-1024',
        'name': 'ML-KEM-1024',
        'primitive': 'kem',
        'key_size': 1568,
        'classical_security': 256,
        'nist_pqc_level': 5,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['openssl'],
        'usage': 'Post-quantum KEM (NIST FIPS 203 Level 5) via the OpenSSL ML-KEM provider (crate/crypto pqc module; non-FIPS only)',
        'oid': '2.16.840.1.101.3.4.4.3',
        'patterns': [r'"ML-KEM-1024"'],
    },
    {
        'bom_ref': 'algo-hybrid-kem-x25519-mlkem768',
        'name': 'X25519MLKEM768 Hybrid KEM',
        'primitive': 'kem',
        'key_size': 256,
        'classical_security': 128,
        'nist_pqc_level': 3,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['openssl'],
        'usage': 'Native OpenSSL hybrid KEM X25519 + ML-KEM-768; KMIP Encrypt/Decrypt (non-FIPS only)',
        'patterns': [r'"X25519MLKEM768"'],
    },
    {
        'bom_ref': 'algo-hybrid-kem-x448-mlkem1024',
        'name': 'X448MLKEM1024 Hybrid KEM',
        'primitive': 'kem',
        'key_size': 448,
        'classical_security': 224,
        'nist_pqc_level': 5,
        'fips': False,
        'functions': ['encapsulate', 'decapsulate'],
        'implementing_libs': ['openssl'],
        'usage': 'Native OpenSSL hybrid KEM X448 + ML-KEM-1024; KMIP Encrypt/Decrypt (non-FIPS only)',
        'patterns': [r'"X448MLKEM1024"'],
    },
    # Stateful hash-based signatures (NIST SP 800-208, RFC 8554): verification only. SP 800-208
    # assigns no NIST PQC category; SHA-256/192 (m = 24) to SHA-256/256 (m = 32) parameter sets.
    {
        'bom_ref': 'algo-hss-lms',
        'name': 'HSS/LMS',
        'primitive': 'signature',
        'parameter_set': 'LMS SHA-256/192, SHA-256/256, SHAKE-256/192, SHAKE-256/256; H5-H25; W1-W8',
        'key_size': None,
        'classical_security': 192,
        'nist_pqc_level': None,
        'fips': False,
        'functions': ['verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Import/Register of HSS/LMS public keys and Signature Verify (NIST SP 800-208, RFC 8554; verify-only, non-FIPS only)',
        'patterns': [r'c"LMS"'],
    },
]

# Post-quantum signatures implemented by the OpenSSL provider in crate/crypto `pqc`
# (non-FIPS build only). OIDs are under sigAlgs 2.16.840.1.101.3.4.3 and NIST levels come
# from RFC 9881 (ML-DSA) and RFC 9909 (SLH-DSA); both RFCs were checked against these values.
_PQC_SIGNATURE_SETS: list[tuple[str, int, int]] = [
    # (parameter set, OID arc under sigAlgs, NIST PQC security level)
    ('ML-DSA-44', 17, 2),
    ('ML-DSA-65', 18, 3),
    ('ML-DSA-87', 19, 5),
    ('SLH-DSA-SHA2-128s', 20, 1),
    ('SLH-DSA-SHA2-128f', 21, 1),
    ('SLH-DSA-SHA2-192s', 22, 3),
    ('SLH-DSA-SHA2-192f', 23, 3),
    ('SLH-DSA-SHA2-256s', 24, 5),
    ('SLH-DSA-SHA2-256f', 25, 5),
    ('SLH-DSA-SHAKE-128s', 26, 1),
    ('SLH-DSA-SHAKE-128f', 27, 1),
    ('SLH-DSA-SHAKE-192s', 28, 3),
    ('SLH-DSA-SHAKE-192f', 29, 3),
    ('SLH-DSA-SHAKE-256s', 30, 5),
    ('SLH-DSA-SHAKE-256f', 31, 5),
]
_PQC_CLASSICAL_SECURITY = {1: 128, 2: 128, 3: 192, 5: 256}
ALGORITHMS.extend(
    {
        'bom_ref': f"algo-{name.lower()}",
        'name': name,
        'primitive': 'signature',
        'parameter_set': name,
        'key_size': None,
        'classical_security': _PQC_CLASSICAL_SECURITY[level],
        'nist_pqc_level': level,
        'fips': False,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': (
            'KMIP Create Key Pair, Sign and Signature Verify (FIPS 204; non-FIPS only)'
            if name.startswith('ML-DSA')
            else 'KMIP Create Key Pair (FIPS 205; non-FIPS only)'
        ),
        'oid': f"2.16.840.1.101.3.4.3.{arc}",
        'patterns': [rf'"{name}"'],
    }
    for name, arc, level in _PQC_SIGNATURE_SETS
)

# Non-FIPS block ciphers run by OpenSSL: Camellia (RFC 3713), ARIA (RFC 5794), SM4 (GB/T 32907).
# The source pattern is the SymCipher variant (Camellia128Cbc, Aria128Gcm, Sm4Cbc).
_NON_FIPS_BLOCK_CIPHERS = [
    ('Camellia-128-CBC', 128, '1.2.392.200011.61.1.1.1.2'),
    ('Camellia-192-CBC', 192, '1.2.392.200011.61.1.1.1.3'),
    ('Camellia-256-CBC', 256, '1.2.392.200011.61.1.1.1.4'),
    ('ARIA-128-CBC', 128, '1.2.410.200046.1.1.2'),
    ('ARIA-192-CBC', 192, '1.2.410.200046.1.1.7'),
    ('ARIA-256-CBC', 256, '1.2.410.200046.1.1.12'),
    ('ARIA-128-GCM', 128, '1.2.410.200046.1.1.34'),
    ('ARIA-192-GCM', 192, '1.2.410.200046.1.1.35'),
    ('ARIA-256-GCM', 256, '1.2.410.200046.1.1.36'),
    ('SM4-CBC', 128, '1.2.156.10197.1.104.2'),
]
ALGORITHMS.extend(
    {
        'bom_ref': f"algo-{name.lower()}",
        'name': name,
        'primitive': 'ae' if name.endswith('GCM') else 'block-cipher',
        'mode': name.rsplit('-', 1)[1].lower(),
        'key_size': bits,
        'classical_security': bits,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['encrypt', 'decrypt'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Encrypt/Decrypt (non-FIPS only)',
        'oid': oid,
        'patterns': [''.join(part.capitalize() for part in name.split('-'))],
    }
    for name, bits, oid in _NON_FIPS_BLOCK_CIPHERS
)

# Brainpool r1 curves (RFC 5639): ECDSA only (DeriveKey agrees on X25519 and DH). The OID is the curve's.
_BRAINPOOL_CURVES = [
    ('brainpoolP256r1', 256, 128, '1.3.36.3.3.2.8.1.1.7'),
    ('brainpoolP384r1', 384, 192, '1.3.36.3.3.2.8.1.1.11'),
    ('brainpoolP512r1', 512, 256, '1.3.36.3.3.2.8.1.1.13'),
]
ALGORITHMS.extend(
    {
        'bom_ref': f"algo-ecdsa-{curve.lower()}",
        'name': f"ECDSA-{curve}",
        'primitive': 'signature',
        'key_size': bits,
        'classical_security': security,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': f"KMIP Create Key Pair, Sign and Signature Verify on {curve} (RFC 5639; non-FIPS only)",
        'oid': oid,
        'patterns': [rf'BRAINPOOL_?P{bits}R1'],
    }
    for curve, bits, security, oid in _BRAINPOOL_CURVES
)

# Finite-field cryptography (crate/crypto ffc.rs, non-FIPS only): DSA (FIPS 186-4) within the server's
# 2048/3072-bit allow-list, and Diffie-Hellman on the RFC 3526 MODP groups 14-16 (security strengths
# from NIST SP 800-56A Rev. 3 Appendix D).
ALGORITHMS.extend(
    {
        'bom_ref': f"algo-dsa-{bits}",
        'name': f"DSA-{bits}",
        'primitive': 'signature',
        'key_size': bits,
        'classical_security': security,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['sign', 'verify'],
        'implementing_libs': ['openssl'],
        'usage': 'KMIP Create Key Pair, Sign and Signature Verify with SHA-224 to SHA-512 (FIPS 186-4; non-FIPS only)',
        'oid': '1.2.840.10040.4.1',
        'patterns': [r'create_dsa_key_pair'],
    }
    for bits, security in ((2048, 112), (3072, 128))
)
ALGORITHMS.extend(
    {
        'bom_ref': f"algo-ffdh-modp-{bits}",
        'name': f"FFDH-MODP-{bits}",
        'primitive': 'key-agree',
        'key_size': bits,
        'classical_security': security,
        'nist_pqc_level': 0,
        'fips': False,
        'functions': ['generate'],
        'implementing_libs': ['openssl'],
        'usage': f"KMIP Create Key Pair and DeriveKey Diffie-Hellman agreement on RFC 3526 group {group} (non-FIPS only)",
        'oid': '1.2.840.113549.1.3.1',
        'patterns': [rf'get_rfc3526_prime_{bits}'],
    }
    for bits, group, security in ((2048, 14, 112), (3072, 15, 128), (4096, 16, 152))
)

# NIST SP 800-108r1 KBKDF with an HMAC or CMAC-AES PRF (crate/crypto kdf/sp800_108.rs). Counter and
# feedback modes run in the provider's KBKDF (the FIPS provider in a FIPS build); OpenSSL has no
# double-pipeline mode, which the KMS writes over the provider's PRFs outside FIPS builds.
_SP800_108_MODES = [
    # (mode, KMIP derivation method, SP 800-108r1 section, FIPS approved)
    ('Counter', 'NIST800-108-C', '4.1', True),
    ('Feedback', 'NIST800-108-F', '4.2', True),
    ('DoublePipeline', 'NIST800-108-DPI', '4.3', False),
]
ALGORITHMS.extend(
    {
        'bom_ref': f"algo-kbkdf-{mode.lower()}",
        'name': f"SP 800-108 KBKDF {mode}",
        'primitive': 'kdf',
        'parameter_set': 'PRF: HMAC or CMAC-AES',
        'key_size': None,
        'classical_security': 128,
        'nist_pqc_level': 0,
        'fips': fips,
        'functions': ['keyderive'],
        'implementing_libs': ['openssl'],
        'usage': f"KMIP DeriveKey {method} (NIST SP 800-108r1 §{section}"
        + ('' if fips else '; non-FIPS only')
        + ')',
        'patterns': [f'Sp800108Mode::{mode}'],
    }
    for mode, method, section, fips in _SP800_108_MODES
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def cargo_meta_versions(root: Path) -> dict[str, str]:
    """Run cargo metadata and return {crate_name: version} for known libs.

    This is the fallback path when cdxgen output is not available.
    """
    cmd = [
        'cargo',
        'metadata',
        '--format-version',
        '1',
        '--features',
        'non-fips',
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=root)
    if result.returncode != 0:
        print(
            f"Warning: cargo metadata failed — library versions will be 'unknown'.\n"
            f"  stderr: {result.stderr[:300]}",
            file=sys.stderr,
        )
        return {}
    meta = json.loads(result.stdout)
    versions: dict[str, str] = {}
    for pkg in meta['packages']:
        name = pkg['name']
        if name in LIBRARIES and name not in versions:
            versions[name] = pkg['version']
    return versions


def cdxgen_versions(sbom_path: Path) -> dict[str, str]:
    """Extract {crate_name: version} from a cdxgen-generated CycloneDX SBOM.

    cdxgen parses Cargo.lock directly and produces authoritative PURLs.
    Only versions for crates listed in LIBRARIES are extracted.
    """
    try:
        sbom = json.loads(sbom_path.read_text(encoding='utf-8'))
    except Exception as exc:
        print(
            f"Warning: could not parse cdxgen SBOM at {sbom_path}: {exc}",
            file=sys.stderr,
        )
        return {}

    versions: dict[str, str] = {}
    for comp in sbom.get('components', []):
        name = comp.get('name', '')
        version = comp.get('version', '')
        if name in LIBRARIES and name not in versions and version:
            versions[name] = version

    found = sorted(versions)
    missing = sorted(k for k in LIBRARIES if k not in versions)
    print(
        f"cdxgen SBOM: resolved {len(found)} / {len(LIBRARIES)} library versions"
        + (f" (missing: {missing})" if missing else ''),
        file=sys.stderr,
    )
    return versions


def find_in_sources(root: Path, patterns: list[str]) -> bool:
    """Return True if any pattern matches in *.rs files under crate/."""
    src_root = root / 'crate'
    if not src_root.exists():
        return True  # can't scan, assume present
    combined = '|'.join(f"(?:{p})" for p in patterns)
    try:
        result = subprocess.run(
            ['grep', '-rqE', '--include=*.rs', combined, str(src_root)],
            capture_output=True,
        )
        return result.returncode == 0
    except FileNotFoundError:
        return True  # grep not available (Windows); skip scan


# CMVP-validated OpenSSL FIPS Provider (version: crate/crypto/openssl_versions.json), overall
# security level 1 (https://csrc.nist.gov/projects/cryptographic-module-validation-program).
FIPS_CERTIFICATION_LEVEL = 'fips140-3-l1'

# CycloneDX 1.6 vocabularies (validate_cbom.py checks them against the official schema).
# Catalogue values the schema lacks (XTS, key wrap, PSS) are emitted as 'other' or as the
# closest function, and the exact value is kept in a cosmian:* property.
_SCHEMA_MODES = {'cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr'}
_SCHEMA_PADDINGS = {'pkcs5', 'pkcs7', 'pkcs1v15', 'oaep', 'raw'}
_SCHEMA_FUNCTION_ALIASES = {'wrap': 'encrypt', 'unwrap': 'decrypt'}


def certification_level(algo: dict[str, Any]) -> list[str]:
    """Certified only when approved AND implemented by the validated OpenSSL FIPS provider.

    Algorithms built on other libraries (RustCrypto, cosmian_*) are not covered by the
    certificate, whatever their FIPS flag says.
    """
    if algo['fips'] is not False and 'openssl' in algo['implementing_libs']:
        return [
            FIPS_CERTIFICATION_LEVEL
        ]  # True, or 'restricted' (conditionally approved)
    return []


def build_algorithm_component(
    algo: dict[str, Any],
    found_in_source: bool,
) -> dict[str, Any]:
    functions = [_SCHEMA_FUNCTION_ALIASES.get(f, f) for f in algo['functions']]
    algo_props: dict[str, Any] = {
        'primitive': algo['primitive'],
        'executionEnvironment': 'software-plain-ram',
        'certificationLevel': certification_level(algo),
        'cryptoFunctions': functions,
        'classicalSecurityLevel': algo['classical_security'],
    }
    if algo['nist_pqc_level'] is not None:
        algo_props['nistQuantumSecurityLevel'] = algo['nist_pqc_level']
    exact: list[dict[str, str]] = []
    if functions != algo['functions']:
        exact.append(
            {'name': 'cosmian:crypto-functions', 'value': ','.join(algo['functions'])}
        )
    if algo.get('mode'):
        in_schema = algo['mode'] in _SCHEMA_MODES
        algo_props['mode'] = algo['mode'] if in_schema else 'other'
        if not in_schema:
            exact.append({'name': 'cosmian:mode', 'value': algo['mode']})
    if algo.get('padding'):
        in_schema = algo['padding'] in _SCHEMA_PADDINGS
        algo_props['padding'] = algo['padding'] if in_schema else 'other'
        if not in_schema:
            exact.append({'name': 'cosmian:padding', 'value': algo['padding']})
    if algo.get('parameter_set'):
        algo_props['parameterSetIdentifier'] = algo['parameter_set']
    elif algo.get('key_size') is not None:
        algo_props['parameterSetIdentifier'] = str(algo['key_size'])

    crypto_props: dict[str, Any] = {
        'assetType': 'algorithm',
        'algorithmProperties': algo_props,
    }
    if algo.get('oid'):
        crypto_props['oid'] = algo['oid']

    comp: dict[str, Any] = {
        'type': 'cryptographic-asset',
        'bom-ref': algo['bom_ref'],
        'name': algo['name'],
        'description': algo['usage'],
        'cryptoProperties': crypto_props,
        'properties': [
            {
                'name': 'fips140-3:approved',
                'value': (
                    'true'
                    if algo['fips'] is True
                    else ('restricted' if algo['fips'] == 'restricted' else 'false')
                ),
            },
            {
                'name': 'cosmian:non-fips-feature-required',
                'value': 'false' if algo['fips'] is not False else 'true',
            },
            {
                'name': 'cosmian:found-in-source',
                'value': str(found_in_source).lower(),
            },
            *exact,
        ],
    }
    return comp


def build_library_component(key: str, versions: dict[str, str]) -> dict[str, Any]:
    info = LIBRARIES[key]
    version = versions.get(key, 'unknown')
    comp: dict[str, Any] = {
        'type': 'library',
        'bom-ref': f"lib-{key}",
        'name': info['display'],
        'version': version,
    }
    if version != 'unknown':
        comp['purl'] = f"pkg:cargo/{info['purl_name']}@{version}"
    return comp


# ---------------------------------------------------------------------------
# Main builder
# ---------------------------------------------------------------------------


def build_cbom(
    root: Path,
    kms_version: str,
    lib_versions: dict[str, str] | None = None,
) -> dict[str, Any]:
    if lib_versions is not None:
        versions = lib_versions
    else:
        print('Resolving library versions from cargo metadata…', file=sys.stderr)
        versions = cargo_meta_versions(root)

    print('Scanning source files for algorithm references…', file=sys.stderr)
    components: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    all_lib_keys: set[str] = set()

    for algo in ALGORITHMS:
        found = find_in_sources(root, algo['patterns'])
        if not found:
            print(
                f"  ⚠  {algo['name']}: no source match for patterns {algo['patterns']}",
                file=sys.stderr,
            )
        comp = build_algorithm_component(algo, found)
        components.append(comp)
        lib_keys = algo['implementing_libs']
        all_lib_keys.update(lib_keys)
        dependencies.append(
            {
                'ref': algo['bom_ref'],
                'dependsOn': [f"lib-{k}" for k in lib_keys],
            }
        )

    # Library components (after algorithms to keep algorithms first)
    lib_components = []
    for key in sorted(all_lib_keys):
        lib_components.append(build_library_component(key, versions))
    components = lib_components + components

    # Top-level depends-on list
    top_depends_on = [f"lib-{k}" for k in sorted(all_lib_keys)] + [
        a['bom_ref'] for a in ALGORITHMS
    ]
    dependencies.insert(
        0,
        {'ref': 'kms-server', 'dependsOn': top_depends_on},
    )

    cbom: dict[str, Any] = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'serialNumber': f"urn:uuid:{uuid.uuid4()}",
        'version': 1,
        'metadata': {
            'timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'tools': {
                'components': [
                    {
                        'type': 'application',
                        'name': 'generate_cbom.py',
                        'version': '1.0',
                        'description': 'Cosmian KMS CBOM generator — combines cargo metadata with source scanning',
                    }
                ]
            },
            'component': {
                'type': 'application',
                'bom-ref': 'kms-server',
                'name': 'cosmian-kms',
                'version': kms_version,
                'description': 'Cosmian Key Management System — FIPS 140-3 compliant KMS server',
                'externalReferences': [
                    {
                        'type': 'vcs',
                        'url': 'https://github.com/Cosmian/kms',
                    }
                ],
            },
        },
        'components': components,
        'dependencies': dependencies,
    }
    return cbom


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Generate a CycloneDX 1.6 CBOM for Cosmian KMS'
    )
    parser.add_argument(
        '--output',
        '-o',
        metavar='FILE',
        default=str(REPO_ROOT / 'cbom' / 'cbom.cdx.json'),
        help='Output path (default: cbom/cbom.cdx.json)',
    )
    parser.add_argument(
        '--kms-version',
        default=_read_kms_version_from_cargo(REPO_ROOT),
        help='KMS version string to embed in metadata (default: read from Cargo.toml)',
    )
    parser.add_argument(
        '--lib-input',
        metavar='FILE',
        default=None,
        help='CycloneDX SBOM produced by cdxgen (Cargo.lock scan). '
        'Library versions are read from this file instead of running cargo metadata. '
        'Falls back to cargo metadata if not provided or if parsing fails.',
    )
    args = parser.parse_args()

    # Resolve library versions: cdxgen SBOM > cargo metadata fallback
    lib_versions: dict[str, str] | None = None
    if args.lib_input:
        lib_path = Path(args.lib_input)
        if lib_path.exists() and lib_path.stat().st_size > 0:
            lib_versions = cdxgen_versions(lib_path)
        else:
            print(
                f"Warning: --lib-input path '{args.lib_input}' not found or empty "
                f"— falling back to cargo metadata.",
                file=sys.stderr,
            )

    cbom = build_cbom(REPO_ROOT, args.kms_version, lib_versions=lib_versions)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open('w', encoding='utf-8') as fh:
        json.dump(cbom, fh, indent=2, ensure_ascii=False)
        fh.write('\n')

    algo_count = sum(
        1 for c in cbom['components'] if c['type'] == 'cryptographic-asset'
    )
    lib_count = sum(1 for c in cbom['components'] if c['type'] == 'library')
    print(
        f"CBOM written to {output_path}\n"
        f"  {algo_count} cryptographic-asset components, {lib_count} library components",
        file=sys.stderr,
    )


if __name__ == '__main__':
    main()
