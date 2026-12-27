#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MongoDB CSFLE explicit encryption against the Cosmian KMS (KMIP provider).

Explicit encryption (`ClientEncryption`) works on MongoDB Community; automatic encryption
(`AutoEncryptionOpts`) needs Enterprise or Atlas and is not exercised here.

Sub-commands (driven by test_mongodb_csfle.sh, which owns the KMS and the container):
  setup    create a DEK through KMIP, encrypt a field, check the stored document is opaque,
           check the TLS client certificate is mandatory; prints KMIP_KEY_ID=<uid>.
  decrypt  decrypt the stored field with a fresh ClientEncryption; exit 0 and print the
           plaintext, or exit 3 when the KMS refuses to unwrap the DEK.
Requires `pymongo[encryption]` (see requirements-mongodb-csfle.txt).
"""

import argparse
import sys

from bson.binary import Binary
from bson.codec_options import CodecOptions
from pymongo import MongoClient
from pymongo.encryption import Algorithm, ClientEncryption
from pymongo.errors import EncryptionError

VAULT_NS = 'encryption.__keyVault'
KEY_ALT_NAME = 'csfle-kmip-test'
SECRET = '123-45-6789'
DETERMINISTIC = Algorithm.AEAD_AES_256_CBC_HMAC_SHA_512_Deterministic
RANDOM = Algorithm.AEAD_AES_256_CBC_HMAC_SHA_512_Random


def client_encryption(args, mongo, client_pem):
    tls = {'tlsCAFile': args.ca}
    if client_pem:
        tls['tlsCertificateKeyFile'] = args.client_pem
    return ClientEncryption(
        {'kmip': {'endpoint': args.kmip_endpoint}},
        VAULT_NS,
        mongo,
        CodecOptions(),
        kms_tls_options={'kmip': tls},
    )


def check(condition, message):
    if not condition:
        sys.exit(f"FAIL: {message}")
    print(f"PASS: {message}", file=sys.stderr)


def setup(args):
    mongo = MongoClient(args.mongo_uri)
    mongo.drop_database('encryption')
    mongo.drop_database('medical')
    enc = client_encryption(args, mongo, client_pem=True)

    dek_id = enc.create_data_key('kmip', key_alt_names=[KEY_ALT_NAME])
    vault_doc = mongo['encryption']['__keyVault'].find_one({'_id': dek_id})
    master_key = vault_doc['masterKey']
    check(
        master_key['provider'] == 'kmip' and master_key.get('keyId'),
        f"DEK {dek_id} is wrapped by a KMIP key ({master_key.get('keyId')})",
    )

    ciphertext = enc.encrypt(SECRET, DETERMINISTIC, key_alt_name=KEY_ALT_NAME)
    check(
        isinstance(ciphertext, Binary) and ciphertext.subtype == 6,
        'ciphertext is BSON binary subtype 6',
    )
    check(
        ciphertext == enc.encrypt(SECRET, DETERMINISTIC, key_alt_name=KEY_ALT_NAME),
        'deterministic encryption is repeatable',
    )
    check(
        enc.encrypt(SECRET, RANDOM, key_alt_name=KEY_ALT_NAME)
        != enc.encrypt(SECRET, RANDOM, key_alt_name=KEY_ALT_NAME),
        'random encryption is not repeatable',
    )

    patients = mongo['medical']['patients']
    patients.insert_one({'name': 'Doe', 'ssn': ciphertext})
    raw = patients.find_one({'ssn': ciphertext})
    check(
        raw is not None
        and raw['ssn'] == ciphertext
        and SECRET.encode() not in bytes(raw['ssn']),
        'the stored field is opaque and matches by equality on the deterministic ciphertext',
    )
    check(
        enc.decrypt(raw['ssn']) == SECRET,
        'the stored field decrypts to the original value',
    )

    # A fresh client without TLS client certificate must be refused by the KMS (mTLS).
    anonymous = client_encryption(args, mongo, client_pem=False)
    try:
        anonymous.create_data_key('kmip')
    except EncryptionError:
        print(
            'PASS: KMS refuses a KMIP client without a TLS client certificate',
            file=sys.stderr,
        )
    else:
        sys.exit('FAIL: a KMIP client without a TLS client certificate created a DEK')

    print(f"KMIP_KEY_ID={master_key['keyId']}")


def decrypt(args):
    mongo = MongoClient(args.mongo_uri)
    raw = mongo['medical']['patients'].find_one({'name': 'Doe'})
    # A new ClientEncryption has an empty DEK cache, so the KMS must unwrap the DEK again.
    enc = client_encryption(args, mongo, client_pem=True)
    try:
        print(enc.decrypt(raw['ssn']))
    except EncryptionError as exc:
        print(f"decryption refused: {exc}", file=sys.stderr)
        sys.exit(3)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('command', choices=('setup', 'decrypt'))
    parser.add_argument('--mongo-uri', required=True)
    parser.add_argument(
        '--kmip-endpoint', required=True, help='host:port of the KMS socket server'
    )
    parser.add_argument(
        '--ca',
        required=True,
        help='CA certificate PEM that signed the KMS server certificate',
    )
    parser.add_argument(
        '--client-pem',
        required=True,
        help='TLS client certificate followed by its private key (PEM)',
    )
    parsed = parser.parse_args()
    {'setup': setup, 'decrypt': decrypt}[parsed.command](parsed)
