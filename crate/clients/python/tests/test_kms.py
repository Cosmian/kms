# -*- coding: utf-8 -*-
"""End-to-end tests of the `cosmian_kms` wheel against a live KMS server."""

import asyncio
import os
import pathlib
import re

import pytest

from cosmian_kms import CertificateOptions, KmsClient, SignatureOptions

REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
CLIENT_FIXTURE = REPO_ROOT / 'test_configs' / 'client' / 'default.toml'


def run(coroutine):
    return asyncio.run(coroutine)


def test_aes_gcm_round_trip_keeps_nonce_and_tag(client, tag):
    """Regression of the 4.x client, which lost the nonce (`iv_counter_nonce`)."""

    async def scenario():
        key = await client.create_symmetric_key(256, tags=[tag])
        encrypted = await client.encrypt(
            b'secret message', key, authentication_data=b'aad'
        )
        assert encrypted.unique_identifier() == key
        assert len(encrypted.iv_counter_nonce()) == 12
        assert len(encrypted.authenticated_encryption_tag()) == 16
        plaintext = await client.decrypt(
            encrypted.data(),
            [tag],  # reference the key by tags
            iv_counter_nonce=encrypted.iv_counter_nonce(),
            authentication_encryption_tag=encrypted.authenticated_encryption_tag(),
            authentication_data=b'aad',
        )
        assert plaintext == b'secret message'
        with pytest.raises(Exception):
            await client.decrypt(
                encrypted.data(),
                key,
                iv_counter_nonce=encrypted.iv_counter_nonce(),
                authentication_encryption_tag=encrypted.authenticated_encryption_tag(),
                authentication_data=b'other aad',
            )

    run(scenario())


def test_import_get_export_locate(client, tag):
    async def scenario():
        key_bytes = os.urandom(32)
        uid = await client.import_key(key_bytes, 'aes', tags=[tag])
        assert (await client.get_object(uid)).key_block() == key_bytes
        exported = await client.export_object([tag])
        assert exported.unique_identifier() == uid
        assert exported.object_type() == 'SymmetricKey'
        assert await client.locate(tags=[tag]) == [uid]
        assert await client.locate(tags=[tag], cryptographic_algorithm='ChaCha20') == []

    run(scenario())


def test_revoke_then_destroy(client, tag):
    async def scenario():
        uid = await client.create_symmetric_key(128, tags=[tag])
        assert await client.revoke_key('not needed anymore', uid) == uid
        assert (
            await client.export_object(uid, allow_revoked=True)
        ).unique_identifier() == uid
        assert await client.destroy_key(uid) == uid
        with pytest.raises(Exception):
            await client.get_object(uid)

    run(scenario())


@pytest.mark.parametrize(
    'algorithm, options',
    [
        ('rsa2048', SignatureOptions('SHA256', 'RSASSAPSS')),
        ('rsa3072', None),
        (
            'rsa3072',
            SignatureOptions(digital_signature_algorithm='SHA256WithRSAEncryption'),
        ),
        ('nist-p256', SignatureOptions('SHA256')),
        ('ed25519', None),
        ('ml-dsa-65', None),
    ],
)
def test_sign_and_verify(client, tag, algorithm, options):
    async def scenario():
        public_key, private_key = await client.create_key_pair(algorithm, tags=[tag])
        assert public_key != private_key
        signature = await client.sign(b'message', private_key, options)
        assert await client.signature_verify(b'message', signature, public_key, options)
        assert not await client.signature_verify(
            b'tampered', signature, public_key, options
        )

    run(scenario())


def test_rsa_encrypt_decrypt(client, tag):
    async def scenario():
        public_key, private_key = await client.create_key_pair('rsa3072', tags=[tag])
        encrypted = await client.encrypt(b'wrapped secret', public_key)
        assert await client.decrypt(encrypted.data(), private_key) == b'wrapped secret'

    run(scenario())


def test_hmac(client, tag):
    async def scenario():
        key = await client.create_symmetric_key(256, 'HMACSHA256', tags=[tag])
        mac = await client.mac(b'data', key, hashing_algorithm='SHA256')
        assert len(mac) == 32
        assert await client.mac_verify(b'data', mac, key, hashing_algorithm='SHA256')
        assert not await client.mac_verify(
            b'tampered', mac, key, hashing_algorithm='SHA256'
        )

    run(scenario())


def test_certify_generates_self_signed_certificate(client, tag):
    async def scenario():
        certificate = await client.certify(
            subject_name='CN=python.example.com,O=Cosmian,C=FR',
            algorithm='nist-p256',
            options=CertificateOptions(number_of_days=30, tags=[tag]),
        )
        der = (await client.get_object(certificate)).key_block()
        assert (await client.get_object(certificate)).object_type() == 'Certificate'
        assert der[0] == 0x30  # DER SEQUENCE
        assert b'python.example.com' in der
        with pytest.raises(ValueError):
            await client.certify(subject_name='CN=missing source')

    run(scenario())


def test_from_config(kms_url, tmp_path):
    conf = tmp_path / 'ckms.toml'
    conf.write_text(
        re.sub(
            r'server_url = ".*"',
            f'server_url = "{kms_url}"',
            CLIENT_FIXTURE.read_text(),
        )
    )
    client = KmsClient.from_config(str(conf))

    async def create():
        return await client.create_symmetric_key(128)

    assert run(create())
    with pytest.raises(Exception):
        KmsClient.from_config(str(tmp_path / 'missing.toml'))


def test_invalid_arguments(client):
    with pytest.raises(ValueError):
        run(client.get_object(42))
    with pytest.raises(ValueError):
        run(client.create_symmetric_key(256, 'NotAnAlgorithm'))
    with pytest.raises(ValueError):
        run(client.create_key_pair('rsa1'))
    with pytest.raises(ValueError):
        SignatureOptions('NotAHash')
