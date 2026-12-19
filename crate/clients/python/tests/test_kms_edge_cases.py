# -*- coding: utf-8 -*-
"""Option, error-path and alternate-algorithm coverage of the `cosmian_kms` wheel."""

import ast
import asyncio
import hashlib
import os
import pathlib

import pytest

from cosmian_kms import CertificateOptions, KmsClient, SignatureOptions

PACKAGE = pathlib.Path(__file__).resolve().parents[1] / 'python' / 'cosmian_kms'


def run(coroutine):
    return asyncio.run(coroutine)


def call(method, *args, **kwargs):
    """Await `method(...)` inside a running loop: the client needs one to build its awaitable."""

    async def scenario():
        return await method(*args, **kwargs)

    return asyncio.run(scenario())


# --- symmetric keys -------------------------------------------------------------------------


def test_chacha20_round_trip(client, tag):
    async def scenario():
        key = await client.create_symmetric_key(256, 'ChaCha20', tags=[tag])
        encrypted = await client.encrypt(b'chacha message', key)
        # plain ChaCha20 (no Poly1305): no authentication tag
        assert encrypted.authenticated_encryption_tag() == b''
        assert (
            await client.decrypt(
                encrypted.data(),
                key,
                encrypted.iv_counter_nonce(),
                encrypted.authenticated_encryption_tag(),
            )
            == b'chacha message'
        )

    run(scenario())


def test_explicit_nonce_is_used(client, tag):
    async def scenario():
        key = await client.create_symmetric_key(128, tags=[tag])
        nonce = os.urandom(12)
        encrypted = await client.encrypt(b'data', key, iv_counter_nonce=nonce)
        again = await client.encrypt(b'data', key, iv_counter_nonce=nonce)
        assert again.data() == encrypted.data()  # same key, same nonce: deterministic
        assert again.authenticated_encryption_tag() == (
            encrypted.authenticated_encryption_tag()
        )
        tag_ = encrypted.authenticated_encryption_tag()
        assert await client.decrypt(encrypted.data(), key, nonce, tag_) == b'data'
        with pytest.raises(Exception):
            await client.decrypt(encrypted.data(), key, os.urandom(12), tag_)

    run(scenario())


def test_tampered_ciphertext_or_tag_is_rejected(client, tag):
    async def scenario():
        key = await client.create_symmetric_key(256, tags=[tag])
        encrypted = await client.encrypt(b'integrity', key)
        data = bytearray(encrypted.data())
        data[0] ^= 1
        with pytest.raises(Exception):
            await client.decrypt(
                bytes(data),
                key,
                encrypted.iv_counter_nonce(),
                encrypted.authenticated_encryption_tag(),
            )
        with pytest.raises(Exception):
            await client.decrypt(
                encrypted.data(), key, encrypted.iv_counter_nonce(), b'\x00' * 16
            )

    run(scenario())


def test_rsa_encryption_has_no_nonce_nor_tag(client, tag):
    async def scenario():
        public_key, _ = await client.create_key_pair('rsa2048', tags=[tag])
        encrypted = await client.encrypt(b'rsa', public_key)
        assert encrypted.iv_counter_nonce() == b''
        assert encrypted.authenticated_encryption_tag() == b''
        assert encrypted.unique_identifier() == public_key

    run(scenario())


def test_sensitive_key_cannot_be_exported_but_still_encrypts(client, tag):
    async def scenario():
        key = await client.create_symmetric_key(256, sensitive=True, tags=[tag])
        with pytest.raises(Exception):
            await client.get_object(key)
        encrypted = await client.encrypt(b'in the vault', key)
        assert (
            await client.decrypt(
                encrypted.data(),
                key,
                encrypted.iv_counter_nonce(),
                encrypted.authenticated_encryption_tag(),
            )
            == b'in the vault'
        )

    run(scenario())


def test_key_wrapped_at_rest_still_works(client, tag):
    async def scenario():
        wrapping_key = await client.create_symmetric_key(256, tags=[tag])
        key = await client.create_symmetric_key(
            256, tags=[tag + '-wrapped'], wrapping_key_id=wrapping_key
        )
        assert key != wrapping_key
        encrypted = await client.encrypt(b'wrapped', key)
        assert (
            await client.decrypt(
                encrypted.data(),
                key,
                encrypted.iv_counter_nonce(),
                encrypted.authenticated_encryption_tag(),
            )
            == b'wrapped'
        )

    run(scenario())


# --- import, export, locate -----------------------------------------------------------------


def test_import_with_identifier_and_replace_existing(client, tag):
    async def scenario():
        uid = f"{tag}-uid"
        first, second = os.urandom(32), os.urandom(32)
        assert await client.import_key(first, unique_identifier=uid) == uid
        with pytest.raises(Exception):
            await client.import_key(second, unique_identifier=uid)
        assert (
            await client.import_key(
                second, unique_identifier=uid, replace_existing=True
            )
            == uid
        )
        assert (await client.get_object(uid)).key_block() == second

    run(scenario())


def test_import_chacha20_key(client, tag):
    async def scenario():
        key_bytes = os.urandom(32)
        uid = await client.import_key(key_bytes, 'chacha20', tags=[tag])
        assert (await client.get_object([tag])).key_block() == key_bytes
        assert await client.locate(tags=[tag]) == [uid]

    run(scenario())


def test_export_pkcs8_then_import_pkcs8(client, tag):
    async def scenario():
        public_key, private_key = await client.create_key_pair('ed25519', tags=[tag])
        pkcs8 = (await client.export_object(private_key, 'PKCS8')).key_block()
        assert pkcs8[0] == 0x30  # DER SEQUENCE
        imported = await client.import_key(
            pkcs8, 'pkcs8-priv', tags=[tag + '-imported']
        )
        assert imported != private_key
        signature = await client.sign(b'imported', imported)
        assert await client.signature_verify(b'imported', signature, public_key)

    run(scenario())


def test_export_raw_symmetric_key(client, tag):
    async def scenario():
        key_bytes = os.urandom(16)
        uid = await client.import_key(key_bytes, tags=[tag])
        exported = await client.export_object(uid, 'Raw')
        assert exported.key_block() == key_bytes
        assert exported.object_type() == 'SymmetricKey'

    run(scenario())


def test_key_pair_objects(client, tag):
    async def scenario():
        public_key, private_key = await client.create_key_pair('rsa2048', tags=[tag])
        public = await client.get_object(public_key)
        private = await client.get_object(private_key)
        assert (public.unique_identifier(), public.object_type()) == (
            public_key,
            'PublicKey',
        )
        assert (private.unique_identifier(), private.object_type()) == (
            private_key,
            'PrivateKey',
        )
        assert public.key_block()[0] == private.key_block()[0] == 0x30

    run(scenario())


def test_locate_filters(client, tag):
    async def scenario():
        aes128 = await client.create_symmetric_key(128, tags=[tag])
        aes256 = await client.create_symmetric_key(256, tags=[tag])
        public_key, private_key = await client.create_key_pair('ed25519', tags=[tag])
        assert sorted(await client.locate(tags=[tag])) == sorted(
            [aes128, aes256, public_key, private_key]
        )
        assert await client.locate(tags=[tag], cryptographic_length=128) == [aes128]
        assert await client.locate(tags=[tag], object_type='PrivateKey') == [
            private_key
        ]
        assert sorted(
            await client.locate(tags=[tag], object_type='SymmetricKey')
        ) == sorted([aes128, aes256])
        assert await client.locate(
            tags=[tag], cryptographic_algorithm='AES', cryptographic_length=256
        ) == [aes256]
        assert await client.locate(tags=[f"{tag}-nothing"]) == []

    run(scenario())


def test_lifecycle_by_tags_returns_the_uids(client, tag):
    async def scenario():
        uid = await client.create_symmetric_key(256, tags=[tag])
        assert await client.revoke_key('by tags', [tag]) == [uid]
        assert await client.destroy_key([tag]) == [uid]
        with pytest.raises(Exception):
            await client.get_object(uid)

    run(scenario())


def test_revoke_a_key_pair_by_tags(client, tag):
    async def scenario():
        public_key, private_key = await client.create_key_pair('ed25519', tags=[tag])
        revoked = await client.revoke_key('pair', [tag])
        assert sorted(revoked) == sorted([public_key, private_key])

    run(scenario())


def test_destroy_a_key_pair_by_tags(client, tag):
    async def scenario():
        public_key, private_key = await client.create_key_pair('ed25519', tags=[tag])
        await client.revoke_key('pair', [tag])
        destroyed = await client.destroy_key([tag])
        assert sorted(destroyed) == sorted([public_key, private_key])

    run(scenario())


def test_lifecycle_by_a_uid_returns_the_uid(client, tag):
    async def scenario():
        uid = await client.create_symmetric_key(128, tags=[tag])
        assert await client.revoke_key('uid', uid) == uid
        assert await client.destroy_key(uid) == uid

    run(scenario())


def test_lifecycle_by_unmatched_tags_is_rejected(client, tag):
    async def scenario():
        for operation in (
            client.revoke_key('unknown', [tag + '-none']),
            client.destroy_key([tag + '-none']),
        ):
            with pytest.raises(ValueError, match='no key has the tags'):
                await operation

    run(scenario())


def test_unknown_object(client):
    for method, args in (
        (client.get_object, ('no-such-object',)),
        (client.export_object, (['no-such-tag'],)),
        (client.destroy_key, ('no-such-object',)),
        (client.revoke_key, ('reason', 'no-such-object')),
        (client.encrypt, (b'x', 'no-such-object')),
    ):
        with pytest.raises(Exception):
            call(method, *args)


def test_destroy_requires_revocation(client, tag):
    async def scenario():
        uid = await client.create_symmetric_key(256, tags=[tag])
        with pytest.raises(Exception):
            await client.destroy_key(uid)
        assert await client.get_object(uid)

    run(scenario())


# --- signatures -----------------------------------------------------------------------------


def test_sign_digested_data(client, tag):
    async def scenario():
        public_key, private_key = await client.create_key_pair('nist-p256', tags=[tag])
        digest = hashlib.sha256(b'to be signed').digest()
        options = SignatureOptions('SHA256', digested=True)
        signature = await client.sign(digest, private_key, options)
        assert await client.signature_verify(digest, signature, public_key, options)
        assert not await client.signature_verify(
            hashlib.sha256(b'other').digest(), signature, public_key, options
        )

    run(scenario())


def test_signature_does_not_verify_with_another_key(client, tag):
    async def scenario():
        _, private_key = await client.create_key_pair('ed25519', tags=[tag])
        other_public_key, _ = await client.create_key_pair('ed25519', tags=[tag])
        signature = await client.sign(b'message', private_key)
        assert not await client.signature_verify(
            b'message', signature, other_public_key
        )
        assert not await client.signature_verify(
            b'message', b'\x00' * 64, other_public_key
        )

    run(scenario())


def test_sign_by_tags(client, tag):
    async def scenario():
        await client.create_key_pair('ed25519', tags=[tag])
        public_key = (await client.locate(tags=[tag], object_type='PublicKey'))[0]
        signature = await client.sign(b'by tags', [tag, '_sk'])
        assert await client.signature_verify(b'by tags', signature, public_key)

    run(scenario())


def test_signature_options_without_option_is_noop():
    SignatureOptions()
    SignatureOptions(None, None, False)
    with pytest.raises(ValueError):
        SignatureOptions('SHA256', 'NotASignatureAlgorithm')


# --- MAC ------------------------------------------------------------------------------------


def test_hmac_default_hash_and_sha512(client, tag):
    async def scenario():
        key = await client.create_symmetric_key(256, 'HMACSHA256', tags=[tag])
        default = await client.mac(b'data', key)
        assert default == await client.mac(b'data', key, hashing_algorithm='SHA256')
        assert await client.mac_verify(b'data', default, key)
        # a different hash gives another tag length
        sha512 = await client.mac(b'data', key, hashing_algorithm='SHA512')
        assert len(sha512) == 64
        assert not await client.mac_verify(
            b'data', default, key, hashing_algorithm='SHA512'
        )

    run(scenario())


def test_cmac_needs_the_mac_key_usages(client, tag):
    async def scenario():
        plain = await client.create_symmetric_key(128, tags=[tag])
        with pytest.raises(Exception, match='Usage_Mask'):
            await client.mac(b'data', plain, mode='cmac')
        key = await client.create_symmetric_key(
            128, tags=[tag + '-mac'], key_usage=['mac-generate', 'mac-verify']
        )
        mac = await client.mac(b'data', key, mode='cmac')
        assert len(mac) == 16
        assert await client.mac_verify(b'data', mac, key, mode='cmac')
        assert not await client.mac_verify(b'tampered', mac, key, mode='cmac')
        imported = await client.import_key(
            os.urandom(16), key_usage=['MACGenerate', 'MACVerify'], tags=[tag + '-imp']
        )
        assert len(await client.mac(b'data', imported, mode='cmac')) == 16

    run(scenario())


def test_gmac(client, tag):
    async def scenario():
        key = await client.create_symmetric_key(
            256, tags=[tag], key_usage=['mac-generate', 'mac-verify']
        )
        mac = await client.mac(b'data', key, mode='gmac')
        assert len(mac) == 28  # 12-byte IV generated by the server + 16-byte tag
        assert await client.mac_verify(b'data', mac, key, mode='gmac')
        assert not await client.mac_verify(b'tampered', mac, key, mode='gmac')

    run(scenario())


def test_unknown_key_usage_is_rejected(client):
    with pytest.raises(ValueError, match='key usage'):
        client.create_symmetric_key(128, key_usage=['NotAUsage'])
    with pytest.raises(ValueError, match='key usage'):
        client.import_key(b'0' * 16, key_usage=['NotAUsage'])
    with pytest.raises(ValueError, match='must not be empty'):
        client.create_symmetric_key(128, key_usage=[])


def test_mac_argument_errors(client):
    for mode, hashing_algorithm in (
        ('nope', None),
        ('cmac', 'SHA256'),
        ('gmac', 'SHA256'),
        ('hmac', 'NotAHash'),
    ):
        with pytest.raises(ValueError):
            client.mac(b'data', 'any', mode, hashing_algorithm)
        with pytest.raises(ValueError):
            client.mac_verify(b'data', b'mac', 'any', mode, hashing_algorithm)


# --- certificates ---------------------------------------------------------------------------


def test_certify_public_key_and_honour_certificate_id(client, tag):
    async def scenario():
        public_key, _ = await client.create_key_pair('nist-p256', tags=[tag])
        by_key = await client.certify(
            subject_name='CN=by-key.example.com',
            public_key_id=public_key,
            options=CertificateOptions(tags=[tag]),
        )
        assert b'by-key.example.com' in (await client.get_object(by_key)).key_block()
        certificate_id = f"{tag}-cert"
        generated = await client.certify(
            subject_name='CN=generated.example.com',
            algorithm='nist-p256',
            options=CertificateOptions(certificate_id=certificate_id, tags=[tag]),
        )
        assert generated == certificate_id
        assert sorted(await client.locate(tags=[tag], object_type='Certificate')) == (
            sorted([by_key, certificate_id])
        )

    run(scenario())


def test_certificate_issued_by_a_ca(client, tag):
    async def scenario():
        ca_tag = tag + '-ca'
        ca_certificate = await client.certify(
            subject_name='CN=Python Test CA,O=Cosmian',
            algorithm='nist-p256',
            options=CertificateOptions(number_of_days=3650, tags=[ca_tag]),
        )
        (ca_private,) = await client.locate(tags=[ca_tag], object_type='PrivateKey')
        leaf_public, _ = await client.create_key_pair('nist-p256', tags=[tag])
        for issuer in (
            CertificateOptions(issuer_private_key_id=ca_private, tags=[tag]),
            CertificateOptions(issuer_certificate_id=ca_certificate, tags=[tag]),
        ):
            leaf = await client.certify(
                subject_name='CN=leaf.example.com',
                public_key_id=leaf_public,
                options=issuer,
            )
            der = (await client.get_object(leaf)).key_block()
            assert b'leaf.example.com' in der
            assert b'Python Test CA' in der  # the issuer name

    run(scenario())


def test_certify_source_combinations_are_rejected(client):
    for arguments in (
        {},
        {'subject_name': 'CN=a'},
        {'algorithm': 'nist-p256'},
        {'public_key_id': 'k'},
        {'subject_name': 'CN=a', 'algorithm': 'nist-p256', 'public_key_id': 'k'},
        {'certificate_signing_request': b'csr', 'subject_name': 'CN=a'},
    ):
        with pytest.raises(ValueError):
            client.certify(**arguments)
    with pytest.raises(ValueError):
        client.certify(subject_name='CN=a', algorithm='not-an-algorithm')


def test_certify_rejects_a_malformed_csr(client):
    with pytest.raises(Exception):
        call(client.certify, certificate_signing_request=b'not a PEM request')


# --- client ---------------------------------------------------------------------------------


def test_client_options_are_accepted(kms_url, tag):
    client = KmsClient(kms_url, api_key='token', insecure_mode=True)

    async def create():
        return await client.create_symmetric_key(128, tags=[tag])

    assert run(create())


def test_client_rejects_invalid_configuration():
    with pytest.raises(Exception, match='PKCS#12 password'):
        KmsClient('http://127.0.0.1:1', client_pkcs12_path='/does/not/exist.p12')
    with pytest.raises(Exception):
        KmsClient(
            'http://127.0.0.1:1',
            client_pkcs12_path='/does/not/exist.p12',
            client_pkcs12_password='secret',
        )


def test_unreachable_server_raises():
    client = KmsClient('http://127.0.0.1:1')
    with pytest.raises(Exception):
        call(client.create_symmetric_key, 128)


def test_from_config_default_location(kms_url, tmp_path, monkeypatch):
    conf = tmp_path / 'ckms.toml'
    conf.write_text('[http_config]\n' f'server_url = "{kms_url}"\n')
    monkeypatch.setenv('CKMS_CONF', str(conf))
    client = KmsClient.from_config()

    async def create():
        return await client.create_symmetric_key(128)

    assert run(create())


def test_from_config_rejects_malformed_file(tmp_path):
    conf = tmp_path / 'ckms.toml'
    conf.write_text('this is not [valid toml')
    with pytest.raises(Exception):
        KmsClient.from_config(str(conf))


def test_non_identifier_references_are_rejected(client):
    for bad in (42, None, b'bytes', [1, 2], {'uid': 'x'}):
        with pytest.raises(ValueError):
            client.get_object(bad)
        with pytest.raises(ValueError):
            client.destroy_key(bad)
        with pytest.raises(ValueError):
            client.revoke_key('reason', bad)
        with pytest.raises(ValueError):
            client.encrypt(b'x', bad)
        with pytest.raises(ValueError):
            client.decrypt(b'x', bad)
        with pytest.raises(ValueError):
            client.sign(b'x', bad)
        with pytest.raises(ValueError):
            client.signature_verify(b'x', b's', bad)
        with pytest.raises(ValueError):
            client.mac(b'x', bad)
        with pytest.raises(ValueError):
            client.mac_verify(b'x', b'm', bad)


def test_unknown_enumeration_names_are_rejected(client):
    with pytest.raises(ValueError):
        client.export_object('uid', key_format='NotAFormat')
    with pytest.raises(ValueError):
        client.import_key(b'key', key_format='not-a-format')
    with pytest.raises(ValueError):
        client.locate(cryptographic_algorithm='NotAnAlgorithm')
    with pytest.raises(ValueError):
        client.locate(object_type='NotAType')


def test_concurrent_operations(client, tag):
    async def scenario():
        uids = await asyncio.gather(
            *(client.create_symmetric_key(128, tags=[tag]) for _ in range(20))
        )
        assert len(set(uids)) == 20
        assert sorted(await client.locate(tags=[tag])) == sorted(uids)

    run(scenario())


# --- packaging ------------------------------------------------------------------------------


def test_type_stub_covers_the_public_api():
    """`__init__.pyi` must declare every class and method the extension exposes."""
    import cosmian_kms

    stub = ast.parse((PACKAGE / '__init__.pyi').read_text())
    declared = {
        node.name: {
            member.name
            for member in node.body
            if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for node in stub.body
        if isinstance(node, ast.ClassDef)
    }
    for name in (
        'CertificateOptions',
        'KmsClient',
        'KmsEncryptResponse',
        'KmsObject',
        'SignatureOptions',
    ):
        assert name in declared, name
        public = {m for m in dir(getattr(cosmian_kms, name)) if not m.startswith('_')}
        assert public <= declared[name], (name, public - declared[name])
    assert (PACKAGE / 'py.typed').exists()
