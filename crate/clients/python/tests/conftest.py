# -*- coding: utf-8 -*-
"""Start a local KMS server (sqlite, no authentication) for the whole pytest session.

`KMS_BIN` must point to a `cosmian_kms` binary and `KMS_VARIANT` give its variant, `fips` or `non-fips`
(`mise run test:interop:python-client --variant ...`).
"""

import os
import socket
import subprocess
import tempfile
import time
import urllib.request
import uuid

import pytest

from cosmian_kms import KmsClient


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@pytest.fixture(scope='session')
def kms_url():
    kms_bin = os.environ.get('KMS_BIN')
    if not kms_bin:
        pytest.fail('KMS_BIN must point to a cosmian_kms binary')
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, 'kms.log'), 'wb') as log:
            server = subprocess.Popen(
                [
                    kms_bin,
                    '--database-type',
                    'sqlite',
                    '--sqlite-path',
                    os.path.join(tmp, 'db'),
                    '--hostname',
                    '127.0.0.1',
                    '--port',
                    str(port),
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        try:
            deadline = time.time() + 120
            while True:
                try:
                    urllib.request.urlopen(f"{url}/version", timeout=2).read()
                    break
                except OSError:
                    if server.poll() is not None or time.time() > deadline:
                        with open(os.path.join(tmp, 'kms.log')) as f:
                            pytest.fail(
                                f"KMS server did not start:\n{f.read()[-3000:]}"
                            )
                    time.sleep(0.5)
            yield url
        finally:
            server.terminate()
            server.wait(timeout=30)


@pytest.fixture(scope='session')
def fips():
    """Whether the server is a FIPS build, which refuses the non-approved algorithms."""
    return os.environ.get('KMS_VARIANT') == 'fips'


@pytest.fixture()
def client(kms_url):
    return KmsClient(kms_url)


@pytest.fixture()
def tag():
    """A tag unique to the test, to find back what it created."""
    return f"py-{uuid.uuid4()}"
