#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Self-check for kmip_json.py: pure helpers plus a stub `/kmip/2_1` server.

Run: python3 .mise/scripts/lib/test_kmip_json.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import kmip_json as kj

RESPONSE = {
    'tag': 'CreateResponse',
    'value': [
        {'tag': 'UniqueIdentifier', 'type': 'TextString', 'value': 'uid-1'},
        {'tag': 'Count', 'type': 'Integer', 'value': 3},
        {'tag': 'Flag', 'type': 'Boolean', 'value': True},
        {'tag': 'Wrapper', 'value': [{'tag': 'UniqueIdentifier', 'value': 'uid-2'}]},
    ],
}


class Stub(BaseHTTPRequestHandler):
    """Echoes RESPONSE for operations, 422 for an empty `{}`, an Error tree otherwise."""

    def do_POST(self) -> None:  # noqa: N802 (http.server API)
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if body == {}:
            status, reply = 422, {'tag': 'Error'}
        elif body['tag'] == 'Fail':
            status, reply = 200, {
                'tag': 'Error',
                'value': [{'tag': 'ResultReason', 'value': 'ItemNotFound'}],
            }
        else:
            status, reply = 200, {**RESPONSE, 'echo': body}
        data = json.dumps(reply).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_: object) -> None:
        pass


class KmipJsonTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(('127.0.0.1', 0), Stub)
        cls.url = f'http://127.0.0.1:{cls.server.server_port}'
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()

    def test_find(self) -> None:
        self.assertEqual(kj.find_all(RESPONSE, 'UniqueIdentifier'), ['uid-1', 'uid-2'])
        self.assertEqual(kj.find_first(RESPONSE, 'Count'), '3')
        self.assertEqual(kj.find_first(RESPONSE, 'Flag'), 'true')
        self.assertIsNone(kj.find_first(RESPONSE, 'Wrapper'))  # structures have no leaf

    def test_normalized_attributes_skip_version_quirk(self) -> None:
        tree = {
            'tag': 'GetAttributesResponse',
            'value': [
                {'tag': 'State', 'value': 'Active'},
                {
                    'tag': 'RandomNumberGenerator',
                    'value': [{'tag': 'CryptographicAlgorithm', 'value': 'FIPS186_3'}],
                },
            ],
        }
        self.assertEqual(kj.extract_normalized_attributes(tree), {'state': ['Active']})

    def test_envelope(self) -> None:
        wrapped = kj.wrap_in_request_message(kj.request('Mac', 'k'))
        item = wrapped['value'][1]['value']
        self.assertEqual(item[0]['value'], 'MAC')
        self.assertEqual(kj.find_first(item[1], 'UniqueIdentifier'), 'k')

    def test_load_vector(self) -> None:
        os.environ['KMIP_JSON_TEST_ENV'] = 'from-env'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'v.json')
            path.write_text(
                json.dumps(
                    {
                        'tag': 'Get',
                        'value': ['{{id}}', '{{hex:id}}', '{{$KMIP_JSON_TEST_ENV}}'],
                    }
                )
            )
            loaded = kj.load_vector(path, {'id': 'a"b\\c'})
            self.assertEqual(loaded['value'], ['a"b\\c', '612262' + '5c63', 'from-env'])
            with self.assertRaises(KeyError):
                kj.load_vector(path, {})

    def test_post_wait_ready_and_errors(self) -> None:
        kj.wait_ready(self.url, 5)  # the stub answers 422 to `{}`: still "ready"
        response = kj.post(self.url, kj.request('Create', 'k'))
        self.assertEqual(kj.find_first(response, 'UniqueIdentifier'), 'uid-1')
        self.assertEqual(response['echo']['tag'], 'Create')
        enveloped = kj.post(self.url, kj.request('Create'), envelope=True)
        self.assertEqual(enveloped['echo']['tag'], 'RequestMessage')
        with self.assertRaises(kj.KmipRequestError) as raised:
            kj.post(self.url, kj.request('Fail', 'k'))
        self.assertEqual(raised.exception.result_reason, 'ItemNotFound')
        self.assertEqual(raised.exception.operation, 'Fail')
        with self.assertRaises(TimeoutError):
            kj.wait_ready('http://127.0.0.1:1', 1)

    def test_cli(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        create = json.dumps(kj.request('Create', 'k'))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(
                kj.main(['wait-ready', '--url', self.url, '--timeout', '5']), 0
            )
            self.assertEqual(kj.main(['post', '--url', self.url, create]), 0)
            self.assertEqual(kj.main(['post', '--url', self.url, '{"tag": "Fail"}']), 1)
            with mock.patch('sys.stdin', io.StringIO(json.dumps(RESPONSE))):
                self.assertEqual(kj.main(['find', 'UniqueIdentifier']), 0)
            with mock.patch('sys.stdin', io.StringIO(json.dumps(RESPONSE))):
                self.assertEqual(kj.main(['find', 'Missing']), 1)
        lines = out.getvalue().splitlines()
        self.assertEqual(json.loads(lines[0])['tag'], 'CreateResponse')
        self.assertEqual(lines[1:], ['uid-1', 'uid-2'])
        self.assertIn('ItemNotFound', err.getvalue())


if __name__ == '__main__':
    unittest.main()
