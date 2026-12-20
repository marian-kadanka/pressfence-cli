import json
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Dict, List
from unittest import mock

from .exceptions import ApiException
from .intelligence import Client

API_KEY = 'test-api-key'


class FeedServer:
    """
    A local HTTP server answering every request with one fixed response, in
    place of the Wordfence Intelligence API, which rate-limits each key.
    """

    def __init__(self, status: int, body: bytes):
        """
        @param status The HTTP status of every response.
        @param body   The body of every response.
        """
        self.requests: List[Dict[str, str]] = []
        requests = self.requests

        class Handler(BaseHTTPRequestHandler):

            def do_GET(self) -> None:
                """Records the request and sends the fixed response."""
                requests.append({'path': self.path, **self.headers})
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *arguments) -> None:
                """Keeps the server's request log out of the test output."""

        self.server = HTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_port}'
        self.thread = threading.Thread(target=self.server.serve_forever)

    def __enter__(self) -> 'FeedServer':
        self.thread.start()
        return self

    def __exit__(self, *arguments) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class TestIntelligenceClient(unittest.TestCase):

    def setUp(self) -> None:
        """
        Sends requests to the local server directly, past any proxy the
        environment names, such as the unreachable one a Debian package
        build sets to keep tests off the network.
        """
        patcher = mock.patch.dict(os.environ, {'no_proxy': '127.0.0.1'})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _fetch_error(self, url: str) -> str:
        """
        @param url The base URL the client sends its feed request to.
        @return The message of the ApiException the request ends in.
        """
        client = Client(API_KEY, url, timeout=5)
        with self.assertRaises(ApiException) as raised:
            client.fetch_production_vulnerability_feed()
        return str(raised.exception)

    def test_sends_api_key_as_bearer_token(self):
        """The feed request carries the API key and reads the feed."""
        with FeedServer(200, b'{}') as server:
            feed = Client(API_KEY, server.url) \
                .fetch_production_vulnerability_feed()
        self.assertEqual(feed, {})
        self.assertEqual(len(server.requests), 1)
        self.assertEqual(
                server.requests[0]['path'],
                '/vulnerabilities/production'
            )
        self.assertEqual(
                server.requests[0]['Authorization'],
                f'Bearer {API_KEY}'
            )

    def test_reports_reason_the_api_gives(self):
        """A refusal is reported with its status and the API's reason."""
        body = json.dumps({'errors': [{
                'status': 429,
                'detail': 'API key limit exceeded, try again later.'
            }]}).encode()
        with FeedServer(429, body) as server:
            message = self._fetch_error(server.url)
        self.assertTrue(message.endswith(
                ': HTTP 429: API key limit exceeded, try again later.'
            ), message)

    def test_reports_status_without_reason(self):
        """A refusal with no reason in JSON is reported with its status."""
        with FeedServer(500, b'Internal Server Error') as server:
            message = self._fetch_error(server.url)
        self.assertTrue(message.endswith(': HTTP 500'), message)

    def test_reports_connection_failure(self):
        """A request that reaches no server is reported with the cause."""
        with socket.socket() as unused:
            unused.bind(('127.0.0.1', 0))
            port = unused.getsockname()[1]
        message = self._fetch_error(f'http://127.0.0.1:{port}')
        self.assertIn('Connection refused', message)
