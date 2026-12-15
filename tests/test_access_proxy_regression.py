"""Regression tests for the private OMEGA access proxy; no real credentials."""
import contextlib
import http.client
import importlib.util
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
from http.server import HTTPServer

spec = importlib.util.spec_from_file_location("omega_access", Path(__file__).resolve().parents[1] / "ops/omega/acceso-ssh.py")
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)


class ProxyTests(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), proxy.Handler)
        self.server.app = "omega3"
        self.port = self.server.server_port
        self.old = proxy.TARGETS["omega3"]
        proxy.TARGETS["omega3"] = (self.port, 28082)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.cleanup_server)

    def cleanup_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        proxy.TARGETS["omega3"] = self.old

    def request(self, method, path, upstream, body=None, headers=None):
        client = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        with patch.object(proxy.http.client, "HTTPConnection", side_effect=upstream) as factory:
            with contextlib.redirect_stderr(io.StringIO()) as logs:
                try:
                    client.request(method, path, body=body, headers=headers or {})
                    response = client.getresponse()
                    result = response.status, response.getheader("X-Request-ID"), response.read()
                finally:
                    client.close()
                return result, factory.call_count, logs.getvalue()

    def test_get_retry_and_request_id(self):
        failed = MagicMock()
        failed.request.side_effect = ConnectionRefusedError()
        good = MagicMock()
        response = good.getresponse.return_value
        response.status = 200
        response.read.return_value = b"ok"
        response.getheaders.return_value = []
        result, calls, logs = self.request("GET", "/salud?private=secret", [failed, good])
        self.assertEqual(result[0], 200)
        self.assertEqual(calls, 2)
        self.assertEqual(len(result[1]), 32)
        self.assertIn("upstream_retry", logs)
        self.assertNotIn("private=secret", logs)

    def test_post_never_retried(self):
        failed = MagicMock()
        failed.request.side_effect = ConnectionResetError()
        result, calls, logs = self.request("POST", "/api/example", [failed], b"test")
        self.assertEqual(result[0], 502)
        self.assertEqual(calls, 1)
        self.assertIn("ConnectionResetError", logs)

    def test_timeout_classified(self):
        failed = MagicMock()
        failed.getresponse.side_effect = TimeoutError()
        result, calls, logs = self.request("GET", "/salud", [failed])
        self.assertEqual(result[0], 504)
        self.assertEqual(calls, 1)
        self.assertIn("TimeoutError", logs)

    def login_body(self, payload):
        good = MagicMock()
        response = good.getresponse.return_value
        response.status = 200
        response.read.return_value = b"{}"
        response.getheaders.return_value = []
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "omega-password").write_text("secreto-de-prueba\n")
            with patch.object(proxy, "ROOT", Path(tmp)):
                self.request("POST", "/api/session", [good], json.dumps(payload).encode(),
                             {"X-OMEGA-CSRF": "1", "Content-Type": "application/json"})
        return json.loads(good.request.call_args.kwargs["body"])

    def test_admin_login_with_empty_code_is_replaced(self):
        for extra in ({}, {"code": ""}, {"code": "  "}):
            sent = self.login_body({"username": "admin", "password": "admin", **extra})
            self.assertEqual(sent, {"username": "ssh.local", "password": "secreto-de-prueba"})

    def test_admin_login_with_real_code_or_other_password_is_not_replaced(self):
        for payload in ({"username": "admin", "password": "admin", "code": "123456"},
                        {"username": "admin", "password": "otra", "code": ""}):
            self.assertEqual(self.login_body(payload), payload)


if __name__ == "__main__":
    unittest.main()
