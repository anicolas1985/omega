"""Pruebas HTTP reales del panel, sin credenciales corporativas."""
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app


class WebConsoleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.previous_db = app.DB
        app.DB = Path(cls.temp.name) / "test.sqlite"
        cls.previous_admin = os.environ.get("ARGUS_API_TOKEN")
        cls.previous_viewer = os.environ.get("ARGUS_VIEW_TOKEN")
        os.environ["ARGUS_API_TOKEN"] = "admin-test-only-0123456789-0123456789"
        os.environ["ARGUS_VIEW_TOKEN"] = "viewer-test-only-0123456789-0123456789"
        from http.server import ThreadingHTTPServer
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:" + str(cls.server.server_port)
        cls.client = build_opener(ProxyHandler({}))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        app.DB = cls.previous_db
        for key, value in (("ARGUS_API_TOKEN", cls.previous_admin),
                           ("ARGUS_VIEW_TOKEN", cls.previous_viewer)):
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        cls.temp.cleanup()

    def request(self, path, role=None, method="GET", payload=None):
        headers = {}
        if role:
            headers["Authorization"] = "Bearer " + os.environ[
                "ARGUS_API_TOKEN" if role == "admin" else "ARGUS_VIEW_TOKEN"]
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        req = Request(self.base + path, headers=headers, data=body, method=method)
        try:
            return self.client.open(req, timeout=4)
        except HTTPError as exc:
            return exc

    def test_html_and_assets_are_served_with_security_headers(self):
        page = self.request("/")
        self.assertEqual(page.status, 200)
        self.assertIn("text/html", page.headers["Content-Type"])
        self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])
        self.assertEqual(page.headers["Cache-Control"], "no-store")
        self.assertIn(b"Panel de supervisi", page.read())
        for path, mime in (("/ui/app.js", "text/javascript"), ("/ui/styles.css", "text/css")):
            result = self.request(path)
            self.assertEqual(result.status, 200)
            self.assertIn(mime, result.headers["Content-Type"])
            self.assertGreater(len(result.read()), 100)
        self.assertEqual(self.request("/ui/../../app.py").status, 401)

    def test_session_requires_token_and_shows_real_permissions(self):
        self.assertEqual(self.request("/api/v1/session").status, 401)
        viewer = self.request("/api/v1/session", role="viewer")
        self.assertEqual(viewer.status, 200)
        view = json.load(viewer)
        self.assertEqual(view["role"], "viewer")
        self.assertFalse(view["can_create_observations"])
        self.assertFalse(view["tools_execution_enabled"])
        self.assertFalse(view["certificate_issuance_enabled"])
        admin = json.load(self.request("/api/v1/session", role="admin"))
        self.assertEqual(admin["role"], "admin")
        self.assertTrue(admin["can_create_observations"])
        self.assertTrue(admin["can_read_audit"])

    def test_viewer_cannot_write_or_read_audit(self):
        payload = {"asset":"host-test","control":"test","expected":"ok",
                   "observed":"ok","status":"ok","evidence":"manual","source":"manual"}
        self.assertEqual(self.request("/api/v1/controls", role="viewer", method="POST", payload=payload).status, 401)
        self.assertEqual(self.request("/api/v1/audit", role="viewer").status, 403)
        result = self.request("/api/v1/controls", role="admin", method="POST", payload=payload)
        self.assertEqual(result.status, 201)
        self.assertIn("observación declarada", json.load(result)["warning"])
        control = json.load(self.request("/api/v1/controls", role="viewer"))
        self.assertEqual(control["observations"][0]["asset"], "host-test")
        audit = json.load(self.request("/api/v1/audit", role="admin"))
        self.assertEqual(audit["events"][0]["action"], "observation.created")

    def test_setup_profiles_keep_drafts_separate_from_activation(self):
        path = "/api/v1/setup-profiles"
        profile = {"kind":"acme","name":"CA laboratorio","revision":0,"values":{"template":"LabWebServer"}}
        self.assertEqual(self.request(path,"viewer","POST",profile).status,401)
        result = json.load(self.request(path,"admin","POST",profile))
        self.assertEqual(result["revision"],1)
        self.assertEqual(self.request(path,"admin","POST",profile).status,400)
        self.assertEqual(json.load(self.request(path,"viewer"))["items"],[])
        self.assertIn(result,json.load(self.request(path,"admin"))["items"])
        self.assertFalse(json.load(self.request("/api/v1/session","admin"))["certificate_issuance_enabled"])

    def test_no_browser_persistence_or_dynamic_html_insertion(self):
        js = (app.BASE / "web/app.js").read_text(encoding="utf-8")
        self.assertNotIn("localStorage", js.replace("// Token de laboratorio: solo memoria, nunca localStorage, cookies ni URL.", ""))
        self.assertNotIn("sessionStorage", js)
        self.assertNotIn("innerHTML", js)
        self.assertIn("textContent", js)


if __name__ == "__main__":
    unittest.main()
