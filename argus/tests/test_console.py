"""Pruebas E2E locales sin dependencias externas; jamás se conectan a Ganimede."""
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app

ADMIN = "only-local-test-admin-token-123456"
VIEWER = "only-local-test-viewer-token-123456"

class ConsoleIntegrationTests(unittest.TestCase):
    def setUp(self):
        from http.server import ThreadingHTTPServer
        self.temp = tempfile.TemporaryDirectory()
        self.old_db = app.DB
        app.DB = Path(self.temp.name) / "database.sqlite"
        self.old_admin = os.environ.get("ARGUS_API_TOKEN")
        self.old_viewer = os.environ.get("ARGUS_VIEW_TOKEN")
        os.environ["ARGUS_API_TOKEN"] = ADMIN
        os.environ["ARGUS_VIEW_TOKEN"] = VIEWER
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_address[1])

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        app.DB = self.old_db
        for key, prior in (("ARGUS_API_TOKEN", self.old_admin), ("ARGUS_VIEW_TOKEN", self.old_viewer)):
            if prior is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prior
        self.temp.cleanup()

    def call(self, path, method="GET", token=None, data=None):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        body = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(data).encode()
        request = Request(self.base + path, data=body, headers=headers, method=method)
        try:
            response = urlopen(request, timeout=4)
        except HTTPError as exc:
            response = exc
        result = response.read()
        return response.code, response.headers, result

    def test_console_public_assets_but_private_data(self):
        for path, marker in [
            ("/", b"Consola ARGUS"), ("/admin", b"Consola ARGUS"),
            ("/assets/app.css", b".sidebar"),
            ("/assets/app.js", b"state.token")]:
            code, headers, body = self.call(path)
            self.assertEqual(code, 200)
            self.assertIn(marker, body)
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(headers["X-Frame-Options"], "DENY")
        code, _, _ = self.call("/api/v1/summary")
        self.assertEqual(code, 401)

    def test_role_isolation_and_disabled_engines(self):
        code, _, body = self.call("/api/v1/session", token=VIEWER)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["role"], "viewer")
        code, _, body = self.call("/api/v1/session", token=ADMIN)
        self.assertEqual(json.loads(body)["role"], "admin")
        code, _, _ = self.call("/api/v1/audit", token=VIEWER)
        self.assertEqual(code, 403)
        code, _, _ = self.call("/api/v1/baselines", method="POST", token=VIEWER, data={})
        self.assertEqual(code, 403)
        code, _, _ = self.call("/api/v1/baselines", method="POST", data={})
        self.assertEqual(code, 401)
        code, _, body = self.call("/api/v1/system", token=VIEWER)
        info = json.loads(body)
        self.assertFalse(info["automatic_checks"])
        self.assertFalse(info["certificate_issuance"])
        self.assertEqual(info["engines_active"], 0)

    def test_inventory_observation_audit_and_disable(self):
        record = {"asset": "host-A", "control": "EDR", "expected": "Activo",
                  "owner": "Blue", "criticality": "high"}
        code, _, body = self.call("/api/v1/baselines", method="POST", token=ADMIN, data=record)
        self.assertEqual(code, 201)
        baseline_id = json.loads(body)["id"]
        code, _, _ = self.call("/api/v1/baselines", method="POST", token=ADMIN, data=record)
        self.assertEqual(code, 409)
        code, _, body = self.call("/api/v1/summary", token=VIEWER)
        summary = json.loads(body)
        self.assertEqual(summary["active"], 1)
        self.assertEqual(summary["by_status"]["not_evaluated"], 1)
        obs = {"asset": "host-A", "control": "EDR", "expected": "Activo",
               "observed": "Sin reporte", "status": "deviation",
               "source": "manual", "evidence": "TICKET-123"}
        code, _, body = self.call("/api/v1/controls", method="POST", token=ADMIN, data=obs)
        self.assertEqual(code, 201)
        self.assertIn("no verificada", json.loads(body)["warning"])
        code, _, body = self.call("/api/v1/baselines", token=VIEWER)
        item = json.loads(body)["baselines"][0]
        self.assertEqual(item["observed_status"], "deviation")
        code, _, body = self.call("/api/v1/summary", token=VIEWER)
        summary = json.loads(body)
        self.assertEqual(summary["by_status"]["deviation"], 1)
        self.assertEqual(summary["observations_total"], 1)
        code, _, _ = self.call("/api/v1/baselines/" + str(baseline_id), method="PUT",
                               token=VIEWER, data={"active": False})
        self.assertEqual(code, 403)
        code, _, _ = self.call("/api/v1/baselines/" + str(baseline_id), method="PUT",
                               token=ADMIN, data={"active": False})
        self.assertEqual(code, 200)
        code, _, body = self.call("/api/v1/summary", token=VIEWER)
        summary = json.loads(body)
        self.assertEqual(summary["active"], 0)
        self.assertEqual(summary["inactive"], 1)
        code, _, body = self.call("/api/v1/audit", token=ADMIN)
        self.assertEqual(code, 200)
        self.assertEqual([x["action"] for x in json.loads(body)["events"]],
                         ["baseline.disabled", "observation.created", "baseline.created"])

    def test_validation_and_html_payload_are_inert(self):
        bad = {"asset": "<img src=x onerror=alert(1)>", "control": "EDR",
               "expected": "ON", "owner": "Blue", "criticality": "high"}
        code, _, _ = self.call("/api/v1/baselines", method="POST", token=ADMIN, data=bad)
        self.assertEqual(code, 201)
        code, headers, body = self.call("/api/v1/baselines", token=VIEWER)
        self.assertEqual(code, 200)
        self.assertIn(b"<img src=x onerror=alert(1)>", body)
        self.assertIn("application/json", headers["Content-Type"])
        # La consola usa textContent y una CSP que prohíbe scripts inline.
        code, _, js = self.call("/assets/app.js")
        self.assertIn(b".textContent", js)
        self.assertNotIn(b"localStorage", js)
        self.assertNotIn(b"sessionStorage", js)
        code, _, _ = self.call("/api/v1/baselines", method="POST", token=ADMIN,
                               data={**bad, "criticality": "invalid"})
        self.assertEqual(code, 400)

if __name__ == "__main__":
    unittest.main()
