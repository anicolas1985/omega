"""Alta, cambio y pausa de una programación quedan en la auditoría, contra el Core HTTP real (en proceso)."""
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from omega import alcance, api, auth, data, informes_guardados
from auth_apoyo import aceptar_clave_inicial
from omega.web import schedules
from test_identidad_informes import ADMIN_PASSWORD, Client


class AuditoriaProgramaciones(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = root / "datos"
        secret = root / "admin-password"
        secret.write_text(ADMIN_PASSWORD + "\n")
        auth.BOOTSTRAP_FILE = secret
        auth.ITERATIONS = 2_000
        data.initialize()
        auth.initialize()
        aceptar_clave_inicial()
        informes_guardados.initialize()
        alcance.initialize()
        schedules.initialize()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.admin = Client("http://127.0.0.1:%d" % cls.server.server_address[1])
        assert cls.admin.login("admin", ADMIN_PASSWORD)[0] == 200

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()

    def eventos(self, recurso):
        status, cuerpo = self.admin.call("GET", "/api/audit")
        self.assertEqual(status, 200, cuerpo)
        return [e["action"] for e in reversed(cuerpo["events"]) if e["resource"] == recurso]

    def test_alta_cambio_y_pausa_quedan_auditados(self):
        cuando = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(timespec="seconds")
        status, cuerpo = self.admin.call("POST", "/api/v3/schedules", {
            "due": cuando, "cadence": "weekly", "input_id": "demo", "checks": ["sbom"],
            "source_policy": "snapshot", "control_policy": "current"})
        self.assertEqual(status, 200, cuerpo)
        sid = cuerpo["id"]
        self.assertEqual(self.eventos(sid), ["programacion.alta"])
        status, cuerpo = self.admin.call("POST", "/api/v3/schedules", {
            "id": sid, "version": 1, "scope": "series", "due": cuando, "cadence": "monthly"})
        self.assertEqual(status, 200, cuerpo)
        status, cuerpo = self.admin.call("POST", "/api/v3/schedule-pause", {"id": sid, "version": 2})
        self.assertEqual(status, 200, cuerpo)
        self.assertEqual(self.eventos(sid), ["programacion.alta", "programacion.cambio", "programacion.pausa"])

    def test_agenda_espera_la_evaluacion_anterior_sin_bloquear_otras(self):
        future = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(timespec="seconds")
        past = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat(timespec="seconds")
        payload = {"due": future, "cadence": "daily", "input_id": "demo", "checks": ["sbom"],
                   "source_policy": "snapshot", "control_policy": "current"}
        occupied = schedules.save(payload, "admin")
        free = schedules.save(payload, "admin")
        previous = data.create("demo", "normal")
        with data.connect() as con:
            con.execute("UPDATE schedules SET last_run=? WHERE id=?", (previous, occupied))
            con.execute("UPDATE schedules SET due=?,anchor=? WHERE id IN (?,?)", (past, past, occupied, free))

        schedules.tick()
        items = {row["id"]: row for row in schedules.listing("admin")}
        self.assertEqual(items[occupied]["last_run"], previous)
        self.assertEqual(items[occupied]["version"], 1)
        self.assertEqual(items[occupied]["note"], "Esperando que termine la última ejecución.")
        self.assertEqual(data.state(items[free]["last_run"]), "queued")

        data.set_state(previous, "cancelled")
        schedules.tick()
        items = {row["id"]: row for row in schedules.listing("admin")}
        self.assertNotEqual(items[occupied]["last_run"], previous)
        self.assertEqual(data.state(items[occupied]["last_run"]), "queued")
        self.assertGreater(items[occupied]["due"], data.now())
        self.assertEqual(items[occupied]["note"], "")
        self.assertEqual(items[occupied]["version"], 2)


if __name__ == "__main__":
    unittest.main()
