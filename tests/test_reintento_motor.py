"""El reintento de un motor mantiene fuente, controles y resultados del original."""
from concurrent.futures import ThreadPoolExecutor
from test_errores_api import CoreEnProceso
from test_identidad_informes import Client
from omega import data, defectdojo
from omega.web import schedules


class ReintentoMotor(CoreEnProceso):
    def setUp(self):
        schedules.initialize()
        defectdojo.initialize()
        eid = data.create("demo", "alta", checks=["checkov-dockerfile", "sast", "sbom"])
        data.store_result(eid, "cdxgen", b'{"bomFormat":"CycloneDX","components":[]}')
        data.set_state(eid, "partial", "Faltan dos resultados")
        self.ev = data.get(eid)

    def test_doble_click_no_duplica_y_los_motores_son_independientes(self):
        with ThreadPoolExecutor(3) as pool:
            ids = list(pool.map(lambda _: data.retry_missing(self.ev, "checkov"), range(3)))
        self.assertEqual(len(set(ids)), 1)
        child = data.get(ids[0])
        self.assertEqual(child["motors"], ["checkov"])
        self.assertEqual(child["checks"], ["checkov-dockerfile"])
        self.assertEqual(child["priority"], "alta")
        self.assertEqual(data.get(data.retry_missing(self.ev, "semgrep"))["checks"], ["sast"])
        self.assertEqual(data.get(self.ev["id"])["state"], "partial")
        data.delete_evaluation(self.ev["id"], "admin")
        with data.connect() as con:
            self.assertIsNone(con.execute("SELECT child_id FROM run_retries WHERE parent_id LIKE ?",
                                         (self.ev["id"] + "%",)).fetchone())

    def test_rechaza_resultado_existente_motor_ajeno_y_datos_invalidos(self):
        for motor in ("cdxgen", "dast", "", ["checkov"], 2):
            with self.subTest(motor=motor), self.assertRaises(ValueError):
                data.retry_missing(self.ev, motor)
        with self.assertRaises(ValueError):
            data.retry_missing(dict(self.ev, state="running"), "checkov")

    def test_motor_unico_compartido_con_reintento_colectivo(self):
        ev = dict(self.ev, artifacts=self.ev["artifacts"] + [{"motor": "semgrep"}])
        self.assertEqual(data.retry_missing(ev), data.retry_missing(ev, "checkov"))

    def test_api_requiere_sesion_y_respeta_la_seleccion(self):
        path = "/api/v3/repeat"
        payload = {"id": self.ev["id"], "policy": "missing", "motor": "semgrep"}
        self.assertEqual(Client(self.admin.base).call("POST", path, payload)[0], 401)
        self.assertEqual(self.admin.call("POST", path, dict(payload, policy="snapshot"))[0], 400)
        status, body = self.admin.call("POST", path, payload)
        self.assertEqual(status, 200)
        child = self.admin.call("GET", "/api/evaluations/" + body["id"])[1]
        self.assertEqual(child["motors"], ["semgrep"])
        self.assertEqual(child["requested_by"], "admin")
        self.assertEqual(data.get(self.ev["id"])["artifacts"], self.ev["artifacts"])
