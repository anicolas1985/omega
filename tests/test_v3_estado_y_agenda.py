import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from omega import catalog, data, defectdojo
from omega.web import dashboard, findings_search, schedules
from tests.test_priorizacion import trivy


class Calendario(unittest.TestCase):
    def test_mensual_conserva_el_dia_argentino_tras_febrero(self):
        enero = datetime(2027, 1, 31, 23, 30, tzinfo=schedules.LOCAL)
        febrero = schedules.next_due("monthly", enero, enero, 31)
        marzo = schedules.next_due("monthly", febrero, febrero, 31)
        self.assertEqual(febrero.astimezone(schedules.LOCAL), enero.replace(month=2, day=28))
        self.assertEqual(marzo.astimezone(schedules.LOCAL), enero.replace(month=3))

    def test_catorce_dias_conserva_el_dia_semanal(self):
        inicio = datetime(2027, 1, 7, 12, tzinfo=schedules.LOCAL)
        proxima = schedules.next_due("biweekly", inicio, inicio.replace(day=29), 7)
        self.assertEqual(proxima, inicio.replace(month=2, day=4))


class EstadoActual(unittest.TestCase):
    def test_origen_distingue_controles_de_un_mismo_motor(self):
        cases = [("checkov", "IaC", "github_actions", "checkov-github-actions"),
                 ("checkov", "IaC", None, "checkov"),
                 ("semgrep", "Datos sensibles", None, "data-rules"),
                 ("trivy-fs", "Secretos", None, "secrets"),
                 ("trivy-fs", "IaC", None, "iac")]
        for engine, capability, framework, expected in cases:
            with self.subTest(engine=engine, framework=framework, capability=capability):
                finding = dict(engine=engine, capability=capability, framework=framework)
                self.assertEqual(findings_search.origin_control(finding), expected)

    def test_reemplazo_por_fuente_y_rama_con_evidencia(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            from omega import catalog
            inst = catalog.add("institution", "Inst")
            prod = catalog.add("product", "Home Banking", inst["id"])
            comp = catalog.add("component", "API", prod["id"])
            repo = catalog.add("repository", "api", comp["id"])
            for branch, severity in (("main", "CRITICAL"), ("dev", "HIGH"), ("main", "HIGH")):
                eid = data.create("demo", "normal", repository_id=repo["id"], source_name="api", branch=branch)
                data.store_result(eid, "trivy", trivy(("RULE-test", "demo", severity, "2")))
                data.set_state(eid, "succeeded")
            data.create("demo", "normal", repository_id=repo["id"], source_name="api", branch="main")
            panel = dashboard.dashboard({})
            self.assertEqual((panel["repos"], panel["with_evidence"], panel["counts"]["alta"]), (1, 2, 2))
            self.assertEqual(findings_search.search({"current":["1"], "severity":["alta"]})["total"], 2)
            self.assertEqual(findings_search.search({"current":["1"], "severity":["critica"]})["total"], 0)

    def test_envio_supervisado_solo_para_ejecuciones_marcadas(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            defectdojo.initialize()
            inst = catalog.add("institution", "Inst")
            comp = catalog.add("component", "Comp", catalog.add("product", "Prod", inst["id"])["id"])
            repo = catalog.add("repository", "repo", comp["id"])["id"]
            marked, other = [data.create("demo", "normal", repository_id=repo, branch="main") for _ in range(2)]
            for eid in (marked, other):
                data.set_state(eid, "succeeded")
            with data.connect() as con:
                con.execute("INSERT INTO defectdojo_scheduled VALUES(?,?)", (marked,"serie"))
            for mode, expected in (("desactivado", set()), ("supervisado", {marked}),
                                   ("automatico", {marked,other})):
                with patch.object(defectdojo, "config", return_value={"mode":mode, "listo":True}):
                    self.assertEqual(set(defectdojo.auto_pending()), expected)
