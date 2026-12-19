"""Plazo de remediación por hallazgo: corre desde la primera detección, vence, se resuelve y se informa."""
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from omega import auth, catalog, data, inteligencia, plazos, reporting


def hallazgo(fid, priority="P2", engine="trivy"):
    return {"id": fid, "priority": priority, "severity": "alta", "engine": engine, "rule": fid}


def doc(eid, created, findings, engines=("trivy",)):
    return {"id": eid, "created": created, "findings": findings, "engines": list(engines)}


class Recorrido(unittest.TestCase):
    def test_desde_la_primera_deteccion_hasta_que_deja_de_aparecer(self):
        fotos, abiertos, resueltos = plazos.recorrer([
            doc("b", "2026-11-10T00:00:00+00:00", [hallazgo("x"), hallazgo("y")]),
            doc("a", "2026-11-01T00:00:00+00:00", [hallazgo("x")]),
            doc("c", "2026-11-21T00:00:00+00:00", [hallazgo("y")]),
        ])
        self.assertEqual(fotos["b"], {"x": "2026-11-01T00:00:00+00:00", "y": "2026-11-10T00:00:00+00:00"})
        self.assertEqual(list(abiertos), ["y"])
        self.assertEqual([(r["id"], r["dias"]) for r in resueltos], [("x", 20.0)])

    def test_motor_que_no_corrio_no_resuelve_y_si_reaparece_reinicia(self):
        fotos, _, resueltos = plazos.recorrer([
            doc("a", "2026-11-01T00:00:00+00:00", [hallazgo("x")]),
            doc("b", "2026-11-02T00:00:00+00:00", [], engines=("semgrep",)),
            doc("c", "2026-11-03T00:00:00+00:00", []),
            doc("d", "2026-11-04T00:00:00+00:00", [hallazgo("x")]),
        ])
        self.assertEqual(resueltos[0]["resuelto"], "2026-11-03T00:00:00+00:00")
        self.assertEqual(fotos["d"]["x"], "2026-11-04T00:00:00+00:00")

    def test_estados(self):
        ahora = datetime(2026, 12, 1, tzinfo=timezone.utc)
        f = {"priority": "P2", "detectado": "2026-11-01T00:00:00+00:00"}
        self.assertEqual(plazos.estado(f, ahora), "vencido")  # 30 días cumplidos
        self.assertEqual(plazos.estado({**f, "detectado": "2026-11-05T00:00:00+00:00"}, ahora), "por_vencer")
        self.assertEqual(plazos.estado({**f, "detectado": "2026-11-25T00:00:00+00:00"}, ahora), "en_plazo")
        self.assertEqual(plazos.estado({**f, "excepcion": {"id": 1}}, ahora), "exceptuado")
        self.assertEqual(plazos.estado({**f, "resuelto": "2026-11-20T00:00:00+00:00"}, ahora), "resuelto")
        self.assertIsNone(plazos.estado({"priority": "pendiente_contexto", "detectado": f["detectado"]}, ahora))


def trivy(*cves):
    return json.dumps({"SchemaVersion": 2, "Results": [{"Target": "package-lock.json", "Vulnerabilities": [
        {"VulnerabilityID": cve, "PkgName": "p" + cve[-1], "InstalledVersion": "1.0", "FixedVersion": "2.0",
         "Severity": "HIGH", "Title": "t"} for cve in cves]}]}).encode()


class EnLosInformes(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()
        inteligencia.initialize()
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "sin-alta"
        auth.initialize()
        inst = catalog.add("institution", "Inst")["id"]
        comp = catalog.add("component", "Comp", catalog.add("product", "Prod", inst)["id"])["id"]
        self.repo = catalog.add("repository", "repo", comp)["id"]

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def evaluacion(self, created, *cves):
        eid = data.create("demo", "normal", repository_id=self.repo)
        data.store_result(eid, "trivy", trivy(*cves))
        data.set_state(eid, "succeeded", "")
        with data.connect() as con:
            con.execute("UPDATE evaluations SET created=? WHERE id=?", (created, eid))
        return eid

    def test_plazo_desde_la_primera_evaluacion_y_resuelto_en_la_siguiente(self):
        vieja = self.evaluacion("2020-01-01T00:00:00+00:00", "CVE-2023-0001", "CVE-2023-0002")
        nueva = self.evaluacion("2020-01-10T00:00:00+00:00", "CVE-2023-0001", "CVE-2023-0003")
        r = reporting.analyze(nueva)
        by = {f["cve"]: f for f in r["findings"]}
        self.assertEqual(by["CVE-2023-0001"]["detectado"], "2020-01-01T00:00:00+00:00")
        self.assertEqual(by["CVE-2023-0001"]["vence"], "2020-01-31T00:00:00+00:00")
        self.assertEqual(by["CVE-2023-0001"]["plazo_estado"], "vencido")
        self.assertEqual(r["plazos"]["vencido"], 2)
        anterior = {f["cve"]: f for f in reporting.analyze(vieja)["findings"]}
        self.assertEqual(anterior["CVE-2023-0002"]["plazo_estado"], "resuelto")
        self.assertEqual(anterior["CVE-2023-0002"]["resuelto"], "2020-01-10T00:00:00+00:00")

        plan = reporting.report(nueva, "remediacion")
        self.assertEqual({a["due_state"] for a in plan["actions"]}, {"vencido"})
        self.assertIn("Vence el 30/01/2020 · Vencido", reporting.as_html(plan).decode())
        ejecutivo = reporting.report(nueva, "ejecutivo")
        self.assertEqual(ejecutivo["summary"]["plazos"]["vencido"], 2)
        self.assertIn("Plazos de remediación:</strong> Vencido: 2", reporting.as_html(ejecutivo).decode())

    def test_cada_rama_tiene_su_historia(self):
        self.evaluacion("2020-01-01T00:00:00+00:00", "CVE-2023-0001")
        otra = data.create("demo", "normal", repository_id=self.repo, branch="feature")
        data.store_result(otra, "trivy", trivy("CVE-2023-0002"))
        data.set_state(otra, "succeeded", "")
        with data.connect() as con:
            con.execute("UPDATE evaluations SET created='2020-01-05T00:00:00+00:00' WHERE id=?", (otra,))
        principal = self.evaluacion("2020-01-10T00:00:00+00:00", "CVE-2023-0001")
        self.assertEqual(reporting.analyze(principal)["findings"][0]["detectado"], "2020-01-01T00:00:00+00:00")

    def test_panel_y_ejecutivo_con_metricas(self):
        from omega.web.dashboard import dashboard
        self.evaluacion("2020-01-01T00:00:00+00:00", "CVE-2023-0001", "CVE-2023-0002")
        nueva = self.evaluacion("2020-01-11T00:00:00+00:00", "CVE-2023-0001")
        d = dashboard({})
        self.assertEqual((d["remediacion"]["resueltos"], d["remediacion"]["mediana_dias_resolucion"]), (1, 10.0))
        self.assertEqual(d["series"][-1]["abiertos"], 1)
        ejecutivo = reporting.report(nueva, "ejecutivo")
        self.assertEqual(ejecutivo["summary"]["metricas"]["abiertos"], 1)
        html = reporting.as_html(ejecutivo).decode()
        self.assertIn("Tiempo mediano de resolución: 10,0 días, sobre 1 hallazgos resueltos (P2 10,0 días)", html)
        self.assertIn("Métricas de remediación", html)

    def test_la_busqueda_de_una_evaluacion_trae_el_plazo(self):
        from omega.web.findings_search import search
        eid = self.evaluacion("2020-01-01T00:00:00+00:00", "CVE-2023-0001")
        item = search({"run": [eid]})["items"][0]
        self.assertEqual((item["plazo_estado"], item["due_days"]), ("vencido", 30))


if __name__ == "__main__":
    unittest.main()


class Metricas(unittest.TestCase):
    def test_resolucion_abiertos_plazos_y_tendencia(self):
        a, b, c = (datetime(2026, 11, d, tzinfo=timezone.utc) for d in (1, 11, 21))
        historia = [doc("a", a.isoformat(), [hallazgo("x"), hallazgo("y", "P3")]),
                    doc("b", b.isoformat(), [hallazgo("y", "P3")]),
                    doc("c", c.isoformat(), [hallazgo("z", "P1")])]
        otra = [doc("o", a.isoformat(), [hallazgo("w")])]
        m = plazos.metricas([historia, otra], [a, b, c], ahora=datetime(2026, 12, 1, tzinfo=timezone.utc))
        self.assertEqual(m["resueltos"], 2)
        self.assertEqual(m["mediana_dias_resolucion"], 15.0)
        self.assertEqual(m["resolucion_por_prioridad"], {"P2": {"resueltos": 1, "mediana_dias": 10.0},
                                                         "P3": {"resueltos": 1, "mediana_dias": 20.0}})
        self.assertEqual(m["abiertos"], 2)
        self.assertEqual(m["plazos"]["vencido"], 2)  # z (P1, 10 días) y w (P2, 30 días)
        self.assertEqual([t["abiertos"] for t in m["tendencia"]], [3, 2, 2])
