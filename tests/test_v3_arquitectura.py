"""Pantalla Arquitectura: diagramas por evaluación, grafo de dependencias y reconciliación con vista previa."""
import io
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from omega import architecture, auth, catalog, data
from omega.web import arquitectura_vista, report
from omega.web.informe import analisis
from omega.web.informe.modelo import Hallazgo
from tests.test_arquitectura import fs_result


def sbom():
    return {"metadata": {"component": {"bom-ref": "app"}},
            "components": [{"bom-ref": r, "name": n, "version": v} for r, n, v in
                           (("a", "express", "4.17.1"), ("b", "qs", "6.5.0"), ("c", "lodash", "4.17.20"),
                            ("d", "body-parser", "1.19.0"))],
            "dependencies": [{"ref": "app", "dependsOn": ["a", "c"]}, {"ref": "a", "dependsOn": ["b", "d"]},
                             {"ref": "d", "dependsOn": ["b"]}]}


def sca(paquete, prioridad):
    return Hallazgo("sca", "CVE-1", "vulnerable", "alta", ("trivy",), "package.json", 0, paquete, "1", "2", "CVE-1", prioridad)


class GrafoDependencias(unittest.TestCase):
    def test_directas_y_lo_que_arrastran(self):
        d = analisis.vista_dependencias([sca("qs", "P1"), sca("lodash", "P3")], sbom())
        self.assertEqual([n["nombre"] for n in d["directas"]], ["express", "lodash"])
        express = d["directas"][0]
        self.assertEqual((express["prioridad"], express["arrastra"]), ("", "P1"))
        self.assertEqual(express["hijos"][0]["nombre"], "qs")
        self.assertEqual((d["total"], d["vulnerables"]), (4, 2))

    def test_ciclos_y_limite(self):
        ciclo = sbom()
        ciclo["dependencies"].append({"ref": "b", "dependsOn": ["a"]})
        d = analisis.vista_dependencias([], ciclo)
        self.assertLessEqual(d["mostrados"], analisis.LIMITE_NODOS_GRAFO)
        with patch.object(analisis, "LIMITE_NODOS_GRAFO", 2):
            self.assertTrue(analisis.vista_dependencias([], sbom())["recortado"])

    def test_sin_sbom(self):
        self.assertTrue(analisis.vista_dependencias([], None)["sin_sbom"])


class Diagramas(unittest.TestCase):
    def item(self):
        f = dict(engine="trivy", rule="CVE-1", message="qs vulnerable", capability="SCA", severity="alta",
                 priority="P1", path="package.json", line=0, package="qs", installed="6.5.0", fixed="6.7.0", cve="CVE-1")
        return dict(findings=[f], source_inventory={"endpoints": []}, tools=[], engines=["cdxgen", "trivy"],
                    source_name="pagos", context={}, id="ev-demo", status="completa", limitations=[], created="2026")

    def render(self, fn):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("package.json", "{}")
        with patch.object(report.data, "open_input", side_effect=lambda _eid: zipfile.ZipFile(io.BytesIO(buf.getvalue()))), \
                patch.object(report.data, "artifact_bytes", return_value=json.dumps(sbom()).encode()):
            return fn(self.item()).decode() if fn is report.render else fn(self.item())

    def test_web_e_informe_conservan_las_cuatro_vistas_sin_duplicar_el_inventario(self):
        _dast = patch("omega.validaciones_dinamicas.listar", return_value={"resultados": [], "resumen": {}})
        _dast.start()
        self.addCleanup(_dast.stop)
        fragmento = self.render(report.diagramas)
        informe = self.render(report.render)
        esperadas = ["dg-arquitectura", "dg-datos", "dg-dependencias", "dg-endpoints"]
        for nombre, html in (("web", fragmento), ("informe portátil", informe)):
            with self.subTest(superficie=nombre):
                ids = re.findall(r'<div class="sub-seccion" id="([^"]+)"', html)
                self.assertEqual(ids, esperadas)
                self.assertTrue("express" in html, f"{nombre}: falta la dependencia directa del fixture")
        self.assertFalse("<script" in fragmento or "<html" in fragmento, "La web recibe solo el fragmento")
        diagramas = re.search(r'<details[^>]*id="diagramas"', informe)
        inventario = re.search(r'<section[^>]*id="hallazgos"', informe)
        self.assertIsNotNone(diagramas, "El HTML debe conservar los diagramas como anexo")
        self.assertIsNotNone(inventario, "El HTML debe conservar un solo inventario")
        anexo = informe[diagramas.start():inventario.start()]
        self.assertFalse('class="hz-cuerpo"' in anexo.split('id="dg-datos"', 1)[0],
                         "La arquitectura del export no debe renderizar tarjetas de hallazgo de nuevo")
        self.assertTrue('href="#hallazgos"' in anexo, "La arquitectura compacta debe enlazar al inventario")
        hallazgos = informe[inventario.start():]
        self.assertEqual(hallazgos.count('class="fila-hz"'), 1)
        self.assertTrue("6.5.0" in hallazgos and "6.7.0" in hallazgos,
                        "El inventario debe conservar las versiones observada y corregida")

    def test_estilos_acotados_al_contenedor(self):
        reglas = [r for r in report.DIAGRAMAS_CSS.split("\n") if r and not r.startswith("@media")]
        self.assertTrue(all(r.startswith((report.AMBITO, report.OSCURO)) for r in reglas))
        self.assertNotIn("@page", report.DIAGRAMAS_CSS)


class PantallaArquitectura(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.saved = (data.ROOT, auth.BOOTSTRAP_FILE)
        data.ROOT = Path(self.temp.name) / "datos"
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "x"
        data.initialize(); auth.initialize()
        inst = catalog.add("institution", "Inst"); prod = catalog.add("product", "Prod", inst["id"])
        comp = catalog.add("component", "Comp", prod["id"])
        self.repo = catalog.add("repository", "repo", comp["id"])["id"]

    def tearDown(self):
        data.ROOT, auth.BOOTSTRAP_FILE = self.saved
        self.temp.cleanup()

    def evaluation(self, state="succeeded"):
        eid = data.create("demo", "normal", repository_id=self.repo)
        data.store_result(eid, "trivy-fs", fs_result())
        data.set_state(eid, state, "")
        return eid

    def test_vista_elige_la_ultima_con_evidencia(self):
        vieja = self.evaluation()
        nueva = self.evaluation()
        sin_evidencia = data.create("demo", "normal", repository_id=self.repo)
        data.set_state(sin_evidencia, "failed", "")
        v = arquitectura_vista.vista(self.repo)
        self.assertEqual(v["repositorio"]["repository"], "repo")
        self.assertEqual({x["id"] for x in v["evaluaciones"]}, {vieja, nueva})
        self.assertIn(v["evaluacion"]["id"], {vieja, nueva})
        self.assertGreaterEqual(v["cambios_detectados"]["agregados"], 4)
        self.assertEqual(arquitectura_vista.vista(self.repo, vieja)["evaluacion"]["id"], vieja)
        with self.assertRaises(ValueError):
            arquitectura_vista.vista(self.repo, sin_evidencia)
        self.assertIsNone(arquitectura_vista.vista("cat-" + "0" * 20))

    def test_vista_previa_no_guarda(self):
        eid = self.evaluation()
        previa = architecture.preview(self.repo, eid)
        self.assertGreaterEqual(previa["agregados"], 4)
        self.assertIn("Contenedor de la aplicación", previa["nombres"]["agregados"])
        self.assertEqual(architecture.get(self.repo)["revision"], 0)
        hecho = architecture.reconcile(self.repo, eid, "ana.lista", expected_revision=0)
        self.assertEqual((hecho["revision"], hecho["agregados"]), (1, previa["agregados"]))
        self.assertEqual(architecture.preview(self.repo, eid)["agregados"], 0)

    def test_reconciliar_despues_de_otro_cambio_falla(self):
        eid = self.evaluation()
        architecture.save(self.repo, 0, {"nodes": [{"id": "n-" + "a" * 16, "name": "Usuarios", "kind": "external",
                                                   "x": 60, "y": 500}], "edges": []})
        with self.assertRaises(architecture.RevisionConflict):
            architecture.reconcile(self.repo, eid, "ana.lista", expected_revision=0)
        self.assertEqual(architecture.get(self.repo)["revision"], 1)


if __name__ == "__main__":
    unittest.main()
