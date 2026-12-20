"""Runner del motor DAST: plan desde el SARIF y el código, sin arrancar nada cuando no hay hallazgos."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "motores" / "dast"))
sys.path.insert(0, str(RAIZ / "motores" / "adicionales"))  # openapi.py, que la imagen DAST copia junto a correr.py
sys.path.insert(0, str(RAIZ / "ops" / "dast"))
import correr  # noqa: E402


def sarif(*resultados):
    return {"version": "2.1.0", "runs": [{"results": list(resultados)}]}


def resultado(regla, uri, linea):
    return {"ruleId": regla, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": uri}, "region": {"startLine": linea}}}]}


class Hallazgos(unittest.TestCase):
    def test_normaliza_la_ruta_del_repositorio(self):
        raiz = Path("/repo")
        doc = sarif(resultado("omega-angular-innerhtml-directo", "/repo/src/eco.js", 3),
                    resultado("otra", "src/x.py", 1))
        hs = correr.hallazgos_desde_sarif(doc, raiz)
        self.assertEqual([h["path"] for h in hs], ["src/eco.js", "src/x.py"])
        self.assertEqual(hs[0]["line"], 3)


class Plan(unittest.TestCase):
    def test_arma_el_plan_desde_el_codigo_y_el_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "src").mkdir()
            (raiz / "package.json").write_text("{}", encoding="utf-8")
            (raiz / "src" / "eco.js").write_text(
                "const express = require('express');\n"
                "app.use(express.urlencoded({extended: true}));\n"
                "app.post('/buscar', (req, res) => res.send(req.body.nombre));\n", encoding="utf-8")
            doc = sarif(resultado("omega-angular-innerhtml-directo", "src/eco.js", 3))
            plan, stack = correr.plan_desde_repo(raiz, doc)
            self.assertEqual(stack, "node")
            self.assertEqual(plan["hallazgos"][0]["metodo"], "POST")
            self.assertEqual(plan["hallazgos"][0]["ruta"], "/buscar")

    def test_sin_sarif_no_hay_hallazgos(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan, _ = correr.plan_desde_repo(Path(tmp), None)
            self.assertEqual(plan, {"hallazgos": [], "sin_plan": []})


class SinHallazgos(unittest.TestCase):
    def test_sin_hallazgos_no_arranca_la_app_y_documenta_el_motivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp) / "repo"
            raiz.mkdir()
            (raiz / "README.md").write_text("nada", encoding="utf-8")
            salida = Path(tmp) / "dast.json"
            entorno = {"DAST_REPO": str(raiz), "DAST_SALIDA": str(salida), "DAST_PLAN_TMP": str(Path(tmp) / "p.json")}
            with patch.dict(os.environ, entorno), patch.object(correr, "REPO", raiz), \
                 patch.object(correr, "arrancar") as arrancar, patch.object(correr, "SALIDA", salida), \
                 patch.object(correr, "PLAN", Path(tmp) / "p.json"):
                codigo = correr.correr()
            arrancar.assert_not_called()
            self.assertEqual(codigo, 0)
            doc = json.loads(salida.read_text(encoding="utf-8"))
            self.assertEqual(doc["version"], 1)
            self.assertEqual(doc["resultados"], [])


if __name__ == "__main__":
    unittest.main()
