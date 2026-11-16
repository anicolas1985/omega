"""1.4.0: la CBOM en pantalla, y la descarga de la CBOM solo cuando se pidió."""
import importlib
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from escaner import cripto


class Cripto(unittest.TestCase):
    def test_clasifica_claves_y_algoritmos(self):
        cbom = {"components": [
            {"name": "id_rsa", "cryptoProperties": {"assetType": "certificate"},
             "properties": [{"name": "SrcFile", "value": "/datos/trabajo/omega-x/repo/deploy/id_rsa"}]},
            {"name": "id_rsa.pub", "cryptoProperties": {"assetType": "certificate"}},
            {"name": "MD5", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
             "evidence": {"occurrences": [{"location": "src/A.java", "line": 7}]}},
            {"name": "SHA-256", "cryptoProperties": {"assetType": "algorithm"}},
            "basura"]}
        r = cripto.resumir(cbom)
        self.assertEqual((r["total"], r["privadas"], r["debiles"]), (4, 1, 1))
        activos = {a["nombre"]: a for g in r["grupos"] for a in g["activos"]}
        self.assertEqual((activos["id_rsa"]["riesgo"], activos["id_rsa"]["archivo"]), ("critico", "deploy/id_rsa"))
        self.assertEqual(activos["id_rsa.pub"]["riesgo"], "")
        self.assertEqual(activos["MD5"]["lugares"], [{"archivo": "src/A.java", "linea": 7}])
        self.assertEqual(activos["SHA-256"]["riesgo"], "")
        self.assertEqual(cripto.resumir(None)["total"], 0)


class PaginaCripto(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.raiz, True)
        for c in ("config", "historial", "repos"):
            (self.raiz / c).mkdir()
        self.escaneos = {}
        for nombre, grupos, cbom in (
                ("20261116-100000_aaaaaaa", ["cbom", "sca"],
                 {"components": [{"name": "private.pem", "cryptoProperties": {"assetType": "certificate"}}]}),
                ("20261116-110000_bbbbbbb", ["sca"], {"components": []}),
                ("20261116-120000_ccccccc", ["cbom"], {"components": []}),
                ("20261101-090000_ddddddd", None, None)):
            carpeta = self.raiz / "informes" / "pagos" / nombre
            carpeta.mkdir(parents=True)
            (carpeta / "hallazgos.json").write_text('{"hallazgos": []}')
            meta = {"repo": "pagos", "commit": "abc"}
            if grupos is not None:
                meta["grupos"] = grupos
            (carpeta / "metadata.json").write_text(json.dumps(meta))
            if cbom is not None:
                (carpeta / "cbom.cdx.json").write_text(json.dumps(cbom))
            self.escaneos[nombre[-7:]] = f"pagos/{nombre}"
        entorno = {"OMEGA_WEB_CONFIG": str(self.raiz / "config"), "OMEGA_WEB_HISTORIAL": str(self.raiz / "historial"),
                   "OMEGA_WEB_INFORMES": str(self.raiz / "informes"), "OMEGA_WEB_REPOS": str(self.raiz / "repos")}
        with mock.patch.dict(os.environ, entorno):
            from escaner import web
            self.web = importlib.reload(web)
        self.addCleanup(lambda: importlib.reload(self.web))

    def test_criptografia_segun_el_caso(self):
        con = self.web.vista_cripto(self.escaneos["aaaaaaa"])
        self.assertNotIn("<script", con)
        self.assertIsNone(re.search(r'\sstyle="', con))
        self.assertIn("Claves privadas en el repo", con)
        self.assertIn("private.pem", con)
        self.assertIn("no se pidió la CBOM", self.web.vista_cripto(self.escaneos["bbbbbbb"]))
        self.assertIn("salió vacía", self.web.vista_cripto(self.escaneos["ccccccc"]))
        self.assertIn("no se pidió la CBOM", self.web.vista_cripto(self.escaneos["ddddddd"]), "escaneo viejo sin CBOM")

    def test_descarga_de_cbom_solo_si_se_pidio(self):
        self.assertNotIn("cbom.cdx.json", self.web.descargas(self.web.resumen_informe(self.escaneos["bbbbbbb"])))
        self.assertIn("cbom.cdx.json", self.web.descargas(self.web.resumen_informe(self.escaneos["aaaaaaa"])))


if __name__ == "__main__":
    unittest.main()
