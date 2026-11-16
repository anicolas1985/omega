"""1.4.0: buenas prácticas del repo, con Scorecard en modo local y la lista de higiene de Omega."""
import importlib
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from escaner import practicas
from escaner.carriles import CONTROLES_SCORECARD, Contexto, planificar
from escaner.deteccion import Deteccion, detectar_repo

SCORECARD = {"score": 4.5, "checks": [
    {"name": "Dangerous-Workflow", "score": 0, "reason": "dangerous workflow patterns detected",
     "details": ["Warn: script injection with untrusted input ' github.event.pull_request.title ': .github/workflows/x.yml:189"]},
    {"name": "Security-Policy", "score": 10, "reason": "security policy file detected", "details": ["Info: SECURITY.md:1"]},
    {"name": "Pinned-Dependencies", "score": 6, "reason": "x", "details": ["Warn: third-party GitHubAction not pinned by hash: a.yml:3"]},
    {"name": "Packaging", "score": -1, "reason": "packaging workflow not detected", "details": None},
    {"name": "License", "score": 0, "reason": "license file not detected", "details": None},
    {"name": "Inventado", "score": 0, "reason": "?", "details": None}]}


def escribir(raiz: Path, archivos: dict) -> None:
    for ruta, texto in archivos.items():
        (raiz / ruta).parent.mkdir(parents=True, exist_ok=True)
        (raiz / ruta).write_text(texto)


class Scorecard(unittest.TestCase):
    def test_carril_local_sin_controles_que_engañan(self):
        ctx = Contexto(repo=Path("/r"), salidas=Path("/s"), reglas_datos=Path("/d"), timeout=60, actualizar_bases=False,
                       grupos=frozenset({"practicas"}))
        carriles, _ = planificar(ctx, Deteccion((), (), (), (), False, 0, False))
        sc = next(c for c in carriles if c.nombre == "scorecard")
        self.assertIn("--local", sc.argv)
        controles = sc.argv[sc.argv.index("--checks") + 1].split(",")
        self.assertNotIn("Fuzzing", controles, "consulta a internet y hace fallar todo")
        self.assertNotIn("Vulnerabilities", controles, "sin red dice 0 sin haber consultado")
        self.assertEqual(tuple(controles), CONTROLES_SCORECARD)
        sin, no_corren = planificar(Contexto(**{**ctx.__dict__, "grupos": frozenset({"sca"})}), Deteccion((), (), (), (), False, 0, False))
        self.assertNotIn("scorecard", [c.nombre for c in sin])

    def test_lectura_de_resultados(self):
        controles = {c["id"]: c for c in practicas.controles_scorecard(SCORECARD)}
        self.assertNotIn("Inventado", controles)
        self.assertEqual([c["estado"] for c in (controles["Dangerous-Workflow"], controles["Security-Policy"],
                                                 controles["Pinned-Dependencies"], controles["Packaging"])],
                         ["mal", "ok", "aviso", "na"])
        problema = controles["Dangerous-Workflow"]["problemas"][0]
        self.assertEqual((problema["archivo"], problema["linea"]), (".github/workflows/x.yml", 189))
        self.assertIn("pull_request.title", problema["texto"])
        resumen = practicas.resumir(SCORECARD, [])
        self.assertEqual((resumen["cumple"], resumen["evaluados"]), (1, 3), "License y Packaging son informativos")


class Higiene(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.raiz, True)

    def revisar(self, archivos: dict) -> dict:
        escribir(self.raiz, archivos)
        det, rutas = detectar_repo(self.raiz)
        return {c["id"]: c for c in practicas.higiene(self.raiz, rutas, det)}

    def test_lockfiles(self):
        r = self.revisar({"web/package.json": "{}", "api/Pipfile": "[packages]\n", "lib/go.mod": "module x\nrequire a v1\n",
                          "herramienta/go.mod": "module y\n\ngo 1.22\n", "ok/Gemfile": "", "ok/Gemfile.lock": "",
                          "app.py": "print(1)\n"})
        lock = r["lockfiles"]
        self.assertEqual(lock["estado"], "mal")
        texto = " ".join(lock["evidencia"])
        self.assertIn("web/package.json sin package-lock.json", texto)
        self.assertIn("api/Pipfile sin Pipfile.lock", texto)
        self.assertIn("lib/go.mod sin go.sum", texto)
        self.assertNotIn("herramienta", texto, "un go.mod sin require no necesita go.sum")
        self.assertNotIn("Gemfile", texto)

    def test_versiones(self):
        r = self.revisar({"requirements.txt": "django==4.2.1\nrequests>=2\nflask\n# comentario\n-r otro.txt\npkg[extra]==1.0\n",
                          "pom.xml": "<project><version>1.0-SNAPSHOT</version><dependencies>"
                                     "<dependency><artifactId>log4j-core</artifactId><version>[2.0,)</version></dependency>"
                                     "<dependency><artifactId>fija</artifactId><version>1.2.3</version></dependency>"
                                     "</dependencies></project>"})
        evidencia = " ".join(r["versiones"]["evidencia"])
        self.assertEqual(r["versiones"]["estado"], "aviso")
        self.assertIn("requests, flask", evidencia)
        self.assertNotIn("django", evidencia)
        self.assertIn("log4j-core [2.0,)", evidencia)
        self.assertNotIn("SNAPSHOT", evidencia, "la versión del propio proyecto no es una dependencia")

    def test_env_y_archivos_basicos(self):
        r = self.revisar({".env": "CLAVE=x", "config/.env.example": "CLAVE=", "src/a.js": "x", "README.md": "#"})
        self.assertEqual(r["env"]["evidencia"], [".env"])
        self.assertEqual((r["gitignore"]["estado"], r["codeowners"]["estado"], r["readme"]["estado"]), ("aviso", "aviso", "ok"))


class PaginaPracticas(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.raiz, True)
        for c in ("config", "historial", "repos"):
            (self.raiz / c).mkdir()
        self.escaneos = {}
        for nombre, grupos, archivos in (
                ("20261116-100000_aaaaaaa", ["practicas", "sca"], {"scorecard.json": SCORECARD, "extra/higiene.json": []}),
                ("20261116-110000_bbbbbbb", ["sca"], {}),
                ("20261101-090000_ddddddd", None, {})):
            carpeta = self.raiz / "informes" / "pagos" / nombre
            (carpeta / "extra").mkdir(parents=True)
            (carpeta / "hallazgos.json").write_text('{"hallazgos": []}')
            meta = {"repo": "pagos", "commit": "abc"}
            if grupos is not None:
                meta["grupos"] = grupos
            (carpeta / "metadata.json").write_text(json.dumps(meta))
            for ruta, datos in archivos.items():
                (carpeta / ruta).write_text(json.dumps(datos))
            self.escaneos[nombre[-7:]] = f"pagos/{nombre}"
        entorno = {"OMEGA_WEB_CONFIG": str(self.raiz / "config"), "OMEGA_WEB_HISTORIAL": str(self.raiz / "historial"),
                   "OMEGA_WEB_INFORMES": str(self.raiz / "informes"), "OMEGA_WEB_REPOS": str(self.raiz / "repos")}
        with mock.patch.dict(os.environ, entorno):
            from escaner import web
            self.web = importlib.reload(web)
        self.addCleanup(lambda: importlib.reload(self.web))

    def limpio(self, html: str) -> str:
        self.assertNotIn("<script", html)
        self.assertIsNone(re.search(r'\sstyle="', html))
        return html

    def test_buenas_practicas_segun_el_caso(self):
        con = self.limpio(self.web.vista_practicas(self.escaneos["aaaaaaa"]))
        self.assertIn("Workflows sin patrones peligrosos", con)
        self.assertIn(".github/workflows/x.yml:189", con)
        self.assertIn("Lo que no se puede ver desde el código", con)
        self.assertIn("no se pidieron", self.web.vista_practicas(self.escaneos["bbbbbbb"]))
        self.assertIn("anterior a 1.4.0", self.web.vista_practicas(self.escaneos["ddddddd"]))


if __name__ == "__main__":
    unittest.main()
