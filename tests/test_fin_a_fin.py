import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from escaner.archivos import leer_ultimo
from escaner.config import ConfigEscaneo, Instalacion
from escaner.inteligencia import Inteligencia
from escaner.pipeline import escanear_repo
from escaner.procesamiento import generar_consolidado

HERRAMIENTAS = ("cdxgen", "trivy", "grype", "osv-scanner", "checkov", "semgrep", "bearer", "scorecard", "zizmor", "guarddog",
                "npm", "presidio-pii")
FALSA = Path(__file__).with_name("herramienta_falsa.py")
INTEL = Inteligencia(frozenset({"CVE-2021-23337"}), {"CVE-2024-99999": 0.5}, "en vivo", "en vivo", ())
USUARIO_PRUEBA = "secops-prueba"


def crear_instalacion(base: Path) -> Instalacion:
    home = base / "opt"
    bin_dir = home / "bin"
    bin_dir.mkdir(parents=True)
    shutil.copy(FALSA, bin_dir / "falsa.py")
    os.chmod(bin_dir / "falsa.py", 0o755)
    for nombre in HERRAMIENTAS:
        (bin_dir / nombre).symlink_to("falsa.py")
    proyecto = base / "proyecto"
    (proyecto / "reglas").mkdir(parents=True)
    (proyecto / "reglas" / "reglas_datos.yaml").write_text("rules: []\n")
    (home / "tools.lock.json").write_text(json.dumps({"trivy": "0.57.0"}))
    for carpeta in (base, home, bin_dir, proyecto, proyecto / "reglas"):
        os.chmod(carpeta, 0o755)
    return Instalacion(home, proyecto)


def crear_repo(base: Path) -> Path:
    repo = base / "repos" / "demo"
    archivos = {
        "package.json": '{"name": "demo", "dependencies": {"express": "4.17.1"}}',
        "app.js": "const app = require('express')();\napp.get('/api/usuarios', h);\napp.post('/api/pagos', h);\n",
        "config.js": "module.exports = {\n  region: 'us-east-1',\n  key: 'x',\n};\n",
        "Dockerfile": "FROM node:20\n",
        ".github/workflows/ci.yml": "on: push\n",
        "openapi.yaml": "openapi: 3.0.0\npaths:\n  /api/cuentas:\n    get:\n      summary: x\n",
        ".git/HEAD": "ref: refs/heads/main\n",
        ".git/refs/heads/main": "a" * 40 + "\n",
    }
    for relativa, contenido in archivos.items():
        (repo / relativa).parent.mkdir(parents=True, exist_ok=True)
        (repo / relativa).write_text(contenido)
    (repo / "fuga").symlink_to("/etc/passwd")
    return repo


def config(repo: Path, informes: Path) -> ConfigEscaneo:
    return ConfigEscaneo(repo=repo, repo_name="demo", out_base=informes, latido=0)


class FinAFin(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.inst = crear_instalacion(self.base)
        self.repo = crear_repo(self.base)
        self.informes = self.base / "informes"
        self.entorno = mock.patch.dict(os.environ, {"SECOPS_USUARIO": ""})
        self.entorno.start()
        self.intel = mock.patch("escaner.procesamiento.obtener_inteligencia", return_value=INTEL)
        self.intel.start()

    def tearDown(self):
        self.intel.stop()
        self.entorno.stop()
        shutil.rmtree(self.base, ignore_errors=True)

    def escanear(self):
        return escanear_repo(config(self.repo, self.informes), self.inst, informar=lambda _: None)

    def hallazgos(self, destino: Path) -> list[dict]:
        return json.loads((destino / "hallazgos.json").read_text())["hallazgos"]

    def test_escaneo_completo(self):
        destino, resumen = self.escanear()

        for nombre in ("informe.html", "diagramas.html", "hallazgos.json", "metadata.json", "resumen.json", "detected.json",
                       "sbom.cdx.json", "cbom.cdx.json", "trivy-sca.json", "checkov.sarif", "tools.lock.json",
                       "extra/endpoints.json", "defectdojo/hallazgos_dd.json", "defectdojo/importar.env",
                       "defectdojo/DefectDojo.postman_collection.json", "logs/npm-lock-0.log"):
            self.assertTrue((destino / nombre).is_file(), nombre)
        self.assertFalse((destino / "bom_unificado.cdx.json").exists())
        self.assertEqual(leer_ultimo(destino.parent), destino)
        with zipfile.ZipFile(destino.with_name(destino.name + ".zip")) as zipf:
            self.assertIn(f"{destino.name}/informe.html", zipf.namelist())

        self.assertFalse(resumen.incompleta)
        self.assertEqual(resumen.nivel, "Crítico")
        self.assertEqual(resumen.total, 11)
        self.assertEqual(resumen.conteo, {"P0": 1, "P1": 2, "P2": 4, "P3": 3, "P4": 1})

        por_regla = {h["regla"]: h for h in self.hallazgos(destino)}
        # zizmor: la severidad sale de sus propiedades, y baja un escalón cuando tiene poca confianza.
        self.assertEqual((por_regla["zizmor/template-injection"]["severidad"], por_regla["zizmor/template-injection"]["tipo"],
                          por_regla["zizmor/template-injection"]["archivo"]), ("alta", "iac", ".github/workflows/ci.yml"))
        self.assertEqual(por_regla["zizmor/artipacked"]["severidad"], "baja")
        # GuardDog: solo las amenazas, no las capacidades normales de una aplicación.
        self.assertEqual((por_regla["guarddog/threat-process-download-exec"]["severidad"],
                          por_regla["guarddog/threat-process-download-exec"]["archivo"],
                          por_regla["guarddog/threat-process-download-exec"]["linea"]), ("alta", "app/install.py", 3))
        self.assertFalse(any("capability" in r for r in por_regla))
        lodash = por_regla["CVE-2021-23337"]
        self.assertEqual(lodash["prioridad"], "P0")
        self.assertEqual(lodash["herramientas"], ["grype", "osv-scanner", "trivy"])
        self.assertEqual(lodash["version_corregida"], "4.17.21")
        self.assertEqual(por_regla["CVE-2024-99999"]["prioridad"], "P1")
        secreto = [h for h in self.hallazgos(destino) if h["tipo"] == "secreto"]
        self.assertEqual(len(secreto), 1)
        self.assertEqual(secreto[0]["archivo"], "config.js")
        self.assertEqual(sorted(secreto[0]["herramientas"]), ["checkov", "trivy"])

        procesados = [destino / "hallazgos.json", destino / "informe.html", destino / "defectdojo" / "hallazgos_dd.json"]
        for ruta in procesados:
            texto = ruta.read_text()
            self.assertNotIn("NO-COPIAR", texto, ruta.name)
            self.assertNotIn("AKIASECRETO", texto, ruta.name)
        informe = (destino / "informe.html").read_text()
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", informe)
        self.assertNotIn("<script>alert(1)", informe)

        rutas = {e["ruta"] for e in json.loads((destino / "extra" / "endpoints.json").read_text())}
        self.assertTrue({"/api/usuarios", "/api/pagos", "/api/cuentas"} <= rutas)
        meta = json.loads((destino / "metadata.json").read_text())
        self.assertTrue(any("enlace" in a for a in meta["avisos"]))
        self.assertEqual(meta["commit"], "a" * 40)
        self.assertEqual(meta["rama"], "main")
        diagramas = (destino / "diagramas.html").read_text()
        for texto in ("PostgreSQL", "Email Address", "Stripe", "lodash@4.17.20", "GET /api/usuarios"):
            self.assertIn(texto, diagramas)

    def test_segundo_escaneo_y_consolidado(self):
        primero, _ = self.escanear()
        segundo, _ = self.escanear()
        self.assertNotEqual(primero, segundo)
        self.assertTrue(all(h["nuevo"] for h in self.hallazgos(primero)))
        self.assertFalse(any(h["nuevo"] for h in self.hallazgos(segundo)))

        (self.informes / "productos.json").write_text(json.dumps({"demo": {"producto": "Home Banking", "responsable": "Canales"}}))
        global_html = generar_consolidado(self.informes).read_text()
        self.assertIn("Home Banking", global_html)
        self.assertIn("= sin cambios", global_html)
        self.assertIn("Crítico", global_html)

    def test_bearer_dataflow_corre_despues_de_bearer(self):
        destino, _ = self.escanear()
        nombres = [c["nombre"] for c in json.loads((destino / "resumen.json").read_text())["carriles"]]
        self.assertIn("bearer", nombres)
        self.assertIn("bearer-dataflow", nombres)

    def test_respaldo_de_cdxgen(self):
        (self.inst.bin / "falla_unificado").write_text("")
        destino, resumen = self.escanear()
        carriles = {c["nombre"]: c for c in json.loads((destino / "resumen.json").read_text())["carriles"]}
        self.assertEqual(carriles["cdxgen"]["estado"], "omitido")
        self.assertEqual(carriles["cdxgen-sbom"]["estado"], "ok")
        self.assertEqual(carriles["cdxgen-cbom"]["nombre"], "cdxgen-cbom", "se pidió la CBOM: el respaldo la corre aparte")
        self.assertEqual(carriles["trivy-sca"]["estado"], "ok")
        self.assertFalse(resumen.incompleta)

    def test_sin_cbom_elegida_no_se_pide_criptografia(self):
        from escaner.carriles import Contexto, carril_cdxgen_unificado, carriles_cdxgen_separados
        from escaner.deteccion import Deteccion
        det = Deteccion((), (), (), (), False, 0, False)
        base = dict(repo=Path("/r"), salidas=Path("/s"), reglas_datos=Path("/d"), timeout=60, actualizar_bases=False)
        con = Contexto(**base, grupos=frozenset({"sbom", "cbom"}))
        sin = Contexto(**base, grupos=frozenset({"sbom"}))
        self.assertIn("--include-crypto", carril_cdxgen_unificado(con).argv)
        self.assertNotIn("--include-crypto", carril_cdxgen_unificado(sin).argv)
        self.assertEqual([c.nombre for c in carriles_cdxgen_separados(sin, det)], ["cdxgen-sbom"])

    def test_carril_roto_marca_cobertura_incompleta(self):
        (self.inst.bin / "grype").unlink()
        destino, resumen = self.escanear()
        carriles = {c["nombre"]: c for c in json.loads((destino / "resumen.json").read_text())["carriles"]}
        self.assertEqual(carriles["grype"]["estado"], "fallo")
        self.assertTrue(resumen.incompleta)
        self.assertIn("DD_CERRAR_ANTERIORES=false", (destino / "defectdojo" / "importar.env").read_text())
        self.assertIn("Cobertura incompleta", (destino / "informe.html").read_text())


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("useradd"), "requiere root para crear el usuario aislado")
class FinAFinAislado(FinAFin):
    """Mismo recorrido, pero las herramientas corren como un usuario sin privilegios."""

    @classmethod
    def setUpClass(cls):
        subprocess.run(["useradd", "-M", "-r", "-s", "/usr/sbin/nologin", USUARIO_PRUEBA], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["userdel", USUARIO_PRUEBA], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def setUp(self):
        super().setUp()
        self.entorno.stop()
        self.entorno = mock.patch.dict(os.environ, {"SECOPS_USUARIO": USUARIO_PRUEBA})
        self.entorno.start()

    def test_las_herramientas_no_corren_como_root(self):
        with mock.patch.dict(os.environ, {"GH_TOKEN": "no-debe-llegar"}):
            destino, _ = self.escanear()
        for log in (destino / "logs").glob("*.log"):
            texto = log.read_text()
            self.assertNotIn("uid=0 ", texto, log.name)
            self.assertIn("token=False", texto, log.name)


if __name__ == "__main__":
    unittest.main()
