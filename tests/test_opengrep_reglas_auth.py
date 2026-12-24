"""Reglas Opengrep de endpoints sin autenticacion (motores/opengrep/reglas-auth): metadata, fixtures positivos y negativos, empaquetado."""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from functools import lru_cache
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parent.parent
DIR = RAIZ / "motores/opengrep/reglas-auth"
FIXTURES = RAIZ / "tests/fixtures_auth"
OPENGREP = shutil.which("opengrep") or shutil.which("opengrep_linux_x86")
ARCHIVOS = {"csharp": ["csharp"], "java": ["java"], "javascript": ["javascript", "typescript"], "python": ["python"]}
DIRS_FIXTURE = {"csharp": "csharp", "java": "java", "javascript": "javascript", "python": "python"}
CAMPOS = ("category", "cwe", "owasp", "lenguaje", "omega_severidad", "omega_confianza", "omega_fuente", "omega_estado", "confidence")
OWASP = ("A01:2021 Broken Access Control", "A07:2021 Identification and Authentication Failures")
ANOTACION = re.compile(r"(?:#|//)\s*(ruleid|ok):\s*(\S+)")


def reglas(lenguaje: str = "") -> list:
    archivos = [DIR / f"{lenguaje}.yml"] if lenguaje else sorted(DIR.glob("*.yml"))
    return [r for f in archivos for r in yaml.safe_load(f.read_text())["rules"]]


def ids(ruta: str) -> set:
    return {r["id"] for r in yaml.safe_load((RAIZ / ruta).read_text())["rules"]}


def anotaciones(lenguaje: str) -> dict:
    """{(archivo relativo al directorio, linea): [(tipo, id)]}. La anotacion apunta a la siguiente linea que no es comentario."""
    base = FIXTURES / DIRS_FIXTURE[lenguaje]
    salida: dict = {}
    for f in sorted(p for p in base.rglob("*") if p.is_file()):
        lineas = f.read_text().split("\n")
        for i, linea in enumerate(lineas):
            m = ANOTACION.search(linea)
            if not m:
                continue
            j = i + 1
            while lineas[j].strip().startswith(("#", "//")):
                j += 1
            salida.setdefault((str(f.relative_to(base)), j + 1), []).append((m.group(1), m.group(2)))
    return salida


class ReglasAuth(unittest.TestCase):
    def test_hay_reglas_para_los_cuatro_archivos(self):
        self.assertEqual({f.stem for f in DIR.glob("*.yml")}, set(ARCHIVOS))
        for lenguaje in ARCHIVOS:
            self.assertTrue(reglas(lenguaje), lenguaje)

    def test_metadata_normalizada_completa(self):
        for lenguaje, langs in ARCHIVOS.items():
            for r in reglas(lenguaje):
                m = r["metadata"]
                with self.subTest(regla=r["id"]):
                    for campo in CAMPOS:
                        self.assertTrue(m.get(campo), campo)
                    self.assertTrue(r["id"].startswith(f"omega-auth-{lenguaje}-"))
                    self.assertEqual(r["languages"], langs)
                    self.assertEqual(m["lenguaje"], lenguaje)
                    self.assertEqual(m["category"], "security")
                    self.assertTrue(all(re.fullmatch(r"CWE-\d+", c) for c in m["cwe"]))
                    self.assertTrue(all(o in OWASP for o in m["owasp"]))
                    self.assertTrue(set(m["cwe"]) <= {"CWE-306", "CWE-862", "CWE-285"})
                    self.assertIn(m["omega_severidad"], ("alta", "media", "baja"))
                    self.assertIn(m["omega_confianza"], ("HIGH", "MEDIUM", "LOW"))
                    self.assertEqual(m["omega_fuente"], "omega-propias")
                    self.assertEqual(m["omega_estado"], "informativa")
                    self.assertEqual(m["confidence"], m["omega_confianza"])
                    self.assertIn(m["omega_confianza"], ("MEDIUM", "LOW"))
                    self.assertIsInstance(m["omega_taint"], bool)
                    self.assertEqual(m["omega_taint"], r.get("mode") == "taint")
                    self.assertTrue(m["technology"])
                    self.assertEqual(r["severity"], "INFO")  # Modo informativo: el gate no bloquea hasta calibrar.

    def test_cobertura_por_lenguaje(self):
        esperadas = {
            "csharp": {"controlador-sin-autorizacion", "allowanonymous", "minimal-api-sin-autorizacion"},
            "java": {"controlador-sin-autorizacion", "permitall-amplio"},
            "javascript": {"express-ruta-sin-autenticacion"},
            "python": {"fastapi-ruta-sin-autenticacion", "flask-ruta-sin-autenticacion", "drf-allowany"},
        }
        for lenguaje, temas in esperadas.items():
            self.assertEqual({r["id"].removeprefix(f"omega-auth-{lenguaje}-") for r in reglas(lenguaje)}, temas)

    def test_no_duplica_la_regla_de_csrf_de_owasp(self):
        self.assertIn("ogr-java-spring-csrf-disabled", ids("motores/opengrep/reglas-owasp/java.yml"))
        self.assertFalse([r for r in reglas("java") if "csrf" in r["id"]])

    def test_ids_unicos_y_sin_solape_con_otras_reglas(self):
        todos = [r["id"] for r in reglas()]
        self.assertEqual(len(todos), len(set(todos)))
        otros = set()
        for f in (RAIZ / "motores/opengrep/reglas-owasp").glob("*.yml"):
            otros |= {r["id"] for r in yaml.safe_load(f.read_text())["rules"]}
        otros |= {r["id"] for f in (RAIZ / "motores/opengrep/reglas-llm").glob("*.yml") for r in yaml.safe_load(f.read_text())["rules"]}
        otros |= ids("motores/semgrep/reglas.yml") | ids("motores/semgrep/reglas-ruidosas.yml") | ids("motores/opengrep/reglas-flujos.yml")
        self.assertFalse(set(todos) & otros)

    def test_cada_regla_tiene_positivo_y_negativo_en_los_fixtures(self):
        for lenguaje in ARCHIVOS:
            marcas = [a for v in anotaciones(lenguaje).values() for a in v]
            for r in reglas(lenguaje):
                with self.subTest(regla=r["id"]):
                    self.assertIn(("ruleid", r["id"]), marcas)
                    self.assertIn(("ok", r["id"]), marcas)
            self.assertFalse({i for _, i in marcas} - {r["id"] for r in reglas(lenguaje)}, "anotacion de una regla inexistente")

    def test_la_activacion_no_forma_parte_de_este_cambio(self):
        # Se activa en un PR posterior: primero la imagen con las reglas, luego el digest y --config /reglas/auth en omega/engines.py.
        from omega import engines
        self.assertNotIn("/reglas/auth", " ".join(engines.scan_command("opengrep")))

    def test_dockerfile_copia_las_reglas(self):
        dockerfile = (RAIZ / "motores/opengrep/Dockerfile").read_text()
        self.assertIn("motores/opengrep/reglas-auth/*.yml /reglas/auth/", dockerfile)
        self.assertIn("chmod 755 /reglas/owasp /reglas/llm /reglas/auth", dockerfile)
        self.assertIn("/reglas/auth/*", dockerfile)

    def test_el_workflow_valida_las_reglas_auth_sin_red(self):
        wf = (RAIZ / ".github/workflows/omega-opengrep-imagen.yml").read_text()
        self.assertIn("--config /reglas/auth", wf)
        self.assertNotIn("--validate", wf)


@lru_cache(maxsize=None)
def escanear(lenguaje: str) -> tuple:
    base = FIXTURES / DIRS_FIXTURE[lenguaje]
    p = subprocess.run([OPENGREP, "scan", "--config", str(DIR / f"{lenguaje}.yml"), "--json", "--quiet", "--jobs", "2", "."],
                       cwd=base, capture_output=True, text=True, timeout=600)
    doc = json.loads(p.stdout)
    assert not doc["errors"], doc["errors"]
    return tuple((Path(r["path"]).as_posix().removeprefix("./"), r["start"]["line"], r["check_id"].split(".")[-1]) for r in doc["results"])


@unittest.skipUnless(OPENGREP, "opengrep no esta instalado")
class ConOpengrep(unittest.TestCase):
    def scan_vacio(self, *configs: Path) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as tmp:
            cmd = [OPENGREP, "scan", *[a for c in configs for a in ("--config", str(c))], "--error", "--json", "--quiet", "."]
            return subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, timeout=600)

    def test_las_reglas_auth_validan_y_salen_con_cero(self):
        p = self.scan_vacio(DIR)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertEqual(json.loads(p.stdout)["errors"], [])

    def test_el_conjunto_owasp_flujos_llm_y_auth_valida_sin_ids_repetidos(self):
        p = self.scan_vacio(RAIZ / "motores/opengrep/reglas-owasp", RAIZ / "motores/opengrep/reglas-llm", DIR, RAIZ / "motores/opengrep/reglas-flujos.yml")
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertEqual(json.loads(p.stdout)["errors"], [])

    def test_cada_regla_dispara_en_sus_positivos_y_no_en_sus_negativos(self):
        for lenguaje in ARCHIVOS:
            marcas = anotaciones(lenguaje)
            hallazgos = set(escanear(lenguaje))
            for (archivo, linea), lista in marcas.items():
                for tipo, regla in lista:
                    with self.subTest(archivo=archivo, linea=linea, regla=regla, tipo=tipo):
                        if tipo == "ruleid":
                            self.assertIn((archivo, linea, regla), hallazgos)
                        else:
                            self.assertNotIn((archivo, linea, regla), hallazgos)

    def test_los_archivos_negativo_no_disparan_salvo_inventario(self):
        # El inventario de [AllowAnonymous] dispara a proposito en los controladores negativos (acciones anonimas legitimas).
        for lenguaje in ARCHIVOS:
            for archivo, linea, regla in escanear(lenguaje):
                if not Path(archivo).name.lower().startswith("negativo") or regla.endswith("-allowanonymous"):
                    continue
                with self.subTest(archivo=archivo, linea=linea, regla=regla):
                    self.fail("una regla dispara en un archivo negativo")


if __name__ == "__main__":
    unittest.main()
