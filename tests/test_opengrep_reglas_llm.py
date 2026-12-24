"""Reglas Opengrep para aplicaciones con LLM (motores/opengrep/reglas-llm): metadata, fixtures positivos y negativos, empaquetado."""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from functools import lru_cache
from pathlib import Path

import yaml

from tests.test_sast_dos_motores import Base, filas_sast

RAIZ = Path(__file__).resolve().parent.parent
DIR = RAIZ / "motores/opengrep/reglas-llm"
FIXTURES = RAIZ / "tests/fixtures_llm"
OPENGREP = shutil.which("opengrep") or shutil.which("opengrep_linux_x86")
ARCHIVOS = {"csharp": ["csharp"], "java": ["java"], "javascript": ["javascript", "typescript"], "python": ["python"]}
DIRS_FIXTURE = {"csharp": "csharp", "java": "java", "javascript": "javascript", "python": "python"}
CAMPOS = ("category", "cwe", "owasp", "lenguaje", "omega_severidad", "omega_confianza", "omega_fuente", "omega_estado", "familia")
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


class ReglasLlm(unittest.TestCase):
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
                    self.assertTrue(r["id"].startswith(f"omega-llm-{lenguaje}-"))
                    self.assertEqual(r["languages"], langs)
                    self.assertEqual(m["lenguaje"], lenguaje)
                    self.assertEqual(m["category"], "security")
                    self.assertTrue(all(re.fullmatch(r"CWE-\d+", c) for c in m["cwe"]))
                    self.assertTrue(all(re.match(r"LLM(0[1-9]|10):2025 \w", o) for o in m["owasp"]))
                    self.assertIn(m["omega_severidad"], ("alta", "media", "baja"))
                    self.assertIn(m["omega_confianza"], ("HIGH", "MEDIUM", "LOW"))
                    self.assertEqual(m["omega_fuente"], "omega-propias")
                    self.assertEqual(m["omega_estado"], "informativa")
                    self.assertEqual(m["familia"], "ia-prompts")
                    self.assertIsInstance(m["omega_taint"], bool)
                    self.assertEqual(m["omega_taint"], r.get("mode") == "taint")
                    self.assertTrue(m["technology"])
                    self.assertEqual(r["severity"], "INFO")  # Modo informativo: el gate no bloquea hasta calibrar.

    def test_cobertura_por_lenguaje(self):
        def cats(l):
            return {o[:5] for r in reglas(l) for o in r["metadata"]["owasp"]}
        todas = {"LLM01", "LLM02", "LLM03", "LLM05", "LLM06", "LLM07", "LLM10"}
        self.assertEqual(cats("python"), todas)
        self.assertEqual(cats("javascript"), todas)
        self.assertGreaterEqual(cats("java"), {"LLM01", "LLM03", "LLM05", "LLM06"})
        self.assertGreaterEqual(cats("csharp"), {"LLM01", "LLM03", "LLM05", "LLM06"})

    def test_ids_unicos_y_sin_solape_con_otras_reglas(self):
        todos = [r["id"] for r in reglas()]
        self.assertEqual(len(todos), len(set(todos)))
        otros = set()
        for f in (RAIZ / "motores/opengrep/reglas-owasp").glob("*.yml"):
            otros |= {r["id"] for r in yaml.safe_load(f.read_text())["rules"]}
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

    def test_el_contrato_aun_no_usa_las_reglas_llm(self):
        from omega import engines
        self.assertNotIn("/reglas/llm", " ".join(engines.scan_command("opengrep")))

    def test_dockerfile_copia_las_reglas(self):
        dockerfile = (RAIZ / "motores/opengrep/Dockerfile").read_text()
        self.assertIn("motores/opengrep/reglas-llm/*.yml /reglas/llm/", dockerfile)
        self.assertIn("chmod 755 /reglas/owasp /reglas/llm", dockerfile)
        self.assertIn("/reglas/llm/*", dockerfile)

    def test_el_workflow_valida_las_reglas_llm_sin_red(self):
        wf = (RAIZ / ".github/workflows/omega-opengrep-imagen.yml").read_text()
        self.assertIn("--config /reglas/llm", wf)
        self.assertNotIn("--validate", wf)


def sarif(*resultados: tuple) -> bytes:
    """SARIF minimo: (regla, linea, cwe, nivel)."""
    reglas_ = [{"id": r, "properties": {"cwe": [c]}} for r, _, c, _ in resultados]
    items = [{"ruleId": r, "level": n, "message": {"text": "m"},
              "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/a.py"}, "region": {"startLine": ln, "startColumn": 1}}}]}
             for r, ln, _, n in resultados]
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x", "rules": reglas_}}, "results": items}]}).encode()


class FamiliaEnElInforme(Base):
    def test_regla_llm_lleva_familia_y_otra_regla_no(self):
        informe = self.analizar(opengrep=sarif(("omega-llm-python-inyeccion-prompt", 5, "CWE-77", "note"),
                                               ("ogr-python-x", 9, "CWE-89", "note")))
        por_regla = {f["rule"]: f for f in informe["findings"]}
        self.assertEqual(por_regla["omega-llm-python-inyeccion-prompt"]["familia"], "IA / Prompts")
        self.assertNotIn("familia", por_regla["ogr-python-x"])

    def test_coincidencia_con_semgrep_en_la_misma_ruta_linea_y_cwe_es_una_fila_con_familia(self):
        informe = self.analizar(opengrep=sarif(("omega-llm-python-inyeccion-prompt", 5, "CWE-77", "note")),
                                semgrep=sarif(("python.otra.regla", 5, "CWE-77", "error")))
        filas = filas_sast(informe)
        self.assertEqual(len(filas), 1)
        self.assertEqual(filas[0]["familia"], "IA / Prompts")
        self.assertEqual(filas[0]["motores"], ["opengrep", "semgrep"])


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

    def test_las_reglas_llm_validan_y_salen_con_cero(self):
        p = self.scan_vacio(DIR)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertEqual(json.loads(p.stdout)["errors"], [])

    def test_el_conjunto_owasp_flujos_y_llm_valida_sin_ids_repetidos(self):
        p = self.scan_vacio(RAIZ / "motores/opengrep/reglas-owasp", DIR, RAIZ / "motores/opengrep/reglas-flujos.yml")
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

    def test_los_negativos_no_disparan_la_regla_en_lineas_sin_anotar_que_la_excluyan(self):
        # Cada regla de los archivos negativo_* solo puede disparar en lineas que tambien lo hacen los positivos, salvo inventario
        # (los negativos llaman al modelo a proposito para ejercitar las demas reglas).
        for lenguaje in ARCHIVOS:
            marcas = anotaciones(lenguaje)
            for archivo, linea, regla in escanear(lenguaje):
                if not Path(archivo).name.lower().startswith("negativo") or regla.endswith("-inventario"):
                    continue
                with self.subTest(archivo=archivo, linea=linea, regla=regla):
                    self.assertNotIn(("ok", regla), marcas.get((archivo, linea), []))


if __name__ == "__main__":
    unittest.main()
