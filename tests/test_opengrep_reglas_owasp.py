"""Reglas OWASP de Opengrep (motores/opengrep/reglas-owasp): metadata, licencias, lenguajes, ids y correlacion."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from tests.test_sast_dos_motores import Base, cargar, filas_sast

RAIZ = Path(__file__).resolve().parent.parent
DIR = RAIZ / "motores/opengrep/reglas-owasp"
OPENGREP = shutil.which("opengrep") or shutil.which("opengrep_linux_x86")
LENGUAJES = {"csharp", "java", "javascript", "typescript", "python"}
CATEGORIAS = {"A01", "A02", "A03", "A05", "A07", "A08", "A10"}
CAMPOS = ("category", "cwe", "owasp", "lenguaje", "omega_severidad", "omega_confianza", "omega_fuente", "omega_estado")


def reglas() -> list:
    return [r for f in sorted(DIR.glob("*.yml")) for r in yaml.safe_load(f.read_text())["rules"]]


def ids(ruta: str) -> set:
    return {r["id"] for r in yaml.safe_load((RAIZ / ruta).read_text())["rules"]}


class ReglasOwasp(unittest.TestCase):
    def test_manifiesto_sha256_coincide_con_los_yml_versionados(self):
        filas = [l.split() for l in (DIR / "MANIFIESTO.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual({n for _, n in filas}, {f.name for f in DIR.glob("*.yml")})
        for h, nombre in filas:
            with self.subTest(archivo=nombre):
                self.assertEqual(hashlib.sha256((DIR / nombre).read_bytes()).hexdigest(), h)

    @unittest.skipUnless(os.environ.get("OGR_ORIGEN") and Path(os.environ.get("OGR_ORIGEN", "")).is_dir(),
                         "definir OGR_ORIGEN con el tarball extraido de opengrep-rules para regenerar")
    def test_generar_reproduce_los_yml_versionados(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(DIR / "generar.py"), "--origen", os.environ["OGR_ORIGEN"],
                            "--destino", tmp], check=True, capture_output=True)
            for f in sorted(DIR.glob("*.yml")) + [DIR / "MANIFIESTO.sha256"]:
                with self.subTest(archivo=f.name):
                    self.assertEqual((Path(tmp) / f.name).read_bytes(), f.read_bytes())

    def test_hay_reglas_para_los_cuatro_lenguajes(self):
        por_dir = {f.stem: len(yaml.safe_load(f.read_text())["rules"]) for f in DIR.glob("*.yml")}
        self.assertEqual(set(por_dir), LENGUAJES)
        self.assertTrue(all(n > 0 for n in por_dir.values()), por_dir)

    def test_metadata_normalizada_completa(self):
        for r in reglas():
            m = r["metadata"]
            with self.subTest(regla=r["id"]):
                for campo in CAMPOS:
                    self.assertTrue(m.get(campo), campo)
                self.assertTrue(r["id"].startswith("ogr-"))
                self.assertTrue(set(r["languages"]) <= LENGUAJES)
                self.assertIn(m["lenguaje"], LENGUAJES)
                self.assertTrue(all(c.startswith("CWE-") and c[4:].isdigit() for c in m["cwe"]))
                self.assertTrue(all(o[:3] in CATEGORIAS | {f"A{n:02d}" for n in range(1, 11)} and o.endswith(":2021")
                                    for o in m["owasp"]))
                self.assertIn(m["omega_severidad"], ("alta", "media", "baja"))
                self.assertIn(m["omega_confianza"], ("HIGH", "MEDIUM", "LOW"))
                self.assertTrue(m["omega_fuente"].startswith("opengrep-rules@"))
                self.assertEqual(m["omega_estado"], "informativa")
                self.assertEqual(r["severity"], "INFO")  # Modo informativo: el gate no bloquea hasta calibrar.
                self.assertTrue(any(o[:3] in CATEGORIAS for o in m["owasp"]) or {"CWE-22", "CWE-23", "CWE-36", "CWE-601"} & set(m["cwe"]))

    def test_sin_licencias_excluidas(self):
        for f in DIR.glob("*.yml"):
            self.assertNotRegex(f.read_text().lower(), r"proprietary|semgrep rules license")
        self.assertFalse([r for r in reglas() if "no-direct-response-writer" in r["id"]])

    def test_ids_unicos_y_sin_solape_con_reglas_propias(self):
        todos = [r["id"] for r in reglas()]
        self.assertEqual(len(todos), len(set(todos)))
        propios = ids("motores/semgrep/reglas.yml") | ids("motores/semgrep/reglas-ruidosas.yml") | ids("motores/opengrep/reglas-flujos.yml")
        self.assertFalse(set(todos) & propios)

    def test_licencia_y_fuente_documentadas(self):
        aviso = (DIR / "NOTICE").read_text()
        self.assertIn("f1d2b562b414783763fd02a6ed2736eaed622efa", aviso)
        self.assertIn("Commons Clause", aviso)
        self.assertTrue((DIR / "LICENSE").is_file())

    def test_el_contrato_usa_las_reglas_owasp(self):
        # Activadas junto con el digest de la imagen que las empaqueta (docs/seguridad/opengrep-reglas-owasp.md).
        from omega import engines
        self.assertIn("/reglas/owasp", " ".join(engines.scan_command("opengrep")))

    def test_el_workflow_valida_sin_red_y_sin_validate(self):
        wf = (RAIZ / ".github/workflows/omega-opengrep-imagen.yml").read_text()
        self.assertNotIn("--validate", wf)  # --validate baja p/semgrep-rule-lints del registro
        self.assertIn("--config /reglas/owasp --config /reglas/llm --config /reglas/auth --config /reglas/omega-flujos.yml --error --json", wf)

    def test_dockerfile_copia_las_reglas(self):
        self.assertIn("/reglas/owasp/", (RAIZ / "motores/opengrep/Dockerfile").read_text())


@unittest.skipUnless(OPENGREP, "opengrep no esta instalado")
class ConOpengrep(Base):
    def scan(self, *configs: Path, objetivo: Path, extra=()) -> subprocess.CompletedProcess:
        cmd = [OPENGREP, "scan", *[a for c in configs for a in ("--config", str(c))], "--enable-interfile", "--jobs", "2",
               *extra, "--quiet", "."]
        return subprocess.run(cmd, cwd=objetivo, capture_output=True, text=True, timeout=600)

    def test_el_conjunto_completo_valida_y_sale_con_cero(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self.scan(DIR, RAIZ / "motores/opengrep/reglas-flujos.yml", objetivo=Path(tmp), extra=("--error", "--json"))
            self.assertEqual(p.returncode, 0, p.stderr[-500:])
            self.assertEqual(json.loads(p.stdout)["errors"], [])

    def test_una_regla_rota_falla_la_validacion_sin_red(self):
        with tempfile.TemporaryDirectory() as tmp:
            rota = Path(tmp) / "rota.yml"
            rota.write_text('rules:\n- id: rota\n  message: x\n  severity: ERROR\n  languages: [python]\n  pattern: "foo("\n')
            vacio = Path(tmp) / "vacio"
            vacio.mkdir()
            p = self.scan(rota, objetivo=vacio, extra=("--error", "--json"))
            self.assertNotEqual(p.returncode, 0)
            self.assertTrue(json.loads(p.stdout)["errors"])

    def test_hallazgo_positivo_y_sin_duplicados_con_semgrep(self):
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "flujos"
            shutil.copytree(RAIZ / "tests/fixtures_flujos", destino)
            salida = Path(tmp) / "og.sarif"
            p = self.scan(RAIZ / "motores/opengrep/reglas-flujos.yml", DIR, objetivo=destino, extra=("--sarif", "--output", str(salida)))
            self.assertEqual(p.returncode, 0, p.stderr[-500:])
            sarif = salida.read_bytes()
        self.assertIn(b"ogr-", sarif)  # al menos un hallazgo de las reglas nuevas
        informe = self.analizar(semgrep=cargar("flujos.semgrep.sarif"), opengrep=sarif)
        filas = [f for f in filas_sast(informe) if f.get("cwe")]
        claves = [(f["path"], f["line"], f["cwe"]) for f in filas]
        self.assertEqual(len(claves), len(set(claves)))
        self.assertTrue(any(f["motores"] == ["opengrep", "semgrep"] for f in filas))


if __name__ == "__main__":
    unittest.main()
