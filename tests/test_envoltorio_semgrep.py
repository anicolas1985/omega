import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

RAIZ = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("omega_semgrep", RAIZ / "motores/semgrep/omega_semgrep.py")
envoltorio = importlib.util.module_from_spec(spec)
spec.loader.exec_module(envoltorio)

COMANDO = ["scan", "--config", "/reglas/omega.yml", "--sarif", "--output", "/salida/semgrep.sarif",
           "--metrics", "off", "--disable-version-check", "--quiet", "/repo"]


def resultado(regla, linea, uri="a.py", indice=0):
    return {"ruleId": regla, "ruleIndex": indice, "message": {"text": regla},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                                "region": {"startLine": linea, "startColumn": 1,
                                                           "endLine": linea, "endColumn": 9}}}]}


def sarif(*reglas_y_resultados):
    ids = list(dict.fromkeys(r for r, _ in reglas_y_resultados))
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "x", "rules": [{"id": i} for i in ids]}},
        "results": [resultado(r, l, indice=ids.index(r)) for r, l in reglas_y_resultados]}]}


def falso_binario(carpeta, nombre, datos, codigo=0, registro=None):
    """Ejecutable de mentira: escribe `datos` en su --output y registra sus argumentos."""
    ruta = Path(carpeta) / nombre
    ruta.write_text("#!/usr/bin/env python3\nimport json,sys\n"
                    "a=sys.argv[1:]\n"
                    f"open({str(registro)!r},'a').write(json.dumps(a)+'\\n')\n"
                    f"d={datos!r}\n"
                    "if d!='null': open(a[a.index('--output')+1],'w').write(d)\n"
                    f"sys.exit({codigo})\n")
    ruta.chmod(ruta.stat().st_mode | stat.S_IXUSR)
    return str(ruta)


class ProcedenciaTest(unittest.TestCase):
    def test_duplicado_conserva_ambos_motores(self):
        a, b = sarif(("r", 1)), sarif(("r", 1), ("og", 2))
        for doc, name in ((a, "semgrep"), (b, "opengrep")):
            for result in doc["runs"][0]["results"]:
                result["properties"] = {"omegaEngines": [name]}
        results = envoltorio.unir(a, b)["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["properties"]["omegaEngines"], ["opengrep", "semgrep"])
        self.assertEqual(results[1]["properties"]["omegaEngines"], ["opengrep"])


class SepararTest(unittest.TestCase):
    def test_quita_salida_y_metrics_y_devuelve_la_ruta(self):
        limpio, salida = envoltorio.separar(COMANDO)
        self.assertEqual(salida, "/salida/semgrep.sarif")
        self.assertNotIn("--output", limpio)
        self.assertNotIn("--metrics", limpio)
        self.assertNotIn("off", limpio)
        self.assertEqual(limpio[-1], "/repo")

    def test_otros_usos_se_delegan(self):
        self.assertIsNone(envoltorio.separar(["--version"]))
        self.assertIsNone(envoltorio.separar(["scan", "--json", "/src"]))

    def test_opengrep_sin_metrics_con_interfile_y_reglas_de_flujo(self):
        limpio, _ = envoltorio.separar(COMANDO)
        og = envoltorio.argumentos_opengrep(limpio)
        self.assertNotIn("--metrics", og)
        self.assertNotIn("--disable-version-check", og)
        self.assertIn("--enable-interfile", og)
        self.assertEqual(og[-1], "/repo")
        self.assertIn(envoltorio.REGLAS_FLUJOS, og)


class UnirTest(unittest.TestCase):
    def test_deduplica_por_regla_y_ubicacion_y_suma_lo_nuevo(self):
        principal = sarif(("r.a", 1), ("r.b", 2))
        extra = sarif(("r.b", 2), ("r.c", 3), ("r.a", 1), ("r.a", 7))
        unido = envoltorio.unir(principal, extra)["runs"][0]
        claves = sorted((r["ruleId"], r["locations"][0]["physicalLocation"]["region"]["startLine"])
                        for r in unido["results"])
        self.assertEqual(claves, [("r.a", 1), ("r.a", 7), ("r.b", 2), ("r.c", 3)])
        ids = [r["id"] for r in unido["tool"]["driver"]["rules"]]
        self.assertEqual(ids, ["r.a", "r.b", "r.c"])
        for r in unido["results"]:
            self.assertEqual(ids[r["ruleIndex"]], r["ruleId"])

    def test_misma_regla_en_otro_archivo_no_es_duplicado(self):
        principal = {"runs": [{"tool": {"driver": {"rules": []}}, "results": [resultado("r", 1, "a.py")]}]}
        extra = {"runs": [{"tool": {"driver": {"rules": []}}, "results": [resultado("r", 1, "b.py")]}]}
        self.assertEqual(len(envoltorio.unir(principal, extra)["runs"][0]["results"]), 2)

    def test_sin_adicional_devuelve_el_principal(self):
        principal = sarif(("r.a", 1))
        self.assertIs(envoltorio.unir(principal, None), principal)


class EscanearTest(unittest.TestCase):
    def preparar(self, semgrep, opengrep, codigo_og=0):
        carpeta = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(carpeta, ignore_errors=True))
        registro = Path(carpeta) / "llamadas.jsonl"
        sg = falso_binario(carpeta, "semgrep", json.dumps(semgrep) if semgrep is not None else "null", 0, registro)
        og = falso_binario(carpeta, "opengrep", json.dumps(opengrep) if opengrep is not None else "null", codigo_og, registro)
        return mock.patch.multiple(envoltorio, SEMGREP=sg, OPENGREP=og), registro

    def test_une_las_dos_pasadas(self):
        parche, registro = self.preparar(sarif(("r.a", 1)), sarif(("r.a", 1), ("omega-flujo-x", 5)))
        with parche:
            unido, salida = envoltorio.escanear(COMANDO)
        self.assertEqual(salida, "/salida/semgrep.sarif")
        self.assertEqual([r["ruleId"] for r in unido["runs"][0]["results"]], ["r.a", "omega-flujo-x"])
        self.assertEqual(unido["runs"][0]["properties"]["omegaPasadas"], {"semgrep": "ok", "opengrep": "ok"})
        llamadas = [json.loads(l) for l in registro.read_text().splitlines()]
        self.assertEqual(len(llamadas), 2)
        self.assertIn("--enable-interfile", llamadas[1])
        self.assertEqual(llamadas[0][llamadas[0].index("--metrics") + 1], "off")
        self.assertNotIn("--metrics", llamadas[1])

    def test_falla_opengrep_conserva_semgrep(self):
        parche, _ = self.preparar(sarif(("r.a", 1)), None, codigo_og=3)
        with parche:
            unido, _ = envoltorio.escanear(COMANDO)
        self.assertEqual(len(unido["runs"][0]["results"]), 1)
        self.assertEqual(unido["runs"][0]["properties"]["omegaPasadas"], {"semgrep": "ok", "opengrep": "failed"})

    def test_falla_semgrep_conserva_opengrep(self):
        parche, _ = self.preparar(None, sarif(("omega-flujo-x", 5)))
        with parche:
            unido, _ = envoltorio.escanear(COMANDO)
        self.assertEqual(unido["runs"][0]["results"][0]["ruleId"], "omega-flujo-x")

    def test_opengrep_con_codigo_2_por_reglas_que_no_parsean_se_usa(self):
        parche, _ = self.preparar(sarif(("r.a", 1)), sarif(("omega-flujo-x", 5)), codigo_og=2)
        with parche:
            unido, _ = envoltorio.escanear(COMANDO)
        self.assertEqual(len(unido["runs"][0]["results"]), 2)
        self.assertEqual(unido["runs"][0]["properties"]["omegaPasadas"]["opengrep"], "partial")

    def test_fallan_las_dos(self):
        parche, _ = self.preparar(None, None, codigo_og=2)
        with parche:
            self.assertIsNone(envoltorio.escanear(COMANDO))

    def test_sarif_corrupto_se_descarta(self):
        carpeta = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(carpeta, ignore_errors=True))
        reg = Path(carpeta) / "r"
        sg = falso_binario(carpeta, "semgrep", "{no es json", 0, reg)
        og = falso_binario(carpeta, "opengrep", json.dumps(sarif(("r.a", 1))), 0, reg)
        with mock.patch.multiple(envoltorio, SEMGREP=sg, OPENGREP=og):
            unido, _ = envoltorio.escanear(COMANDO)
        self.assertEqual(len(unido["runs"][0]["results"]), 1)

    def test_sin_tiempo_no_corre_la_segunda_pasada(self):
        parche, registro = self.preparar(sarif(("r.a", 1)), sarif(("r.b", 2)))
        with parche:
            self.assertIsNone(envoltorio.escanear(COMANDO, plazo_total=0))
        self.assertFalse(registro.exists())


class MainTest(unittest.TestCase):
    def test_escribe_el_sarif_en_la_ruta_pedida(self):
        carpeta = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(carpeta, ignore_errors=True))
        sg = falso_binario(carpeta, "semgrep", json.dumps(sarif(("r.a", 1))), 0, carpeta / "r")
        og = falso_binario(carpeta, "opengrep", json.dumps(sarif(("r.b", 2))), 0, carpeta / "r")
        destino = carpeta / "semgrep.sarif"
        args = ["x", "scan", "--sarif", "--output", str(destino), "--metrics", "off", "/repo"]
        with mock.patch.multiple(envoltorio, SEMGREP=sg, OPENGREP=og):
            self.assertEqual(envoltorio.main(args), 0)
        self.assertEqual(len(json.loads(destino.read_text())["runs"][0]["results"]), 2)

    def test_si_fallan_las_dos_sale_con_error_y_no_deja_archivo(self):
        carpeta = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(carpeta, ignore_errors=True))
        sg = falso_binario(carpeta, "semgrep", "null", 0, carpeta / "r")
        og = falso_binario(carpeta, "opengrep", "null", 0, carpeta / "r")
        destino = carpeta / "semgrep.sarif"
        args = ["x", "scan", "--sarif", "--output", str(destino), "/repo"]
        with mock.patch.multiple(envoltorio, SEMGREP=sg, OPENGREP=og):
            self.assertEqual(envoltorio.main(args), 2)
        self.assertFalse(destino.exists())


class ContratoTest(unittest.TestCase):
    def test_el_comando_del_contrato_es_aceptado_por_el_envoltorio(self):
        from omega import engines
        comando = engines.scan_command("semgrep", {"sast"})
        self.assertEqual(comando[0], "semgrep")
        self.assertIsNotNone(envoltorio.separar(comando[1:]))
        self.assertEqual(envoltorio.separar(comando[1:])[1], "/salida/semgrep.sarif")

    def test_dockerfile_instala_envoltorio_y_opengrep_con_checksum(self):
        texto = (RAIZ / "motores/semgrep/Dockerfile").read_text()
        self.assertIn("/opt/omega-bin/semgrep", texto)
        self.assertIn("--checksum=sha256:${OPENGREP_SHA256}", texto)
        self.assertRegex(texto, r"OPENGREP_SHA256=[0-9a-f]{64}")


if __name__ == "__main__":
    unittest.main()
