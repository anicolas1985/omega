"""Semgrep y Opengrep entregan SARIF separados y la correlacion los une en una fila por hallazgo comun.

Los SARIF de tests/fixtures_sarif_motores salen de correr los comandos del contrato sobre tests/fixtures_flujos y
tests/fixtures_csharp (Semgrep 1.184.0 y Opengrep 2.2.0), con rutas relativas y solo los campos que lee el analisis.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from omega import analisis, data, extended

RAIZ = Path(__file__).resolve().parent
FIXTURES = RAIZ / "fixtures_sarif_motores"
DIGEST = "ghcr.io/x/omega-v2-opengrep@sha256:" + "e" * 64  # Falso: el real lo fija el PR 3.


def cargar(nombre: str) -> bytes:
    return (FIXTURES / nombre).read_bytes()


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def analizar(self, **sarif: bytes) -> dict:
        with mock.patch.object(extended, "images", return_value={"opengrep": DIGEST}):
            eid = data.create("demo", "normal", motors=sorted(sarif))
            for motor, contenido in sarif.items():
                data.store_result(eid, motor, contenido)
            data.set_state(eid, "succeeded")
            return analisis.analyze(eid, enrich=False)


def filas_sast(informe: dict) -> list:
    return [f for f in informe["findings"] if f["engine"] in ("semgrep", "opengrep")]


class FixturesFlujos(Base):
    def test_hallazgo_comun_es_una_fila_con_los_dos_motores(self):
        informe = self.analizar(semgrep=cargar("flujos.semgrep.sarif"), opengrep=cargar("flujos.opengrep.sarif"))
        filas = filas_sast(informe)
        comunes = [f for f in filas if f["motores"] == ["opengrep", "semgrep"]]
        # Java y C#: los casos de un archivo (v0) y los de repositorio (v1 a v3) caen en la misma linea y CWE-89.
        self.assertEqual(sorted((f["path"], f["line"]) for f in comunes), sorted([
            ("csharp/caso_v0/ControladorV0.cs", 18), ("csharp/caso_v1/RepositorioV1.cs", 13),
            ("csharp/caso_v2/RepositorioV2.cs", 13), ("csharp/caso_v3/RepositorioV3.cs", 13),
            ("java/caso_v0/ControladorV0.java", 17), ("java/caso_v1/RepositorioV1.java", 12),
            ("java/caso_v3/RepositorioV3.java", 12)]))
        for fila in comunes:
            self.assertEqual(fila["capability"], "Flujo de datos")
            self.assertEqual(fila["cwe"], "CWE-89")
            self.assertTrue(any("omega-flujo-" in r for r in fila["reglas"]))
        # Sin duplicados: ningun (ruta, linea, CWE) se repite y los ids son unicos.
        claves = [(f["path"], f["line"], f.get("cwe")) for f in filas if f.get("cwe")]
        self.assertEqual(len(claves), len(set(claves)))
        self.assertEqual(len({f["id"] for f in informe["findings"]}), len(informe["findings"]))
        # Semgrep da 12 resultados (11 filas: en C# v0 dos reglas caen en la misma linea y CWE) y Opengrep 16: 7 se unen, y todo lo de js y python es solo de Opengrep.
        self.assertEqual(len(filas), 11 + 16 - 7)
        solo_og = [f for f in filas if f["motores"] == ["opengrep"]]
        self.assertTrue(all(f["capability"] == "Flujo de datos" for f in solo_og))
        self.assertEqual(sum(f["path"].startswith(("js/", "python/")) for f in solo_og), 8)

    def test_identidad_estable_entre_corridas_y_ante_cambio_de_linea(self):
        a = self.analizar(semgrep=cargar("flujos.semgrep.sarif"), opengrep=cargar("flujos.opengrep.sarif"))
        b = self.analizar(opengrep=cargar("flujos.opengrep.sarif"), semgrep=cargar("flujos.semgrep.sarif"))
        self.assertEqual(sorted(f["id"] for f in filas_sast(a)), sorted(f["id"] for f in filas_sast(b)))
        movido = json.loads(cargar("flujos.opengrep.sarif"))
        for r in movido["runs"][0]["results"]:
            r["locations"][0]["physicalLocation"]["region"]["startLine"] += 30
        semgrep = json.loads(cargar("flujos.semgrep.sarif"))
        for r in semgrep["runs"][0]["results"]:
            r["locations"][0]["physicalLocation"]["region"]["startLine"] += 30
        c = self.analizar(semgrep=json.dumps(semgrep).encode(), opengrep=json.dumps(movido).encode())
        self.assertEqual(sorted(f["id"] for f in filas_sast(a)), sorted(f["id"] for f in filas_sast(c)))

    def test_sin_opengrep_quedan_solo_los_de_semgrep(self):
        informe = self.analizar(semgrep=cargar("flujos.semgrep.sarif"))
        filas = filas_sast(informe)
        self.assertEqual(len(filas), 11)
        self.assertTrue(all(f["motores"] == ["semgrep"] for f in filas))
        self.assertFalse([i for i in informe.get("issues", []) if "pasada" in i])


class FixturesCsharp(Base):
    def test_opengrep_sin_hallazgos_no_altera_las_filas_de_semgrep(self):
        solo = self.analizar(semgrep=cargar("csharp.semgrep.sarif"))
        ambos = self.analizar(semgrep=cargar("csharp.semgrep.sarif"), opengrep=cargar("csharp.opengrep.sarif"))
        self.assertEqual(sorted(f["id"] for f in filas_sast(solo)), sorted(f["id"] for f in filas_sast(ambos)))
        self.assertTrue(filas_sast(ambos))
        self.assertTrue(all(f["motores"] == ["semgrep"] for f in filas_sast(ambos)))

    def test_flujo_csharp_de_semgrep_y_de_opengrep_se_unen_en_una_fila(self):
        # Opengrep no encuentra nada en tests/fixtures_csharp (sus fuentes son distintas), asi que el caso comun de
        # C# sale de fixtures_flujos/csharp: la misma consulta vista por omega-csharp-sql-concatenado y por omega-flujo-csharp-sqli.
        informe = self.analizar(semgrep=cargar("flujos.semgrep.sarif"), opengrep=cargar("flujos.opengrep.sarif"))
        filas = [f for f in filas_sast(informe) if f["path"] == "csharp/caso_v1/RepositorioV1.cs"]
        self.assertEqual(len(filas), 1)
        self.assertEqual(filas[0]["motores"], ["opengrep", "semgrep"])


def sin_cwe(sarif: dict) -> dict:
    """Sin CWE una fila no entra en `unir_sast` y conserva la atribucion que trae el SARIF."""
    for regla in sarif["runs"][0]["tool"]["driver"]["rules"]:
        regla.pop("properties", None)
    return sarif


class EvidenciaHistorica(Base):
    def test_sarif_unido_con_omega_pasadas_sigue_leyendose(self):
        sarif = sin_cwe(json.loads(cargar("flujos.semgrep.sarif")))
        sarif["runs"][0]["properties"] = {"omegaPasadas": {"semgrep": "ok", "opengrep": "ok"}}
        for r in sarif["runs"][0]["results"]:
            r["properties"] = {"omegaEngines": ["opengrep", "semgrep"]}
        informe = self.analizar(semgrep=json.dumps(sarif).encode())
        filas = filas_sast(informe)
        self.assertEqual(len(filas), 12)
        self.assertFalse([i for i in informe.get("issues", []) if "pasada" in i])
        # Una fila sin CWE no se une con otras y conserva la atribucion del SARIF unido.
        suelta = [f for f in filas if f["path"] == "java/caso_s2/RepositorioS2.java"]
        self.assertEqual([f["motores"] for f in suelta], [["opengrep", "semgrep"]])

    def test_pasada_fallida_en_la_evidencia_historica_sigue_marcando_parcial(self):
        sarif = sin_cwe(json.loads(cargar("flujos.semgrep.sarif")))
        sarif["runs"][0]["properties"] = {"omegaPasadas": {"semgrep": "ok", "opengrep": "failed"}}
        informe = self.analizar(semgrep=json.dumps(sarif).encode())
        self.assertEqual(informe["status"], "parcial")

    def test_resultado_historico_sin_atribucion(self):
        sarif = sin_cwe(json.loads(cargar("flujos.semgrep.sarif")))
        sarif["runs"][0]["properties"] = {"omegaPasadas": {"semgrep": "ok", "opengrep": "ok"}}
        informe = self.analizar(semgrep=json.dumps(sarif).encode())
        suelta = [f for f in filas_sast(informe) if f["path"] == "java/caso_s2/RepositorioS2.java"]
        self.assertEqual([f["motores"] for f in suelta], [["semgrep/opengrep (sin atribución)"]])


if __name__ == "__main__":
    unittest.main()
