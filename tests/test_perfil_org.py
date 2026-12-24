import contextlib
import copy
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from omega import config, engines, perfil_org

AQUI = Path(__file__).resolve().parent
PERFIL = AQUI / "fixtures_org" / "reglas_org.yml"
RUIDOSO = AQUI.parent / "motores" / "semgrep" / "reglas-ruidosas.yml"
MUESTRAS_RUIDOSO = AQUI / "fixtures_ruidoso"


def perfil():
    return json.loads(PERFIL.read_text())


def codificar(doc):
    return json.dumps(doc).encode()


def errores(doc):
    with unittest.TestCase().assertRaises(perfil_org.PerfilInvalido) as ctx:
        perfil_org.validar(doc if isinstance(doc, bytes) else codificar(doc))
    return " | ".join(ctx.exception.errores)


class Validacion(unittest.TestCase):
    def test_perfil_valido(self):
        self.assertEqual(len(perfil_org.validar(PERFIL.read_bytes())["rules"]), 1)

    def test_rechaza_tamano_excesivo(self):
        self.assertIn("máximo", errores(b" " * (perfil_org.MAX_BYTES + 1)))

    def test_rechaza_demasiadas_reglas(self):
        doc = perfil()
        regla = doc["rules"][0]
        doc["rules"] = [dict(regla, id=f"org.regla-{i}") for i in range(perfil_org.MAX_REGLAS + 1)]
        self.assertIn("máximo", errores(doc))

    def test_rechaza_json_invalido_y_claves_repetidas(self):
        self.assertIn("JSON", errores(b"rules: [ {id: x} ]"))
        self.assertIn("repetida", errores(b'{"rules": [], "rules": []}'))

    def test_rechaza_estructura_incorrecta(self):
        self.assertIn("única clave", errores({"rules": [], "otra": 1}))
        self.assertIn("única clave", errores([1]))
        self.assertIn("al menos una", errores({"rules": []}))

    def test_rechaza_claves_no_permitidas(self):
        for clave, valor in (("fix", "x"), ("fix-regex", {"regex": "a", "replacement": "b"}),
                             ("pattern-regex", "a"), ("paths", {"include": ["*"]}),
                             ("options", {"taint_assume_safe_functions": True}), ("extra", 1)):
            doc = perfil()
            doc["rules"][0][clave] = valor
            self.assertIn("clave no permitida", errores(doc), clave)

    def test_rechaza_claves_prohibidas_dentro_de_patrones(self):
        for clave in ("pattern-regex", "metavariable-comparison", "metavariable-pattern", "fix", "otra"):
            doc = perfil()
            doc["rules"][0]["pattern-sources"].append({clave: "x"})
            self.assertIn("clave no permitida", errores(doc), clave)

    def test_rechaza_id_sin_prefijo_o_repetido(self):
        doc = perfil()
        doc["rules"][0]["id"] = "omega-negocio-falsa"
        self.assertIn("org.", errores(doc))
        doc = perfil()
        doc["rules"].append(copy.deepcopy(doc["rules"][0]))
        self.assertIn("repetido", errores(doc))

    def test_rechaza_lenguaje_severidad_y_modo(self):
        doc = perfil()
        doc["rules"][0]["languages"] = ["generic"]
        self.assertIn("languages", errores(doc))
        doc = perfil()
        doc["rules"][0]["severity"] = "CRITICAL"
        self.assertIn("severity", errores(doc))
        doc = perfil()
        doc["rules"][0]["mode"] = "join"
        self.assertIn("mode", errores(doc))

    def test_rechaza_regla_taint_incompleta_o_mezclada(self):
        doc = perfil()
        del doc["rules"][0]["pattern-sinks"]
        self.assertIn("obligatorio", errores(doc))
        doc = perfil()
        doc["rules"][0]["pattern"] = "x"
        self.assertIn("no se usa en reglas taint", errores(doc))

    def test_rechaza_regex_peligrosa(self):
        for regex in ("^(a+)+$", "(\\w*)*x", "(?=a)b", "(a)\\1", "[", "a" * (perfil_org.MAX_REGEX + 1)):
            doc = perfil()
            doc["rules"][0]["pattern-sources"].append(
                {"patterns": [{"pattern": "$X"}, {"metavariable-regex": {"metavariable": "$X", "regex": regex}}]})
            self.assertIn("regex", errores(doc), regex)

    def test_acepta_regex_simple(self):
        doc = perfil()
        doc["rules"][0]["pattern-sources"].append(
            {"patterns": [{"pattern": "$X.leer(...)"},
                          {"metavariable-regex": {"metavariable": "$X", "regex": "^(Entrada|Param)$"}}]})
        perfil_org.validar(codificar(doc))

    def test_rechaza_patron_largo_y_anidamiento_excesivo(self):
        doc = perfil()
        doc["rules"][0]["pattern-sources"][0]["pattern"] = "a" * (perfil_org.MAX_PATRON + 1)
        self.assertIn("supera", errores(doc))
        nodo = {"pattern": "x"}
        for _ in range(perfil_org.MAX_PROFUNDIDAD + 2):
            nodo = {"pattern-either": [nodo]}
        doc = perfil()
        doc["rules"][0]["pattern-sources"] = [nodo]
        self.assertIn("anidamiento", errores(doc))

    def test_rechaza_demasiados_patrones_por_regla(self):
        doc = perfil()
        doc["rules"][0]["pattern-sources"] = [{"pattern": f"f{i}(...)"} for i in range(perfil_org.MAX_NODOS_POR_REGLA + 5)]
        self.assertIn("supera", errores(doc))

    def test_rechaza_metadata_ajena(self):
        doc = perfil()
        doc["rules"][0]["metadata"]["shortlink"] = "x"
        self.assertIn("metadata", errores(doc))


class Carga(unittest.TestCase):
    def test_preparar_sin_perfil_entrega_archivo_sin_reglas(self):
        self.assertEqual(json.loads(perfil_org.preparar(None)), {"rules": []})

    def test_preparar_entrega_el_perfil_valido_tal_cual(self):
        self.assertEqual(perfil_org.preparar(PERFIL), PERFIL.read_bytes())

    def test_preparar_con_perfil_invalido_no_rompe_y_explica(self):
        with tempfile.TemporaryDirectory() as tmp:
            malo = Path(tmp) / "reglas_org.yml"
            malo.write_text('{"rules": [{"id": "x", "fix": "y"}]}')
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                salida = perfil_org.preparar(malo)
                (Path(tmp) / "enlace").symlink_to(malo)
                enlace = perfil_org.preparar(Path(tmp) / "enlace")
                ausente = perfil_org.preparar(Path(tmp) / "no-existe")
            for resultado in (salida, enlace, ausente):
                self.assertEqual(json.loads(resultado), {"rules": []})
            self.assertIn("rechazado", err.getvalue())
            self.assertIn("fix: clave no permitida", err.getvalue().replace("rules[0].", ""))


class Comando(unittest.TestCase):
    def test_sin_activar_el_comando_no_cambia(self):
        base = engines.scan_command("semgrep", {"sast"})
        with mock.patch.object(config, "REGLAS_ORG", None), mock.patch.object(config, "TAINT_RUIDOSO", False):
            self.assertEqual(engines.scan_command("semgrep", {"sast"}), base)
        self.assertNotIn("/salida/reglas_org.yml", base)
        self.assertNotIn("/salida/reglas_ruidosas.yml", base)

    def test_perfil_y_ruidoso_se_suman_como_configs_extra(self):
        with mock.patch.object(config, "REGLAS_ORG", Path("/etc/omega/reglas_org.yml")), \
                mock.patch.object(config, "TAINT_RUIDOSO", True):
            cmd = engines.scan_command("semgrep", {"sast", "data-rules"})
            solo_datos = engines.scan_command("semgrep", {"data-rules"})
        for ruta in ("/salida/reglas_org.yml", "/salida/reglas_ruidosas.yml", "/salida/reglas_omega.yml",
                     "/salida/reglas_datos.yaml"):
            self.assertIn(ruta, cmd)
        self.assertEqual(cmd.count("--config"), 4)
        for i, valor in enumerate(cmd):
            if valor == "--config":
                self.assertTrue(cmd[i + 1].startswith(("/salida/", "/reglas/")))
        self.assertNotIn("/salida/reglas_org.yml", solo_datos)


@unittest.skipUnless(shutil.which("semgrep"), "semgrep no instalado")
class ConSemgrep(unittest.TestCase):
    def correr(self, configs, carpeta):
        cmd = ["semgrep", "scan"]
        for c in configs:
            cmd += ["--config", str(c)]
        r = subprocess.run(cmd + ["--json", "--metrics", "off", "--disable-version-check", "--quiet", str(carpeta)],
                           capture_output=True, text=True, timeout=300)
        datos = json.loads(r.stdout)
        self.assertEqual(datos["errors"], [])
        return {(Path(x["path"]).name, x["start"]["line"], x["check_id"].split(".")[-1])
                for x in datos["results"]}

    def test_perfil_valido_produce_hallazgos_reales(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(AQUI / "fixtures_org" / "Reporte.java", tmp)
            perfil_org.validar(PERFIL.read_bytes())
            vistos = self.correr([PERFIL], tmp)
        self.assertEqual(vistos, {("Reporte.java", 4, "sql-envoltorio-propio")})

    def test_perfil_vacio_no_cambia_el_escaneo_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            vacio = Path(tmp) / "vacio.yml"
            vacio.write_bytes(perfil_org.VACIO)
            codigo = Path(tmp) / "src"
            codigo.mkdir()
            shutil.copy(AQUI / "fixtures_org" / "Reporte.java", codigo)
            self.assertEqual(self.correr([vacio], codigo), set())

    def test_ruidoso_detecta_parametros_publicos_y_no_lo_seguro(self):
        esperado = set()
        for archivo in MUESTRAS_RUIDOSO.iterdir():
            for n, linea in enumerate(archivo.read_text().splitlines(), 1):
                if "// ESPERA " in linea:
                    esperado.add((archivo.name, n, linea.split("// ESPERA ")[1].strip()))
        self.assertEqual(len(esperado), 3)
        with tempfile.TemporaryDirectory() as tmp:
            for f in MUESTRAS_RUIDOSO.iterdir():
                shutil.copy(f, tmp)
            self.assertEqual(self.correr([RUIDOSO], tmp), esperado)

    def test_reglas_ruidosas_declaran_baja_confianza(self):
        texto = RUIDOSO.read_text()
        for bloque in texto.split("\n  - id: ")[1:]:
            self.assertIn("confidence: LOW", bloque)
            self.assertIn("modo: ruidoso", bloque)


if __name__ == "__main__":
    unittest.main()
