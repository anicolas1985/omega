"""1.5.0: zizmor (workflows de GitHub Actions) y GuardDog (código malicioso)."""
import unittest
from pathlib import Path

from escaner import normalizar
from escaner.carriles import SIN_GUARDDOG, SIN_WORKFLOWS, Contexto, grupos_sugeridos, planificar
from escaner.deteccion import Deteccion
from escaner.errores import SalidaIlegible


def det(lenguajes=(), marcos=()):
    return Deteccion(tuple(lenguajes), (), (), (), False, 0, False, tuple(marcos))


CTX = Contexto(repo=Path("/r"), salidas=Path("/s"), reglas_datos=Path("/d"), timeout=60, actualizar_bases=False,
               grupos=frozenset({"practicas", "malicioso"}))


def carriles(d, grupos=CTX.grupos):
    corren, no_corren = planificar(Contexto(**{**CTX.__dict__, "grupos": frozenset(grupos)}), d)
    return {c.nombre: c for c in corren}, {r.nombre: r.motivo for r in no_corren}


class Planificacion(unittest.TestCase):
    def test_zizmor_solo_con_workflows_y_sin_red(self):
        corren, _ = carriles(det(marcos=("github_actions",)))
        argv = corren["zizmor"].argv
        self.assertIn("--offline", argv)
        self.assertEqual(argv[argv.index("--format") + 1], "sarif")
        self.assertTrue({10, 11, 12, 13, 14} <= corren["zizmor"].codigos_ok, "encontrar algo no es un fallo")
        _, no_corren = carriles(det(marcos=("gitlab_ci",)))
        self.assertEqual(no_corren["zizmor"], SIN_WORKFLOWS)
        _, no_corren = carriles(det(marcos=("github_actions",)), {"sca"})
        self.assertIn("no se eligió", no_corren["zizmor"])

    def test_guarddog_revisa_la_carpeta_sin_bajar_dependencias(self):
        for lenguajes, ecosistema in ((("python", "javascript"), "npm"), (("python",), "pypi"), (("golang",), "go"),
                                      (("java", "ruby"), "rubygems")):
            corren, _ = carriles(det(lenguajes))
            self.assertEqual(corren["guarddog"].argv[1:4], (ecosistema, "scan", "/r"), lenguajes)
            self.assertNotIn("verify", corren["guarddog"].argv)
        _, no_corren = carriles(det(("java",)))
        self.assertEqual(no_corren["guarddog"], SIN_GUARDDOG)
        self.assertIn("malicioso", grupos_sugeridos(det(("python",))))
        self.assertNotIn("malicioso", grupos_sugeridos(det(("java",))))


class Zizmor(unittest.TestCase):
    def sarif(self, *resultados):
        return {"runs": [{"results": list(resultados)}]}

    def resultado(self, severidad, confianza, uri=".github/workflows/a.yml", linea=7, regla="zizmor/unpinned-uses"):
        return {"ruleId": regla, "message": {"text": "unpinned action reference"},
                "properties": {"zizmor/severity": severidad, "zizmor/confidence": confianza},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": linea}}}]}

    def test_severidad_y_confianza(self):
        hs = normalizar.desde_zizmor(self.sarif(self.resultado("High", "High"), self.resultado("High", "Low"),
                                                self.resultado("Informational", "Low"), self.resultado("raro", "")), "/r")
        self.assertEqual([h.severidad for h in hs], ["alta", "media", "info", "media"])
        self.assertEqual({(h.tipo, h.herramientas, h.archivo, h.linea) for h in hs},
                         {("iac", ("zizmor",), ".github/workflows/a.yml", 7)})

    def test_rutas_absolutas_y_salidas_raras(self):
        hs = normalizar.desde_zizmor(self.sarif(self.resultado("Medium", "High", uri="file:///trabajo/repo/.github/x.yml"),
                                                {"message": {"text": "sin regla"}}, "basura"), "/trabajo/repo")
        self.assertEqual([h.archivo for h in hs], [".github/x.yml"])
        self.assertEqual(normalizar.desde_zizmor(None, "/r"), [])
        with self.assertRaises(SalidaIlegible):
            normalizar.desde_zizmor([], "/r")


class GuardDog(unittest.TestCase):
    def test_solo_amenazas_con_su_severidad(self):
        datos = {"results": {
            "threat-network-exfiltration": [{"location": "setup.py:10", "code": "SECRETO-NO", "message": "Detects URLs"}],
            "threat-runtime-obfuscation-base64exec": [{"location": "src/a/b.js:4", "message": "base64 exec"},
                                                      {"location": "sin_linea.py", "message": "x"}],
            "capability-network-outbound": [{"location": "app.py:1", "message": "outbound"}],
            "threat-filesystem-destruction": {}},
            "risks": [{"threat_rule": "threat-network-exfiltration", "severity": "medium"},
                      {"threat_rule": "threat-network-exfiltration", "severity": "critical"}]}
        hs = normalizar.desde_guarddog(datos, "/r")
        por_lugar = {(h.archivo, h.linea): h for h in hs}
        self.assertEqual(set(por_lugar), {("setup.py", 10), ("src/a/b.js", 4), ("sin_linea.py", 0)})
        self.assertEqual(por_lugar[("setup.py", 10)].severidad, "critica", "se queda con el riesgo más alto")
        self.assertEqual(por_lugar[("src/a/b.js", 4)].severidad, "alta", "sin riesgo informado: alta")
        self.assertTrue(all(h.regla.startswith("guarddog/threat-") and h.tipo == "sast" for h in hs))
        self.assertNotIn("SECRETO-NO", " ".join(h.titulo for h in hs), "el código no se copia")

    def test_salidas_raras(self):
        self.assertEqual(normalizar.desde_guarddog(None, "/r"), [])
        self.assertEqual(normalizar.desde_guarddog({"results": "x", "risks": "y"}, "/r"), [])
        with self.assertRaises(SalidaIlegible):
            normalizar.desde_guarddog([], "/r")


if __name__ == "__main__":
    unittest.main()
