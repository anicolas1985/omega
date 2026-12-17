import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from omega import config, engines, extended
from omega.web import backlog, deteccion

RAIZ = Path(__file__).resolve().parent.parent
MUESTRAS = Path(__file__).resolve().parent / "fixtures_nuget"
_spec = importlib.util.spec_from_file_location("nuget_motor", RAIZ / "motores" / "adicionales" / "nuget.py")
nuget = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nuget)

RUTAS_CSHARP = ["App.csproj", "Program.cs"]


def reglas(carpeta):
    return {(h["rule"], h["path"], h["package"]) for h in nuget.scan(MUESTRAS / carpeta)}


class MotorNuget(unittest.TestCase):
    def test_proyecto_limpio_sin_falsos_positivos(self):
        self.assertEqual(nuget.scan(MUESTRAS / "limpio"), [])

    def test_detecta_las_senales_del_proyecto_malicioso(self):
        vistos = reglas("malicioso")
        esperado = {
            ("nuget/fuente-sin-tls", "nuget.config", ""),
            ("nuget/fuente-no-oficial", "nuget.config", ""),
            ("nuget/sin-source-mapping", "nuget.config", ""),
            ("nuget/version-flotante", "src/App/App.csproj", "Newtonsoft.Json"),
            ("nuget/version-rango-abierto", "src/App/App.csproj", "Serilog"),
            ("nuget/posible-typosquatting", "src/App/App.csproj", "Newtonsoft.Jsom"),
            ("nuget/posible-typosquatting", "src/App/App.csproj", "Mircosoft.Extensions.Logging"),
            ("nuget/sin-version", "src/App/App.csproj", "Dapper"),
            ("nuget/target-ejecuta-comando", "src/App/App.csproj", ""),
            ("nuget/exec-descarga", "src/App/App.csproj", ""),
            ("nuget/sin-lockfile", "src/App/App.csproj", ""),
            ("nuget/script-instalacion", "vendor/Paquete/tools/install.ps1", ""),
        }
        self.assertEqual(esperado - vistos, set())

    def test_forma_del_hallazgo_cumple_el_contrato(self):
        for h in nuget.scan(MUESTRAS / "malicioso"):
            self.assertTrue(h["rule"].startswith("nuget/"))
            self.assertTrue(all(isinstance(h[k], str) for k in ("message", "severity", "path")))
            self.assertIsInstance(h["line"], int)
            self.assertIsNone(h["fixed"])
            self.assertIsNone(h["cve"])
        json.dumps(nuget.scan(MUESTRAS / "malicioso"))

    def test_distancia_y_umbrales(self):
        self.assertEqual(nuget.distancia("ab", "ba"), 1)
        self.assertEqual(nuget.distancia("kitten", "sitting"), 3)
        populares = {"newtonsoft.json": "Newtonsoft.Json"}
        self.assertIsNone(nuget.parecido_a("Newtonsoft.Json", populares))
        self.assertEqual(nuget.parecido_a("Newtonsoft.Jsno", populares), "Newtonsoft.Json")
        self.assertIsNone(nuget.parecido_a("Otra.Cosa.Distinta", populares))

    def test_rechaza_xml_con_dtd_y_no_lo_expande(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "App.csproj").write_text(
                '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><Project><ItemGroup>'
                '<PackageReference Include="Newtonsoft.Jsom" Version="1.*"/></ItemGroup></Project>')
            h = nuget.scan(Path(tmp))
        self.assertEqual([x["rule"] for x in h], ["nuget/xml-con-dtd"])

    def test_omite_carpetas_de_compilacion_y_enlaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "obj").mkdir()
            (raiz / "obj" / "X.csproj").write_text('<Project><ItemGroup><PackageReference Include="A" Version="*"/></ItemGroup></Project>')
            (raiz / "L.csproj").symlink_to(raiz / "obj" / "X.csproj")
            self.assertEqual(nuget.scan(raiz), [])

    def test_central_package_management_aporta_la_version(self):
        self.assertFalse(any(h["rule"] == "nuget/sin-version" for h in nuget.scan(MUESTRAS / "limpio")))


class CableadoNuget(unittest.TestCase):
    def test_registro_del_motor(self):
        self.assertEqual(extended.CATALOG["nuget"][1], "Paquetes sospechosos")
        self.assertEqual(extended.LANGUAGES["nuget"], {"csharp"})
        self.assertEqual(engines.CONTRACTS["nuget"]["command"], ["/opt/omega-scan", "nuget"])
        self.assertRegex(extended.images()["nuget"], "^" + re.escape(config.REGISTRY) + r"/omega-v2-nuget@sha256:[0-9a-f]{64}$")
        self.assertIn("nuget", engines.enabled_names())

    def test_release_manifest_tolera_el_motor_deshabilitado(self):
        with mock.patch.object(extended, "LOCK", Path("/inexistente")), \
                mock.patch.object(extended, "images", return_value={}):
            self.assertNotIn("nuget", engines.enabled_names())
            engines.release_manifest()

    def test_con_lock_simulado_el_motor_se_habilita(self):
        digest = config.REGISTRY + "/omega-v2-nuget@sha256:" + "a" * 64
        with mock.patch.object(extended, "LOCK", Path("/inexistente")), \
                mock.patch.object(extended, "images", return_value={"nuget": digest}):
            self.assertIn("nuget", engines.enabled_names())
            self.assertEqual(engines.enabled_images()["nuget"], digest)
            engines.release_manifest()

    def _brechas(self, habilitados):
        perfil = deteccion.detectar(RUTAS_CSHARP, {})
        with mock.patch.object(engines, "enabled_names", return_value=habilitados):
            return backlog.missing(perfil, RUTAS_CSHARP, {"nuget"})

    def test_backlog_con_y_sin_nuget(self):
        self.assertIn(("Paquetes sospechosos", "csharp"), self._brechas(["semgrep"]))
        self.assertNotIn(("Paquetes sospechosos", "csharp"), self._brechas(["semgrep", "nuget"]))

    def test_no_cambia_otros_lenguajes(self):
        rutas = ["requirements.txt", "app.py"]
        perfil = deteccion.detectar(rutas, {})
        with mock.patch.object(engines, "enabled_names", return_value=["semgrep", "guarddog"]):
            self.assertEqual(backlog.missing(perfil, rutas, {"guarddog", "nuget"}), [])


if __name__ == "__main__":
    unittest.main()
