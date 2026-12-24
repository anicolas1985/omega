"""Gate OPA (especificación v1, §6): policies/omega_gate.rego desde el Core, el ejecutor de curl y el cliente CI."""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import patch
from urllib.parse import urlsplit

from omega import config, gate
from omega.curls import cliente, variables

RAIZ = Path(__file__).resolve().parents[1]
HAY_OPA = shutil.which(os.environ.get("OMEGA_OPA", "opa")) is not None


@unittest.skipUnless(HAY_OPA, "OPA no instalado (la CI lo instala con .github/actions/opa)")
class GateOpaTest(unittest.TestCase):
    def test_sonda_http_y_metadata_se_rechazan(self):
        motivos = gate.evaluar({"kind": "probe", "url": "http://169.254.169.254/latest", "host": "169.254.169.254", "allowlist": ["169.254.169.254"],
                                "timeout_s": 5, "headers": []})
        self.assertIn("la URL debe usar https://", motivos)
        self.assertTrue(any("169.254.0.0/16" in m for m in motivos), motivos)
        self.assertEqual(gate.codigo(motivos), gate.VIOLACION)

    def test_ejecutor_no_abre_red_si_el_gate_rechaza(self):
        pedido = {"metodo": "GET", "url": "http://127.0.0.1:9/", "cabeceras": [["Authorization", "Bearer abc"]]}
        with patch.object(cliente, "ejecutar", side_effect=AssertionError("no debía salir el pedido")):
            with self.assertRaises(cliente.ErrorCliente) as ctx:
                variables._con_gate(pedido, ["127.0.0.1:9"])
        self.assertEqual(ctx.exception.codigo, "politica")
        self.assertIn("https", str(ctx.exception))
        self.assertIn("Authorization", str(ctx.exception))

    def test_regla_bloqueante_rechaza_aunque_fail_on_sea_critica(self):
        informe = {"state": "succeeded", "status": "completa",
                   "findings": [{"severity": "media", "rule": "ogr-python-x", "regla_bloqueante": True, "estado_regla": "bloqueante"}]}
        self.assertEqual(gate.manifiesto(informe, "ev-1", "critica")["findings"][0]["regla_bloqueante"], True)
        decision = gate.decision(informe, "ev-1", "critica")
        self.assertEqual(decision["exit_code"], gate.VIOLACION)
        self.assertEqual(decision["deny"], ["regla bloqueante no cumple: ogr-python-x"])
        informe["findings"][0]["excepcion"] = {"id": "x"}
        self.assertEqual(gate.decision(informe, "ev-1", "critica")["exit_code"], gate.PASA)

    def test_cliente_ci_pasa_regla_bloqueante_al_manifiesto(self):
        spec = importlib.util.spec_from_file_location("omega_ci", RAIZ / "ops/omega/omega-ci.py")
        omega_ci = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(omega_ci)
        informe = {"state": "succeeded", "status": "completa",
                   "findings": [{"severity": "baja", "rule": "r", "regla_bloqueante": True}]}
        with patch.dict(os.environ, {"RUNNER_TEMP": self.enterContext(__import__("tempfile").TemporaryDirectory())}):
            self.assertEqual(omega_ci.gate(informe, "critica"), 2)

    def test_cliente_ci_usa_codigo_2_para_violacion(self):
        spec = importlib.util.spec_from_file_location("omega_ci", RAIZ / "ops/omega/omega-ci.py")
        omega_ci = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(omega_ci)
        rep = {"state": "succeeded", "status": "completa",
               "findings": [{"severity": "critica", "rule": "r"}]}
        with patch.dict(os.environ, {"RUNNER_TEMP": self.enterContext(__import__("tempfile").TemporaryDirectory())}):
            self.assertEqual(omega_ci.gate(rep, "alta"), 2)
            self.assertEqual(omega_ci.gate(rep, None), 0)
            self.assertTrue((Path(os.environ["RUNNER_TEMP"]) / "manifest.run.json").is_file())
        self.assertEqual(omega_ci.gate({**rep, "status": "parcial"}, "alta"), 1)

    def test_cliente_ci_avisa_si_corre_sin_fail_on(self):
        omega_ci = _cargar_ci()
        rep = {"state": "succeeded", "status": "completa", "findings": [{"severity": "critica", "rule": "r"}]}
        with patch.dict(os.environ, {"RUNNER_TEMP": self.enterContext(__import__("tempfile").TemporaryDirectory())}):
            with patch("sys.stderr", new_callable=__import__("io").StringIO) as err:
                self.assertEqual(omega_ci.gate(rep, None), 0)
            self.assertIn("sin --fail-on no se bloquea por severidad", err.getvalue())
            with patch("sys.stderr", new_callable=__import__("io").StringIO) as err:
                self.assertEqual(omega_ci.gate(rep, "alta"), 2)
            self.assertNotIn("--fail-on", err.getvalue())

    def test_decision_de_la_consola_coincide_con_el_cliente_ci(self):
        rep = {"state": "succeeded", "status": "completa", "findings": [{"severity": "critica", "rule": "r"}]}
        self.assertEqual(gate.decision(rep, "ev-x", "alta")["exit_code"], gate.VIOLACION)
        self.assertEqual(gate.decision({**rep, "findings": []}, "ev-x", "alta"), {"exit_code": gate.PASA, "deny": []})
        self.assertEqual(gate.decision({**rep, "state": "partial"}, "ev-x", "alta")["exit_code"], gate.ERROR_TECNICO)


def _cargar_ci():
    spec = importlib.util.spec_from_file_location("omega_ci", RAIZ / "ops/omega/omega-ci.py")
    omega_ci = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(omega_ci)
    return omega_ci


@unittest.skipUnless(HAY_OPA, "OPA no instalado (la CI lo instala con .github/actions/opa)")
class GatePoliticaAusenteTest(unittest.TestCase):
    """Un directorio sin la política hace que `opa eval` devuelva `{}` con código 0: nunca debe leerse como aprobado."""

    def _directorios(self):
        base = Path(self.enterContext(__import__("tempfile").TemporaryDirectory()))
        vacio = base / "vacio"
        vacio.mkdir()
        otro = base / "otro-paquete"
        otro.mkdir()
        (otro / "otra.rego").write_text("package otro.nombre\n\nimport rego.v1\n\ndeny contains \"x\" if false\n")
        sin_rego = base / "sin-rego"
        sin_rego.mkdir()
        (sin_rego / "notas.txt").write_text("no es una política\n")
        return [vacio, otro, sin_rego]

    def test_api_exige_resultado_de_la_politica(self):
        entrada = {"kind": "run", "fail_on": "alta", "findings": [{"severity": "critica", "rule": "r"}]}
        for carpeta in self._directorios():
            with self.subTest(carpeta=carpeta.name), patch.object(gate, "POLITICAS", carpeta):
                with self.assertRaises(gate.ErrorGate):
                    gate.evaluar(entrada)
                rep = {"state": "succeeded", "status": "completa", "findings": []}
                self.assertEqual(gate.decision(rep, "ev-x", "alta")["exit_code"], gate.ERROR_TECNICO)

    def test_cli_exige_resultado_de_la_politica(self):
        omega_ci = _cargar_ci()
        rep = {"state": "succeeded", "status": "completa", "findings": []}
        temporal = self.enterContext(__import__("tempfile").TemporaryDirectory())
        for carpeta in self._directorios():
            with self.subTest(carpeta=carpeta.name), patch.object(omega_ci, "POLITICAS", carpeta), \
                    patch.dict(os.environ, {"RUNNER_TEMP": temporal}):
                with self.assertRaises(OSError):
                    omega_ci.opa_deny({"kind": "run"})
                with self.assertRaises(OSError):
                    omega_ci.gate(rep, "alta")

    def test_variable_omega_politicas_a_carpeta_sin_rego(self):
        carpeta = self.enterContext(__import__("tempfile").TemporaryDirectory())
        codigo = ("import json; from omega import gate; "
                  "print(json.dumps(gate.decision({'state':'succeeded','status':'completa','findings':[]}, 'ev-x', 'alta')))")
        r = subprocess.run([sys.executable, "-c", codigo], cwd=RAIZ, capture_output=True, text=True, timeout=60,
                           env={**os.environ, "OMEGA_POLITICAS": carpeta})
        self.assertEqual(json.loads(r.stdout)["exit_code"], gate.ERROR_TECNICO, r.stdout + r.stderr)

    def test_salida_que_no_es_json_es_error_tecnico(self):
        falso = subprocess.CompletedProcess([], 0, stdout="no es json", stderr="")
        with patch.object(gate.subprocess, "run", return_value=falso):
            with self.assertRaises(gate.ErrorGate):
                gate.evaluar({"kind": "run"})
        omega_ci = _cargar_ci()
        with patch.object(omega_ci.subprocess, "run", return_value=falso):
            with self.assertRaises(OSError):
                omega_ci.opa_deny({"kind": "run"})

    def test_politica_vigente_sigue_aprobando_y_rechazando(self):
        self.assertEqual(gate.evaluar({"kind": "run", "fail_on": "alta", "findings": []}), [])
        self.assertTrue(gate.evaluar({"kind": "run", "fail_on": "alta", "findings": [{"severity": "critica", "rule": "r"}]}))


@unittest.skipUnless(HAY_OPA, "OPA no instalado (la CI lo instala con .github/actions/opa)")
class GateSeveridadTest(unittest.TestCase):
    def _motivos(self, umbral, severidad):
        hallazgo = {"rule": "r"} if severidad is None else {"severity": severidad, "rule": "r"}
        return gate.evaluar({"kind": "run", "fail_on": umbral, "findings": [hallazgo]})

    def test_indeterminada_cuenta_como_media(self):
        self.assertTrue(self._motivos("media", "indeterminada"))
        self.assertTrue(self._motivos("baja", "indeterminada"))
        self.assertEqual(self._motivos("alta", "indeterminada"), [])

    def test_indeterminada_en_la_ruta_del_cliente_ci(self):
        omega_ci = _cargar_ci()
        rep = {"state": "succeeded", "status": "completa", "findings": [{"severity": "indeterminada", "rule": "r"}]}
        with patch.dict(os.environ, {"RUNNER_TEMP": self.enterContext(__import__("tempfile").TemporaryDirectory())}):
            self.assertEqual(omega_ci.gate(rep, "media"), 2)
            self.assertEqual(omega_ci.gate(rep, "alta"), 0)

    def test_variantes_de_escritura(self):
        for severidad in ("critical", "Alta", "HIGH", "CRITICA"):
            with self.subTest(severidad=severidad):
                self.assertTrue(self._motivos("alta", severidad))
        self.assertEqual(self._motivos("alta", "LOW"), [])

    def test_severidad_desconocida_o_ausente_no_se_aprueba_en_silencio(self):
        self.assertTrue(self._motivos("media", "rarisima"))
        self.assertTrue(self._motivos("media", None))

    def test_informativa_no_bloquea(self):
        self.assertEqual(self._motivos("baja", "informativa"), [])


@unittest.skipUnless(HAY_OPA, "OPA no instalado (la CI lo instala con .github/actions/opa)")
class GateAliasGitTest(unittest.TestCase):
    TIPOS = ("git", "github", "gitlab", "bitbucket", "azure-devops-git")

    def test_todos_los_tipos_git_exigen_alias(self):
        for tipo in self.TIPOS:
            with self.subTest(tipo=tipo):
                base = {"kind": "run", "sourceType": tipo, "findings": []}
                self.assertEqual(gate.evaluar(base), ["fuente git* sin secretAliasUsed"])
                self.assertEqual(gate.evaluar({**base, "secretAliasUsed": "git-corp-ro"}), [])

    def test_fuente_anonima_se_permite_a_proposito(self):
        for tipo in self.TIPOS:
            with self.subTest(tipo=tipo):
                base = {"kind": "run", "sourceType": tipo, "findings": [], "secretAliasUsed": "anónimo"}
                self.assertEqual(gate.evaluar(base), [])
        for invalido in ("", None):
            with self.subTest(valor=invalido):
                self.assertEqual(gate.evaluar({"kind": "run", "sourceType": "github", "findings": [], "secretAliasUsed": invalido}),
                                 ["fuente git* sin secretAliasUsed"])

    def test_la_lista_de_la_politica_coincide_con_git_source(self):
        import re
        from omega.web import git_source
        texto = (RAIZ / "policies/omega_gate.rego").read_text()
        en_politica = set(re.findall(r'"([a-z-]+)"', re.search(r"tipos_git := \{([^}]*)\}", texto).group(1)))
        self.assertEqual(en_politica, set(self.TIPOS))
        self.assertLessEqual(set(git_source.PROVIDERS), en_politica)


@unittest.skipUnless(HAY_OPA, "OPA no instalado (la CI lo instala con .github/actions/opa)")
class GateHostTest(unittest.TestCase):
    def _motivos(self, url, permitidos):
        return gate.evaluar(variables.entrada_gate({"url": url}, permitidos))

    def test_el_host_del_gate_es_el_de_urlsplit(self):
        for url in ("https://evil.com?@ok.example/", "https://evil.com#@ok.example/"):
            with self.subTest(url=url):
                self.assertEqual(variables.entrada_gate({"url": url}, ["ok.example"])["host"], "evil.com")
                motivos = self._motivos(url, ["ok.example"])
                self.assertIn("host evil.com fuera de la lista permitida", motivos)
        self.assertEqual(self._motivos("https://ok.example/salud", ["ok.example"]), [])

    def test_sin_host_parseado_no_se_aprueba(self):
        motivos = gate.evaluar({"kind": "probe", "url": "https://ok.example/", "allowlist": ["ok.example"],
                                "timeout_s": 5, "headers": []})
        self.assertIn("URL inválida: falta el host parseado", motivos)

    def test_rangos_reservados_se_bloquean(self):
        base = variables.entrada_gate({"url": "https://ok.example/"}, ["ok.example"])
        for ip in ("192.0.0.8", "198.18.0.1", "198.19.255.255", "224.0.0.1", "240.0.0.1"):
            with self.subTest(ip=ip):
                self.assertTrue(any("en red bloqueada" in m for m in gate.evaluar({**base, "resolved_ips": [ip]})))
        self.assertEqual(gate.evaluar({**base, "resolved_ips": ["93.184.216.34"]}), [])


@unittest.skipUnless(HAY_OPA, "OPA no instalado (la CI lo instala con .github/actions/opa)")
class GateInternosTest(unittest.TestCase):
    """OMEGA_DESTINOS_INTERNOS llega a la política: exceptúa solo al host declarado y solo de RFC1918."""

    def _motivos(self, url, internos):
        with mock.patch.object(config, "DESTINOS_INTERNOS", tuple(internos)), \
                mock.patch.object(config, "GITLAB_HOST", "gitlab.com"):
            return gate.evaluar(variables.entrada_gate({"url": url}, [urlsplit(url).hostname]))

    def test_la_entrada_lleva_los_internos_declarados(self):
        with mock.patch.object(config, "DESTINOS_INTERNOS", ("10.1.2.3", "intra.local")), \
                mock.patch.object(config, "GITLAB_HOST", "git.corp:8443"):
            entrada = variables.entrada_gate({"url": "https://10.1.2.3/"}, ["10.1.2.3"])
        self.assertEqual(entrada["internal_hosts"], ["10.1.2.3", "intra.local", "git.corp"])

    def test_interno_declarado_pasa_y_no_declarado_no(self):
        self.assertEqual(self._motivos("https://10.1.2.3/", ["10.1.2.3"]), [])
        self.assertTrue(any("en red bloqueada" in m for m in self._motivos("https://10.1.2.3/", [])))
        self.assertTrue(any("en red bloqueada" in m for m in self._motivos("https://10.1.2.3/", ["10.9.9.9"])))

    def test_loopback_y_metadata_siguen_bloqueados_aun_declarados(self):
        for ip in ("127.0.0.1", "169.254.169.254"):
            with self.subTest(ip=ip):
                self.assertTrue(any("en red bloqueada" in m for m in self._motivos(f"https://{ip}/", [ip])))

    def test_http_sigue_rechazado_aun_declarado(self):
        self.assertIn("la URL debe usar https://", self._motivos("http://10.1.2.3/", ["10.1.2.3"]))


@unittest.skipUnless(HAY_OPA, "OPA no instalado (la CI lo instala con .github/actions/opa)")
class GateSecretosTest(unittest.TestCase):
    def test_defectdojo_con_secreto_se_rechaza(self):
        motivos = gate.evaluar({"kind": "run", "defectdojo": {"d": "AKIAABCDEFGHIJKLMNOP"}})
        self.assertEqual(motivos, ["secreto en claro en defectdojo"])

    def test_no_existe_regla_de_logs(self):
        # Nadie le pasa logs al gate: la regla se quitó en vez de dejarla como control aparente.
        motivos = gate.evaluar({"kind": "run", "logs": ["ghp_0123456789abcdefghijABCDEFGHIJ0123456789"]})
        self.assertFalse([m for m in motivos if "logs" in m], motivos)


class GateSinOpaTest(unittest.TestCase):
    def test_sin_opa_es_error_tecnico_y_no_aprueba(self):
        with patch.object(gate, "OPA", "/no/existe/opa"):
            with self.assertRaises(gate.ErrorGate):
                gate.evaluar({"kind": "probe"})
            with patch.object(cliente, "ejecutar", side_effect=AssertionError("no debía salir el pedido")):
                with self.assertRaises(cliente.ErrorCliente) as ctx:
                    variables._con_gate({"url": "https://ejemplo.com/"}, ["ejemplo.com"])
        self.assertEqual(ctx.exception.codigo, "politica")
        rep = {"state": "succeeded", "status": "completa", "findings": []}
        with patch.object(gate, "OPA", "/no/existe/opa"):
            self.assertEqual(gate.decision(rep, "ev-x", "alta")["exit_code"], gate.ERROR_TECNICO)


if __name__ == "__main__":
    unittest.main()
