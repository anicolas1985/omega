"""Escaneo único: URLs y servidores permitidos, clonado sin dejar el token, cola de pedidos y web."""
import importlib
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from escaner import clonado
from escaner.carriles import Contexto, grupos_sugeridos, interpretar_grupos, planificar
from escaner.clonado import SERVIDORES_POR_DEFECTO, ErrorOrigen, interpretar_url
from escaner.deteccion import Deteccion

SECRETO = "ghp_SECRETO_DE_PRUEBA_123"


def det(lenguajes=(), tecnologias=()):
    return Deteccion(tuple(lenguajes), tuple(tecnologias), (), (), False, 10, False)


class Urls(unittest.TestCase):
    def test_validas_por_proveedor(self):
        casos = {
            ("github", "https://github.com/mi-org/pagos-api.git/"): "https://github.com/mi-org/pagos-api",
            ("gitlab", "https://gitlab.com/grupo/sub/pagos"): "https://gitlab.com/grupo/sub/pagos",
            ("codecommit", "https://git-codecommit.us-east-1.amazonaws.com/v1/repos/pagos"):
                "https://git-codecommit.us-east-1.amazonaws.com/v1/repos/pagos",
        }
        for (proveedor, url), esperada in casos.items():
            self.assertEqual(interpretar_url(proveedor, url, SERVIDORES_POR_DEFECTO).url, esperada)

    def test_rechaza_lo_peligroso(self):
        malas = [
            ("github", "http://github.com/a/b"), ("github", "https://u:p@github.com/a/b"),
            ("github", "https://evil.com/a/b"), ("github", "https://github.com.evil.com/a/b"),
            ("github", "https://github.com/a/b?x=1"), ("github", "https://github.com/a/../b"),
            ("github", "https://github.com/a/b/c"), ("gitlab", "https://gitlab.com/g/r/-/tree/main"),
            ("codecommit", "https://git-codecommit.us-east-1.amazonaws.com/v2/x"),
            ("github", "file:///etc/passwd"), ("github", "https://github.com:22/a/b"), ("otro", "https://github.com/a/b"),
        ]
        for proveedor, url in malas:
            with self.subTest(url=url), self.assertRaises(ErrorOrigen):
                interpretar_url(proveedor, url, SERVIDORES_POR_DEFECTO)

    def test_servidor_con_comodin_y_puerto(self):
        self.assertTrue(clonado.servidor_permitido("git-codecommit.sa-east-1.amazonaws.com", SERVIDORES_POR_DEFECTO))
        self.assertFalse(clonado.servidor_permitido("x.git-codecommit.sa-east-1.amazonaws.com", SERVIDORES_POR_DEFECTO))
        self.assertTrue(clonado.servidor_permitido("git.local:8443", ["git.local:8443"]))
        self.assertFalse(clonado.servidor_permitido("git.local", ["git.local:8443"]))

    def test_ref_y_subcarpeta(self):
        self.assertEqual(clonado.validar_ref(" release/1.2 "), "release/1.2")
        for mala in ("-x", "a..b", "a b", "x.lock", "a//b"):
            with self.subTest(ref=mala), self.assertRaises(ErrorOrigen):
                clonado.validar_ref(mala)
        self.assertEqual(clonado.validar_subcarpeta("/servicios/pagos/"), "servicios/pagos")
        with self.assertRaises(ErrorOrigen):
            clonado.validar_subcarpeta("../afuera")


class ClonadoSinDejarElToken(unittest.TestCase):
    def test_el_token_no_va_en_los_argumentos_y_la_cabecera_es_solo_para_ese_servidor(self):
        origen = interpretar_url("gitlab", "https://gitlab.com/g/r", SERVIDORES_POR_DEFECTO)
        llamadas = []

        def correr(argv, **kwargs):
            llamadas.append((argv, kwargs["env"]))
            salida = "a" * 40 if argv[1] == "rev-parse" else f"remote: usando {SECRETO}"
            return mock.Mock(returncode=0, stdout=salida, stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            commit = clonado.clonar(origen, Path(tmp) / "r", "oauth2", SECRETO, avisar=lambda _: None, correr=correr)
        self.assertEqual(commit, "a" * 40)
        self.assertEqual(llamadas[0][0][-2], "https://gitlab.com/g/r.git")
        for argv, entorno in llamadas:
            self.assertNotIn(SECRETO, " ".join(argv))
            claves = {entorno[f"GIT_CONFIG_KEY_{i}"]: entorno[f"GIT_CONFIG_VALUE_{i}"]
                      for i in range(int(entorno["GIT_CONFIG_COUNT"]))}
            self.assertIn("http.https://gitlab.com/.extraheader", claves)
            self.assertNotIn("http.extraheader", claves)
            self.assertEqual(entorno["GIT_ALLOW_PROTOCOL"], "https")

    def test_los_errores_de_git_salen_enmascarados(self):
        origen = interpretar_url("github", "https://github.com/a/b", SERVIDORES_POR_DEFECTO)

        def correr(argv, **kwargs):
            return mock.Mock(returncode=128, stdout="", stderr=f"fatal: rechazado {SECRETO}")

        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ErrorOrigen) as error:
            clonado.clonar(origen, Path(tmp) / "r", "", SECRETO, avisar=lambda _: None, correr=correr)
        self.assertNotIn(SECRETO, str(error.exception))
        self.assertIn("***", str(error.exception))


class MensajesDeError(unittest.TestCase):
    def test_traduce_las_fallas_comunes_de_git(self):
        casos = [
            ("fatal: Remote branch x not found in upstream origin", False, "rama, tag o commit"),
            ("fatal: repository 'https://github.com/a/b.git/' not found", True, "No se encontró el repo"),
            ("fatal: could not read Username for 'https://github.com'", True, "rechazó el usuario o el token"),
            ("fatal: could not read Username for 'https://github.com'", False, "pide usuario y token"),
            ("fatal: unable to access: Could not resolve host: x", False, "No se pudo conectar"),
        ]
        for salida, con_token, esperado in casos:
            with self.subTest(salida=salida):
                self.assertIn(esperado, clonado.explicar_falla(salida, con_token))


class Carriles(unittest.TestCase):
    def test_grupos_sugeridos_segun_el_repo(self):
        self.assertNotIn("flujo", grupos_sugeridos(det()))
        self.assertIn("flujo", grupos_sugeridos(det(lenguajes=["java"])))
        self.assertIn("iac", grupos_sugeridos(det(tecnologias=["terraform"])))

    def test_solo_corren_los_grupos_elegidos(self):
        with tempfile.TemporaryDirectory() as tmp:
            reglas = Path(tmp) / "reglas.yaml"
            reglas.write_text("rules: []")
            ctx = Contexto(Path(tmp), Path(tmp), reglas, 60, False, interpretar_grupos("sca,secretos"))
            carriles, no_corren = planificar(ctx, det(lenguajes=["java"]))
        nombres = {c.nombre for c in carriles}
        self.assertTrue({"grype", "osv", "trivy-fs"} <= nombres)
        self.assertNotIn("semgrep", nombres)
        self.assertNotIn("checkov", nombres)
        self.assertIn("semgrep", {o.nombre for o in no_corren})
        trivy_fs = next(c for c in carriles if c.nombre == "trivy-fs")
        self.assertIn("secret", trivy_fs.argv)
        self.assertNotIn("misconfig", " ".join(trivy_fs.argv))

    def test_grupo_desconocido(self):
        with self.assertRaises(ValueError):
            interpretar_grupos("sca,inventado")


class Base(unittest.TestCase):
    """Datos y tokens temporales en carpetas propias, con los módulos recargados apuntando ahí."""

    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.datos = self.raiz / "datos"
        self.config = self.datos / "config"
        self.config.mkdir(parents=True)
        self.tokens = self.raiz / "tokens"
        self.entorno = {"OMEGA_MODO": "servicio", "OMEGA_DATOS": str(self.datos), "OMEGA_TAREA": "/x/omega",
                        "OMEGA_TOKENS_TEMPORALES": str(self.tokens), "OMEGA_SECRETOS_MONTADOS": str(self.raiz / "no"),
                        "OMEGA_WEB_CONFIG": str(self.config), "OMEGA_WEB_HISTORIAL": str(self.datos / "historial"),
                        "OMEGA_WEB_INFORMES": str(self.datos / "informes")}
        self.parche = mock.patch.dict(os.environ, self.entorno)
        self.parche.start()
        from escaner import unicos
        self.unicos = importlib.reload(unicos)

    def tearDown(self):
        self.parche.stop()
        from escaner import unicos
        importlib.reload(unicos)
        shutil.rmtree(self.raiz, ignore_errors=True)

    def todo_lo_escrito(self) -> str:
        return "".join(p.read_text(errors="replace") for p in self.datos.rglob("*") if p.is_file())

    def pedido_base(self):
        return {"proveedor": "github", "servidor": "github.com", "ruta": ["mi-org", "pagos"],
                "descripcion": "github.com/mi-org/pagos", "usuario": "", "ref": "", "subcarpeta": "",
                "historia": False, "usar_guardado": False}


class Pedidos(Base):
    def test_el_token_no_va_al_pedido_y_se_usa_una_sola_vez(self):
        identificador = self.unicos.crear(self.config, self.pedido_base(), SECRETO)
        self.assertNotIn(SECRETO, self.todo_lo_escrito())
        self.assertEqual(oct((self.tokens / identificador).stat().st_mode & 0o777), "0o600")
        self.assertEqual(self.unicos.tomar_token(identificador), SECRETO)
        self.assertEqual(self.unicos.tomar_token(identificador), "")
        self.assertTrue((self.config / ".despertar").exists())

    def test_vence_lo_que_no_se_eligio_y_limpia_clones(self):
        identificador = self.unicos.crear(self.config, self.pedido_base(), SECRETO)
        self.unicos.actualizar(self.config, identificador, estado="analizado")
        clones = self.datos / "repos" / "_unico"
        (clones / identificador / "pagos").mkdir(parents=True)
        (clones / "huerfano").mkdir()
        self.unicos.limpiar(self.config, clones, datetime.now() + timedelta(hours=25))
        self.assertEqual(self.unicos.leer(self.config, identificador)["estado"], "vencido")
        self.assertEqual(list(clones.iterdir()), [])
        self.assertFalse((self.tokens / identificador).exists())

    def test_no_pisa_un_pedido_que_ya_avanzo(self):
        identificador = self.unicos.crear(self.config, self.pedido_base(), "")
        with self.assertRaises(self.unicos.ErrorPedido):
            self.unicos.cambiar_estado(self.config, identificador, ("analizado",), "pendiente-escaneo")

    def test_id_invalido(self):
        with self.assertRaises(self.unicos.ErrorPedido):
            self.unicos.leer(self.config, "../../etc/passwd")


class ProgramadorUnico(Base):
    def setUp(self):
        super().setUp()
        import programador
        self.prog = importlib.reload(programador)

    def tearDown(self):
        import programador
        super().tearDown()
        importlib.reload(programador)

    def test_analiza_y_escanea_sin_dejar_el_token(self):
        identificador = self.unicos.crear(self.config, self.pedido_base(), SECRETO)
        usado = {}

        def clonar(origen, destino, usuario, token, ref, historia, avisar):
            usado["token"] = token
            destino.mkdir(parents=True)
            (destino / "pom.xml").write_text("<project/>")
            avisar("clonado")
            return "b" * 40

        with mock.patch("escaner.clonado.clonar", clonar), \
                mock.patch("escaner.deteccion.detectar_repo", lambda raiz: (det(["java"], ["docker"]), [])):
            self.prog.atender_unicos(dict(self.prog.prog.AJUSTES_POR_DEFECTO))
        pedido = self.unicos.leer(self.config, identificador)
        self.assertEqual(usado["token"], SECRETO)
        self.assertEqual(pedido["estado"], "analizado")
        self.assertIn("flujo", pedido["sugeridos"])
        self.assertFalse((self.tokens / identificador).exists())

        self.unicos.cambiar_estado(self.config, identificador, ("analizado",), "pendiente-escaneo",
                                   grupos=["sca", "secretos"], kev=False, enviar=False)
        comandos = []

        def correr(paso, comando, variables, entrada, log):
            comandos.append((paso, comando))
            if paso == "escanear":
                (self.datos / "informes" / "pagos").mkdir(parents=True)
                (self.datos / "informes" / "pagos" / "ultimo.txt").write_text("esc1\n")
            return True

        with mock.patch.object(self.prog, "correr", correr):
            self.prog.atender_unicos(dict(self.prog.prog.AJUSTES_POR_DEFECTO))
        pedido = self.unicos.leer(self.config, identificador)
        self.assertEqual(pedido["estado"], "terminado")
        self.assertEqual(pedido["informe"], "pagos/esc1")
        escanear = dict(comandos)["escanear"]
        self.assertIn("--carriles", escanear)
        self.assertEqual(escanear[escanear.index("--carriles") + 1], "sca,secretos")
        self.assertIn("--sin-kev", escanear)
        corrida = json.loads((self.datos / "historial" / "corridas.jsonl").read_text())
        self.assertEqual(corrida["motivo"], "único")
        self.assertFalse((self.datos / "repos" / "_unico" / identificador).exists())
        self.assertNotIn(SECRETO, self.todo_lo_escrito())

    def test_un_error_de_clonado_queda_en_el_pedido(self):
        identificador = self.unicos.crear(self.config, self.pedido_base(), SECRETO)

        def clonar(*_args, **_kwargs):
            raise ErrorOrigen("git clone falló: repo no encontrado")

        with mock.patch("escaner.clonado.clonar", clonar):
            self.prog.atender_unicos(dict(self.prog.prog.AJUSTES_POR_DEFECTO))
        pedido = self.unicos.leer(self.config, identificador)
        self.assertEqual(pedido["estado"], "error")
        self.assertIn("no encontrado", pedido["mensaje"])
        self.assertFalse((self.tokens / identificador).exists())


class WebUnico(Base):
    def setUp(self):
        super().setUp()
        from escaner import web
        self.web = importlib.reload(web)
        from http.server import ThreadingHTTPServer
        self.servidor = ThreadingHTTPServer(("127.0.0.1", 0), self.web.Manejador)
        self.base = f"http://127.0.0.1:{self.servidor.server_port}"
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()

    def tearDown(self):
        self.servidor.shutdown()
        self.servidor.server_close()
        from escaner import web
        super().tearDown()
        importlib.reload(web)

    def enviar(self, ruta, datos):
        cuerpo = urllib.parse.urlencode({"token": self.web.TOKEN_FORMULARIOS, **datos}).encode()
        pedido = urllib.request.Request(self.base + ruta, data=cuerpo)
        opener = urllib.request.build_opener(_SinRedireccion)
        try:
            opener.open(pedido)
        except urllib.error.HTTPError as respuesta:
            return respuesta.headers.get("Location", "")
        return ""

    def test_crear_elegir_y_ver(self):
        destino = self.enviar("/unico/nuevo", {"proveedor": "github", "url": "https://github.com/mi-org/pagos",
                                               "secreto": SECRETO, "ref": "main"})
        self.assertTrue(destino.startswith("/unico/ver?id="), destino)
        identificador = urllib.parse.parse_qs(urllib.parse.urlsplit(destino).query)["id"][0]
        self.assertNotIn(SECRETO, self.todo_lo_escrito())
        self.assertTrue((self.tokens / identificador).exists())
        with urllib.request.urlopen(self.base + destino) as respuesta:
            pagina = respuesta.read().decode()
        self.assertIn('http-equiv="refresh"', pagina)
        self.assertNotIn(SECRETO, pagina)

        self.unicos.actualizar(self.config, identificador, estado="analizado", sugeridos=["sca", "sast"])
        with urllib.request.urlopen(f"{self.base}/unico/ver?id={identificador}") as respuesta:
            pagina = respuesta.read().decode()
        self.assertIn('name="g_sca" value="1" checked', pagina)
        self.assertIn('name="g_flujo" value="1">', pagina)
        self.enviar("/unico/escanear", {"id": identificador, "g_sca": "1", "g_secretos": "1"})
        pedido = self.unicos.leer(self.config, identificador)
        self.assertEqual((pedido["estado"], pedido["grupos"], pedido["enviar"]),
                         ("pendiente-escaneo", ["sca", "secretos"], False))

    def test_servidor_no_permitido_y_sin_csrf(self):
        destino = self.enviar("/unico/nuevo", {"proveedor": "github", "url": "https://evil.com/a/b"})
        self.assertIn("err=1", destino)
        self.assertEqual(self.unicos.listar(self.config), [])
        cuerpo = urllib.parse.urlencode({"proveedor": "github", "url": "https://github.com/a/b"}).encode()
        with self.assertRaises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(urllib.request.Request(self.base + "/unico/nuevo", data=cuerpo))
        self.assertEqual(error.exception.code, 403)

    def test_ajustes_guardan_los_servidores(self):
        self.enviar("/ajustes", {"servidores_git": "github.com\ngitlab.miempresa.com", "consultar_kev": "1"})
        from escaner import programacion
        self.assertEqual(programacion.cargar_ajustes(self.config)["servidores_git"],
                         ["github.com", "gitlab.miempresa.com"])


class _SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


if __name__ == "__main__":
    unittest.main()
