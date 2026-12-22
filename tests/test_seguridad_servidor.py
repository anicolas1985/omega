"""Servidor y salida: timeout por operación, cabeceras, anti-SSRF y eventos de seguridad en JSON."""
import contextlib
import io
import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from omega import api, auth, config, data, defectdojo, destinos, inteligencia
from omega.errores import EntradaInvalida
from omega.web import git_source


def resuelve(*ips):
    return lambda host, puerto, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, puerto)) for ip in ips]


class AntiSsrf(unittest.TestCase):
    def test_rechaza_direcciones_internas(self):
        for ip in ("127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.1", "169.254.169.254", "169.254.1.1",
                   "::1", "fe80::1", "::ffff:127.0.0.1", "100.64.0.1", "0.0.0.0"):
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            with patch.object(socket, "getaddrinfo", return_value=[(fam, 1, 6, "", (ip, 443))]):
                with self.assertRaises(destinos.DestinoProhibido, msg=ip):
                    destinos.resolver_seguro("x.example.org", 443, ())

    def test_acepta_publicas_y_valida_todas_las_respuestas(self):
        with patch.object(socket, "getaddrinfo", resuelve("93.184.216.34")):
            self.assertEqual(destinos.resolver_seguro("ok.example.org", 443, ()), ["93.184.216.34"])
        with patch.object(socket, "getaddrinfo", resuelve("93.184.216.34", "10.0.0.1")):
            with self.assertRaises(destinos.DestinoProhibido):
                destinos.resolver_seguro("mixto.example.org", 443, ())

    def test_lista_explicita_permite_internos_pero_nunca_metadata(self):
        with patch.object(socket, "getaddrinfo", resuelve("10.43.0.9")):
            self.assertEqual(destinos.resolver_seguro("dojo.interno", 443, ("dojo.interno",)), ["10.43.0.9"])
            self.assertEqual(destinos.resolver_seguro("otro", 443, ("10.43.0.0/16",)), ["10.43.0.9"])
            with self.assertRaises(destinos.DestinoProhibido):
                destinos.resolver_seguro("otro", 443, ("dojo.interno",))
        with patch.object(socket, "getaddrinfo", resuelve("169.254.169.254")):
            with self.assertRaises(destinos.DestinoProhibido):
                destinos.resolver_seguro("dojo.interno", 443, ("dojo.interno", "169.254.0.0/16"))

    def test_config_declara_destinos_internos(self):
        with patch.object(config, "DESTINOS_INTERNOS", ("dojo.interno",)), \
                patch.object(socket, "getaddrinfo", resuelve("10.0.0.7")):
            self.assertEqual(destinos.resolver_seguro("dojo.interno", 443), ["10.0.0.7"])

    def test_la_conexion_valida_tras_resolver(self):
        with patch.object(socket, "getaddrinfo", resuelve("127.0.0.1")), \
                patch.object(config, "DESTINOS_INTERNOS", ()):
            with self.assertRaises(urllib.error.URLError) as ctx:
                destinos.opener().open("https://rebinding.example.org/", timeout=2)
        self.assertIsInstance(ctx.exception.reason, destinos.DestinoProhibido)

    def test_rechaza_http_plano_y_redirecciones_a_http(self):
        with self.assertRaises(urllib.error.URLError) as ctx:
            destinos.opener().open("http://publico.example.org/", timeout=2)
        self.assertIsInstance(ctx.exception.reason, destinos.DestinoProhibido)

    def test_inteligencia_usa_la_validacion(self):
        with patch.object(socket, "getaddrinfo", resuelve("169.254.169.254")):
            with self.assertRaises(urllib.error.URLError):
                inteligencia._get("https://metadata.example.org/", 1000)

    def test_git_source_rechaza_destino_interno(self):
        with patch.object(socket, "getaddrinfo", resuelve("10.0.0.5")), \
                patch.object(git_source, "allowed_providers", return_value=["github"]), \
                patch.object(git_source, "credencial_git", return_value=("git-corp-ro", "")), \
                patch.object(config, "DESTINOS_INTERNOS", ()):
            with self.assertRaisesRegex(EntradaInvalida, "no permitido"):
                git_source.inspect_git({"provider": "github", "project": "org/repo"})

    def test_gitlab_corporativo_configurado_es_destino_declarado(self):
        with patch.object(config, "GITLAB_HOST", "git.empresa.example"), patch.object(config, "DESTINOS_INTERNOS", ()), \
                patch.object(socket, "getaddrinfo", resuelve("10.9.9.9")):
            self.assertEqual(destinos.resolver_seguro("git.empresa.example", 443), ["10.9.9.9"])
            with self.assertRaises(destinos.DestinoProhibido):
                destinos.resolver_seguro("otro.empresa.example", 443)

    def test_gitlab_con_puerto_es_destino_declarado_sin_puerto(self):
        with patch.object(config, "GITLAB_HOST", "10.9.9.9:8443"), patch.object(config, "DESTINOS_INTERNOS", ()), \
                patch.object(socket, "getaddrinfo", resuelve("10.9.9.9")):
            self.assertEqual(destinos.resolver_seguro("10.9.9.9", 8443), ["10.9.9.9"])
            with patch.object(socket, "getaddrinfo", resuelve("10.9.9.8")), self.assertRaises(destinos.DestinoProhibido):
                destinos.resolver_seguro("10.9.9.8", 8443)

    def test_defectdojo_rechaza_ip_interna_al_guardar(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize(); auth.initialize(); inteligencia.initialize(); defectdojo.initialize()
            for url in ("https://169.254.169.254", "https://127.0.0.1:8443", "https://10.0.0.4"):
                with self.assertRaises(EntradaInvalida, msg=url):
                    defectdojo.save_config("admin", {"url": url, "mode": "supervisado"})
            with patch.object(config, "DESTINOS_INTERNOS", ("10.0.0.4",)):
                self.assertEqual(defectdojo.save_config("admin", {"url": "https://10.0.0.4", "mode": "supervisado"})["url"],
                                 "https://10.0.0.4")

    def test_k8s_declara_el_destino_de_defectdojo(self):
        texto = Path("infra/k8s/omega-system/deployment.yaml").read_text()
        self.assertIn("OMEGA_DESTINOS_INTERNOS", texto)
        self.assertIn("defectdojo-django.defectdojo.svc.cluster.local", texto)

    def test_traduccion_ipv6_y_proxy_de_entorno(self):
        import ipaddress
        for texto in ("64:ff9b::a00:1", "64:ff9b::808:808", "2002:a00:1::1", "2002:808:808::1"):
            self.assertTrue(destinos.direccion_prohibida(ipaddress.ip_address(texto)), texto)
        with patch.dict("os.environ", {"HTTPS_PROXY": "http://proxy.interno:3128"}):
            op = destinos.opener()
        proxies = [h for h in op.handlers if isinstance(h, urllib.request.ProxyHandler)]
        self.assertFalse([h for h in proxies if h.proxies])  # sin proxies activos


class Servidor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.guardado = data.ROOT, auth.BOOTSTRAP_FILE
        data.ROOT = Path(cls.tmp.name)
        auth.BOOTSTRAP_FILE = Path(cls.tmp.name) / "admin"
        auth.BOOTSTRAP_FILE.write_text("clave-inicial-de-prueba-2026")
        data.initialize(); auth.initialize()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE = cls.guardado
        cls.tmp.cleanup()

    def pedir(self, ruta="/salud"):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{ruta}", timeout=5) as r:
            return r.headers

    def test_cabeceras_en_reply(self):
        h = self.pedir()
        self.assertIn("geolocation=()", h["Permissions-Policy"])
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        self.assertEqual(h["Referrer-Policy"], "no-referrer")
        self.assertNotIn("Strict-Transport-Security", h)

    def test_hsts_con_cookie_segura_o_produccion(self):
        for ajuste in ({"COOKIE_SECURE": True}, {"PROFILE": "production"}):
            with patch.multiple(config, **ajuste):
                self.assertIn("max-age=", self.pedir()["Strict-Transport-Security"])

    def test_cabeceras_en_reply_file(self):
        archivo = Path(self.tmp.name) / "a.bin"
        archivo.write_bytes(b"x" * 10)
        escritos = {}

        class Falso(api.Handler):
            def __init__(self):
                self.cab = {}
                self.wfile = io.BytesIO()
            def send_response(self, code, message=None): pass
            def send_header(self, k, v): self.cab[k] = v
            def end_headers(self): pass
        h = Falso()
        with patch.multiple(config, COOKIE_SECURE=True):
            h.reply_file(200, archivo, "application/octet-stream")
        for nombre in ("Permissions-Policy", "X-Frame-Options", "Referrer-Policy", "X-Content-Type-Options",
                       "Content-Security-Policy", "Strict-Transport-Security"):
            self.assertIn(nombre, h.cab)
        self.assertEqual(h.wfile.getvalue(), b"x" * 10)

    def test_timeout_configurado_en_el_handler(self):
        self.assertEqual(api.Handler.timeout, config.SOCKET_TIMEOUT)
        self.assertGreater(api.Handler.timeout, 0)

    def servidor_con_timeout(self, segundos):
        class Corto(api.Handler):
            timeout = segundos
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Corto)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def test_socket_lento_se_corta(self):
        puerto = self.servidor_con_timeout(0.5)
        with socket.create_connection(("127.0.0.1", puerto), timeout=5) as s:
            s.sendall(b"GET /salud HTTP/1.1\r\nHost: x\r\n")  # nunca termina la cabecera
            inicio = time.monotonic()
            self.assertEqual(s.recv(100), b"")  # el servidor cierra
            self.assertLess(time.monotonic() - inicio, 3)

    def test_cuerpo_largo_con_bytes_en_marcha_no_se_corta(self):
        """El timeout es por operación: 12 MiB enviados por partes durante más que el timeout siguen llegando."""
        puerto = self.servidor_con_timeout(0.6)
        destino = Path(self.tmp.name) / "subida.bin"
        destino.unlink(missing_ok=True)
        resultado = {}

        class H(api.Handler):
            timeout = 0.6
            def probar(self):
                self.read_body_to_file(20 * 1024 * 1024, destino)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)

        def atender(self_):
            try:
                self_.probar(); resultado["ok"] = destino.stat().st_size
            except Exception as exc:  # noqa: BLE001
                resultado["error"] = repr(exc)
            self_.send_response(200); self_.send_header("Content-Length", "0"); self_.end_headers()
        H.do_POST = atender
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        trozo = b"z" * (1024 * 1024)
        with socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=10) as s:
            s.sendall(f"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: {12 * len(trozo)}\r\n\r\n".encode())
            for _ in range(12):
                s.sendall(trozo)
                time.sleep(0.1)  # 1,2 s en total, el doble del timeout
            s.recv(100)
        self.assertEqual(resultado.get("ok"), 12 * len(trozo), resultado)


class EventosDeSeguridad(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.guardado = data.ROOT, auth.BOOTSTRAP_FILE
        data.ROOT = Path(self.tmp.name)
        auth.BOOTSTRAP_FILE = Path(self.tmp.name) / "admin"
        auth.BOOTSTRAP_FILE.write_text("clave-inicial-de-prueba-2026")
        data.initialize(); auth.initialize()

    def tearDown(self):
        data.ROOT, auth.BOOTSTRAP_FILE = self.guardado
        self.tmp.cleanup()

    def eventos(self, salida):
        return [json.loads(l) for l in salida.getvalue().splitlines() if l.startswith("{")]

    def test_login_fallido_ok_y_bloqueo_salen_en_json_sin_secretos(self):
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            for _ in range(auth.MAX_FAILURES):
                with self.assertRaises(auth.AuthError):
                    auth.login("admin", "clave-secreta-incorrecta", ip="203.0.113.9")
            with self.assertRaises(auth.AuthError):
                auth.login("admin", "clave-secreta-incorrecta", ip="203.0.113.9")
            auth.audit("ana", "usuario.cambio", "ana", "rol=admin")
        texto = salida.getvalue()
        self.assertNotIn("clave-secreta-incorrecta", texto)
        self.assertNotIn("clave-inicial-de-prueba-2026", texto)
        nombres = [e["evento"] for e in self.eventos(salida)]
        self.assertIn("sesion.fallida", nombres)
        self.assertIn("sesion.bloqueada", nombres)
        self.assertIn("usuario.cambio", nombres)
        self.assertTrue(all(e["tipo"] == "seguridad" and "ts" in e for e in self.eventos(salida)))

    def test_login_correcto(self):
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            auth.login("admin", "clave-inicial-de-prueba-2026", ip="203.0.113.9")
        self.assertIn("sesion.inicio", [e["evento"] for e in self.eventos(salida)])

    def test_denegacion_de_acceso_por_api(self):
        servidor = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=servidor.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(lambda: (servidor.shutdown(), servidor.server_close()))
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{servidor.server_address[1]}/api/users", timeout=5)
        self.assertEqual(ctx.exception.code, 401)
        ev = [e for e in self.eventos(salida) if e["evento"] == "acceso.denegado"]
        self.assertEqual(ev[0]["motivo"], "sin_sesion")
        self.assertEqual(ev[0]["estado"], 401)


if __name__ == "__main__":
    unittest.main()
