"""Cliente curl seguro y extensión http de destinos.py, contra un servidor http.server local en 127.0.0.1."""
import gzip
import json
import threading
import time
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from omega import config, destinos
from omega.curls import limites as L
from omega.curls.analizador import analizar
from omega.curls.cliente import ErrorCliente, ejecutar, _contexto


class Manejador(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _responder(self, estado=200, cuerpo=b"", cabeceras=()):
        self.send_response(estado)
        for k, v in cabeceras:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(cuerpo)

    def _atender(self):
        n = int(self.headers.get("Content-Length") or 0)
        cuerpo = self.rfile.read(n) if n else b""
        ruta = self.path.split("?")[0]
        puerto = self.server.server_address[1]
        if ruta == "/eco":
            eco = {"metodo": self.command, "cuerpo": cuerpo.decode(), "cabeceras": {k.lower(): v for k, v in self.headers.items()}}
            return self._responder(200, json.dumps(eco).encode(), [("Content-Type", "application/json")])
        if ruta == "/grande":
            return self._responder(200, b"x" * (3 * L.MAX_CUERPO_RECIBIDO))
        if ruta == "/gzip":
            return self._responder(200, gzip.compress(b"hola " * 10), [("Content-Encoding", "gzip")])
        if ruta == "/bomba":
            return self._responder(200, gzip.compress(b"\0" * (6 * L.MAX_CUERPO_RECIBIDO)), [("Content-Encoding", "gzip")])
        if ruta == "/lento":
            time.sleep(2)
            return self._responder(200, b"tarde")
        if ruta == "/cabeceras-grandes":
            return self._responder(200, b"", [("X-Grande", "a" * 60000), ("X-Grande2", "b" * 60000)])
        if ruta == "/bucle":
            return self._responder(302, b"", [("Location", "/bucle")])
        if ruta == "/a-eco":
            return self._responder(302, b"", [("Location", "/eco")])
        if ruta == "/a-localhost":
            return self._responder(302, b"", [("Location", f"http://localhost:{puerto}/eco")])
        if ruta == "/a-otro-host":
            return self._responder(302, b"", [("Location", f"http://127.0.0.2:{puerto}/eco")])
        if ruta == "/a-metadata":
            return self._responder(302, b"", [("Location", "http://169.254.169.254/latest/meta-data/")])
        if ruta == "/a-ftp":
            return self._responder(302, b"", [("Location", "ftp://127.0.0.1/x")])
        if ruta == "/a-post":
            return self._responder(307, b"", [("Location", "/eco")])
        return self._responder(404, b"no")

    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _atender


class ClienteBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor = ThreadingHTTPServer(("127.0.0.1", 0), Manejador)
        cls.servidor.daemon_threads = True
        cls.puerto = cls.servidor.server_address[1]
        threading.Thread(target=cls.servidor.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        cls.servidor.server_close()

    def setUp(self):
        parche = patch.object(config, "DESTINOS_INTERNOS", ("127.0.0.1", "localhost"))
        parche.start()
        self.addCleanup(parche.stop)
        self.permitidos = [f"127.0.0.1:{self.puerto}", f"localhost:{self.puerto}"]

    def pedido(self, comando, **kw):
        return analizar(comando.replace("PUERTO", str(self.puerto)), **kw)["pedidos"][0]

    def correr(self, comando, permitidos=None, **kw):
        return ejecutar(self.pedido(comando), self.permitidos if permitidos is None else permitidos, **kw)

    def codigo(self, comando, permitidos=None, **kw):
        with self.assertRaises(ErrorCliente) as ctx:
            self.correr(comando, permitidos, **kw)
        return ctx.exception


class EjecucionTest(ClienteBase):
    def test_get_y_aviso_de_texto_plano(self):
        r = self.correr("curl -sS http://127.0.0.1:PUERTO/eco -H 'X-Prueba: 1'")
        eco = json.loads(r.cuerpo)
        self.assertEqual((r.estado, eco["metodo"], eco["cabeceras"]["x-prueba"]), (200, "GET", "1"))
        self.assertIn("Conexión sin cifrar (http)", r.advertencias)

    def test_post_con_cuerpo_y_auth_basica_con_sustitucion(self):
        pedido = self.pedido("curl -u ana:clave1 -d 'a=${SECRETO:campo_a}' http://127.0.0.1:PUERTO/eco")
        valores = {"${SECRETO:auth_basic_clave}": "clave1", "${SECRETO:campo_a}": "uno"}

        def sustituir(texto):
            for k, v in valores.items():
                texto = texto.replace(k, v)
            return texto
        r = ejecutar(pedido, self.permitidos, sustituir=sustituir)
        eco = json.loads(r.cuerpo)
        self.assertEqual(eco["cuerpo"], "a=uno")
        self.assertEqual(eco["cabeceras"]["authorization"], "Basic YW5hOmNsYXZlMQ==")
        self.assertEqual(eco["cabeceras"]["content-type"], "application/x-www-form-urlencoded")

    def test_variable_sin_resolver_falla_sin_enviar(self):
        e = self.codigo("curl -d 'a=${x}' http://127.0.0.1:PUERTO/eco")
        self.assertEqual(e.codigo, "pedido_invalido")

    def test_marcador_con_alias_de_boveda_sin_resolver_falla_sin_enviar(self):
        for alias in ("alias-guion", "alias.punto"):
            pedido = self.pedido("curl http://127.0.0.1:PUERTO/eco")
            pedido["cabeceras"] = [["X-Clave", "${SECRETO:%s}" % alias]]
            with self.assertRaises(ErrorCliente) as e:
                ejecutar(pedido, self.permitidos, sustituir=lambda t: t)
            self.assertEqual(e.exception.codigo, "pedido_invalido")

    def test_una_variable_no_puede_cambiar_el_host(self):
        pedido = self.pedido("curl http://127.0.0.1:PUERTO/${ruta}")
        pedido["url"] = "http://${h}:%d/x" % self.puerto
        with self.assertRaises(ErrorCliente):
            ejecutar(pedido, self.permitidos, sustituir=lambda t: t.replace("${h}", "localhost"))

    def test_head_y_404(self):
        self.assertEqual(self.correr("curl -I http://127.0.0.1:PUERTO/eco").cuerpo, b"")
        self.assertEqual(self.correr("curl http://127.0.0.1:PUERTO/nada").estado, 404)

    def test_compressed_descomprime_y_acota_bombas(self):
        r = self.correr("curl --compressed http://127.0.0.1:PUERTO/gzip")
        self.assertEqual(r.cuerpo, b"hola " * 10)
        b = self.correr("curl --compressed http://127.0.0.1:PUERTO/bomba")
        self.assertTrue(b.truncado)
        self.assertLessEqual(len(b.cuerpo), L.MAX_CUERPO_RECIBIDO)

    def test_sin_compressed_no_se_descomprime(self):
        r = self.correr("curl http://127.0.0.1:PUERTO/gzip")
        self.assertNotEqual(r.cuerpo, b"hola " * 10)


class RedireccionesTest(ClienteBase):
    def test_sin_L_no_sigue(self):
        r = self.correr("curl http://127.0.0.1:PUERTO/a-eco")
        self.assertEqual((r.estado, r.redirecciones), (302, []))

    def test_con_L_sigue_y_registra_la_cadena(self):
        r = self.correr("curl -L http://127.0.0.1:PUERTO/a-eco")
        self.assertEqual((r.estado, len(r.redirecciones)), (200, 1))

    def test_cambio_de_host_no_reenvia_credenciales(self):
        r = self.correr("curl -L -H 'Authorization: Bearer t' -H 'Cookie: a=b' http://127.0.0.1:PUERTO/a-localhost",
                        sustituir=lambda t: t.replace("${SECRETO:cabecera_authorization}", "tok")
                        .replace("${SECRETO:cookie_a}", "v"))
        eco = json.loads(r.cuerpo)
        self.assertNotIn("authorization", eco["cabeceras"])
        self.assertNotIn("cookie", eco["cabeceras"])
        mismo = self.correr("curl -L -H 'X-Token: t' http://127.0.0.1:PUERTO/a-eco",
                            sustituir=lambda t: t.replace("${SECRETO:cabecera_x_token}", "tok"))
        self.assertEqual(json.loads(mismo.cuerpo)["cabeceras"]["x-token"], "tok")

    def test_cambio_de_host_no_reenvia_cabeceras_sensibles_ni_host_propio(self):
        r = self.correr("curl -L -H 'Host: virtual.prueba' -H 'X-Api-Key: k' -H 'X-Auth-Token: t' -H 'X-Otra: 1' "
                        "http://127.0.0.1:PUERTO/a-localhost", self.permitidos + ["virtual.prueba"],
                        sustituir=lambda t: t.replace("${SECRETO:cabecera_x_api_key}", "k")
                        .replace("${SECRETO:cabecera_x_auth_token}", "t"))
        eco = json.loads(r.cuerpo)["cabeceras"]
        self.assertNotIn("x-api-key", eco)
        self.assertNotIn("x-auth-token", eco)
        self.assertEqual((eco["x-otra"], eco["host"]), ("1", f"localhost:{self.puerto}"))
        mismo = self.correr("curl -L -H 'Host: virtual.prueba' -H 'X-Api-Key: k' http://127.0.0.1:PUERTO/a-eco",
                            self.permitidos + ["virtual.prueba"],
                            sustituir=lambda t: t.replace("${SECRETO:cabecera_x_api_key}", "k"))
        eco = json.loads(mismo.cuerpo)["cabeceras"]
        self.assertEqual((eco["x-api-key"], eco["host"]), ("k", "virtual.prueba"))

    def test_307_conserva_metodo_y_302_pasa_a_get(self):
        r = self.correr("curl -L -d 'a=1' http://127.0.0.1:PUERTO/a-post")
        self.assertEqual(json.loads(r.cuerpo)["metodo"], "POST")
        r = self.correr("curl -L -d 'a=1' http://127.0.0.1:PUERTO/a-eco")
        eco = json.loads(r.cuerpo)
        self.assertEqual((eco["metodo"], eco["cuerpo"]), ("GET", ""))

    def test_bucle_se_corta_por_el_tope(self):
        e = self.codigo("curl -L --max-redirs 3 http://127.0.0.1:PUERTO/bucle")
        self.assertEqual(e.codigo, "limite")

    def test_redireccion_a_host_no_declarado(self):
        e = self.codigo("curl -L http://127.0.0.1:PUERTO/a-otro-host")
        self.assertEqual(e.codigo, "host_no_permitido")

    def test_redireccion_a_interno_no_declarado_en_destinos(self):
        # 127.0.0.2 está declarado para la prueba pero no en OMEGA_DESTINOS_INTERNOS: son dos declaraciones.
        e = self.codigo("curl -L http://127.0.0.1:PUERTO/a-otro-host", self.permitidos + [f"127.0.0.2:{self.puerto}"])
        self.assertEqual(e.codigo, "destino_prohibido")
        self.assertIn("OMEGA_DESTINOS_INTERNOS", e.mensaje)

    def test_redireccion_a_metadata_siempre_prohibida(self):
        with patch.object(config, "DESTINOS_INTERNOS", ("127.0.0.1", "169.254.169.254")):
            e = self.codigo("curl -L http://127.0.0.1:PUERTO/a-metadata", self.permitidos + ["169.254.169.254"])
        self.assertEqual(e.codigo, "destino_prohibido")
        self.assertIn("metadata", e.mensaje)

    def test_redireccion_a_otro_protocolo(self):
        self.assertEqual(self.codigo("curl -L http://127.0.0.1:PUERTO/a-ftp").codigo, "pedido_invalido")


class SeguridadTest(ClienteBase):
    def test_host_no_declarado_aunque_sea_publico(self):
        for permitidos in ([], ["otro.ejemplo.com"], [f"127.0.0.1:{self.puerto + 1}"]):
            with self.subTest(permitidos=permitidos):
                self.assertEqual(self.codigo("curl http://127.0.0.1:PUERTO/eco", permitidos).codigo, "host_no_permitido")
        self.assertEqual(self.codigo("curl https://example.com/").codigo, "host_no_permitido")

    def test_lista_global_se_intersecta(self):
        e = self.codigo("curl http://127.0.0.1:PUERTO/eco", hosts_globales=["otro.ejemplo.com"])
        self.assertEqual(e.codigo, "host_no_permitido")
        r = self.correr("curl http://127.0.0.1:PUERTO/eco", hosts_globales=[f"127.0.0.1:{self.puerto}"])
        self.assertEqual(r.estado, 200)

    def test_interno_sin_declarar_en_destinos(self):
        with patch.object(config, "DESTINOS_INTERNOS", ()):
            e = self.codigo("curl http://127.0.0.1:PUERTO/eco")
        self.assertEqual(e.codigo, "destino_prohibido")

    def test_metadata_prohibida_aunque_este_declarada(self):
        with patch.object(config, "DESTINOS_INTERNOS", ("169.254.169.254",)):
            e = self.codigo("curl http://169.254.169.254/latest/meta-data/", ["169.254.169.254"])
        self.assertEqual(e.codigo, "destino_prohibido")

    def test_tls_inseguro_requiere_activacion(self):
        pedido = analizar("curl -k https://h/", permitir_tls_inseguro=True)["pedidos"][0]
        with self.assertRaises(ErrorCliente) as ctx:
            ejecutar(pedido, ["h"])
        self.assertEqual(ctx.exception.codigo, "pedido_invalido")

    def test_contexto_tls_verifica_por_defecto(self):
        import ssl
        ctx = _contexto(False)
        self.assertEqual((ctx.verify_mode, ctx.check_hostname), (ssl.CERT_REQUIRED, True))
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        ctx = _contexto(True)
        self.assertEqual((ctx.verify_mode, ctx.check_hostname), (ssl.CERT_NONE, False))

    def test_https_contra_servidor_http_falla_sin_detalles(self):
        e = self.codigo("curl https://127.0.0.1:PUERTO/eco")
        self.assertIn(e.codigo, ("tls", "red"))

    def test_host_propio_solo_si_esta_declarado(self):
        r = self.correr("curl -H 'Host: virtual.prueba' http://127.0.0.1:PUERTO/eco", self.permitidos + ["virtual.prueba"])
        eco = json.loads(r.cuerpo)["cabeceras"]
        self.assertEqual(eco["host"], "virtual.prueba")
        r = self.correr("curl -H 'Host: localhost:PUERTO' http://127.0.0.1:PUERTO/eco")
        self.assertEqual(json.loads(r.cuerpo)["cabeceras"]["host"], f"localhost:{self.puerto}")
        for host, permitidos, globales in (("virtual.prueba", None, None), ("localhost", None, None),
                                           ("localhost:1", None, None),
                                           ("virtual.prueba", self.permitidos + ["virtual.prueba"], [f"127.0.0.1:{self.puerto}"])):
            with self.subTest(host=host):
                e = self.codigo(f"curl -H 'Host: {host}' http://127.0.0.1:PUERTO/eco", permitidos, hosts_globales=globales)
                self.assertEqual(e.codigo, "host_no_permitido")
        base = self.pedido("curl http://127.0.0.1:PUERTO/eco")
        for cabeceras in ([["Host", "${h}"]], [["Host", f"localhost:{self.puerto}"], ["Host", f"localhost:{self.puerto}"]],
                          [["Host", "a b"]], [["Host", "a/b"]]):
            with self.subTest(cabeceras=cabeceras), self.assertRaises(ErrorCliente):
                ejecutar({**base, "cabeceras": cabeceras}, self.permitidos, sustituir=lambda t: t.replace("${h}", "localhost"))

    def test_pedido_manipulado_se_revalida(self):
        base = self.pedido("curl http://127.0.0.1:PUERTO/eco")
        for cambio in ({"metodo": "TRACE"}, {"cabeceras": [["Host", "x"]]}, {"cabeceras": [["X-A", "1\r\nX-B: 2"]]},
                       {"cabeceras": [["Proxy-Authorization", "x"]]}, {"url": "file:///etc/passwd"},
                       {"url": "http://u:p@127.0.0.1/"}, {"cuerpo": {"tipo": "texto", "texto": "x" * (L.MAX_CUERPO_ENVIADO + 1)}}):
            with self.subTest(cambio=cambio), self.assertRaises(ErrorCliente):
                ejecutar({**base, **cambio}, self.permitidos)

    def test_secretos_nunca_en_errores(self):
        for comando, permitidos in (("curl -H 'Authorization: Bearer SECRETOXYZ' http://127.0.0.1:PUERTO/?token=SECRETOXYZ", []),
                                    ("curl -L --max-redirs 2 -H 'Authorization: Bearer SECRETOXYZ' http://127.0.0.1:PUERTO/bucle?token=SECRETOXYZ", None)):
            analizado = analizar(comando.replace("PUERTO", str(self.puerto)))
            self.assertNotIn("SECRETOXYZ", repr(analizado))
            e = None
            try:
                ejecutar(analizado["pedidos"][0], self.permitidos if permitidos is None else permitidos,
                         sustituir=lambda t: t.replace("${SECRETO:cabecera_authorization}", "SECRETOXYZ")
                         .replace("${SECRETO:campo_token}", "SECRETOXYZ"))
            except ErrorCliente as exc:
                e = exc
            self.assertIsNotNone(e)
            self.assertNotIn("SECRETOXYZ", str(e) + repr(e.mensaje))


class LimitesTest(ClienteBase):
    def test_respuesta_gigante_se_trunca(self):
        r = self.correr("curl http://127.0.0.1:PUERTO/grande")
        self.assertTrue(r.truncado)
        self.assertEqual(len(r.cuerpo), L.MAX_CUERPO_RECIBIDO)

    def test_tiempo_maximo_del_paso(self):
        inicio = time.monotonic()
        e = self.codigo("curl --max-time 0.5 http://127.0.0.1:PUERTO/lento")
        self.assertEqual(e.codigo, "tiempo")
        self.assertLess(time.monotonic() - inicio, 1.8)

    def test_cabeceras_recibidas_excesivas(self):
        self.assertEqual(self.codigo("curl http://127.0.0.1:PUERTO/cabeceras-grandes").codigo, "limite")

    def test_conexion_rechazada_no_filtra_detalles(self):
        e = self.codigo("curl http://127.0.0.1:1/", ["127.0.0.1:1"])
        self.assertEqual(e.codigo, "red")


class DestinosHttpTest(ClienteBase):
    def test_opener_por_defecto_sigue_rechazando_http(self):
        with self.assertRaises(urllib.error.URLError):
            destinos.opener().open(f"http://127.0.0.1:{self.puerto}/eco", timeout=3)
        with self.assertRaises(destinos.DestinoProhibido):
            destinos.validar_url(f"http://127.0.0.1:{self.puerto}/eco")

    def test_http_solo_a_hosts_declarados(self):
        url = f"http://127.0.0.1:{self.puerto}/eco"
        with destinos.opener(http_permitido={"127.0.0.1"}).open(url, timeout=3) as r:
            self.assertEqual(r.status, 200)
        destinos.validar_url(url, {"127.0.0.1"})
        with self.assertRaises(destinos.DestinoProhibido):
            destinos.validar_url(url, {"otro"})
        with self.assertRaises(urllib.error.URLError):
            destinos.opener(http_permitido={"otro"}).open(url, timeout=3)

    def test_redireccion_a_http_no_declarado(self):
        with self.assertRaises(urllib.error.URLError):
            destinos.opener(http_permitido={"127.0.0.1"}).open(f"http://127.0.0.1:{self.puerto}/a-otro-host", timeout=3)

    def test_http_declarado_no_habilita_ip_interna(self):
        with patch.object(config, "DESTINOS_INTERNOS", ()):
            with self.assertRaises(urllib.error.URLError):
                destinos.opener(http_permitido={"127.0.0.1"}).open(f"http://127.0.0.1:{self.puerto}/eco", timeout=3)


if __name__ == "__main__":
    unittest.main()
