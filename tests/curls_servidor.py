"""Servidor http.server local y utilidades compartidas por los tests de criterios, variables, enmascarado y captura.

Escucha en 127.0.0.1 (declarado destino interno con un parche de config, como en test_curls_cliente.py) y simula un
servicio con login, perfil, logout y respuestas hostiles."""
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from omega import config
from omega.curls.analizador import analizar
from omega.curls.cliente import ejecutar

TOKEN = "tok-Zq81xLpA93mWvB7rTe5N"
SESION = "ses-9fKd02LmQxVb4Rt8"
CLAVE = "Clave-Muy-Secreta-77"
XSS = '<script>alert(1)</script> "onload=alert(2) & <img src=x onerror=alert(3)>'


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

    def _json(self, estado, datos, cabeceras=()):
        self._responder(estado, json.dumps(datos).encode(), [("Content-Type", "application/json"), *cabeceras])

    def _atender(self):
        n = int(self.headers.get("Content-Length") or 0)
        cuerpo = self.rfile.read(n).decode() if n else ""
        ruta = self.path.split("?")[0]
        estado = self.server.estado
        estado.setdefault("peticiones", []).append(ruta)
        if ruta == "/json":
            return self._json(200, {"data": {"token": "valor-token-123456", "n": 5, "ok": True, "nulo": None,
                                              "texto": "Hola mundo",
                                              "items": [{"id": 1, "rol": "admin", "edad": 30},
                                                        {"id": 2, "rol": "user", "edad": 20}]},
                                    "lista": [3, 1, 2]}, [("X-Powered-By", "omega"), ("Set-Cookie", "a=1; HttpOnly")])
        if ruta == "/login":
            datos = json.loads(cuerpo or "{}")
            if datos.get("clave") != CLAVE:
                return self._json(401, {"error": "credenciales"})
            estado["token"] = TOKEN
            return self._json(200, {"data": {"token": TOKEN}, "expira": "2030-01-01"},
                              [("Set-Cookie", f"sid={SESION}; Path=/; HttpOnly"), ("X-Request-Id", "req-abc123")])
        if ruta == "/perfil":
            if self.headers.get("Authorization") != f"Bearer {estado.get('token')}" or estado.get("token") is None:
                return self._json(401, {"error": "no autorizado"})
            return self._json(200, {"usuario": {"email": "ana@ejemplo.com"}, "sesion": self.headers.get("Cookie")})
        if ruta == "/logout":
            if self.headers.get("Authorization") != f"Bearer {estado.get('token')}":
                return self._json(401, {"error": "no autorizado"})
            estado["token"] = None
            return self._responder(204)
        if ruta == "/redir":
            return self._responder(302, b"", [("Location", "/json")])
        if ruta == "/xss":
            return self._responder(200, XSS.encode(), [("Content-Type", "text/html"), ("X-Evil", XSS)])
        if ruta == "/eco":
            return self._json(200, {"cuerpo": cuerpo, "cabeceras": {k.lower(): v for k, v in self.headers.items()}})
        if ruta == "/lento":  # `?ms=N`: responde después de N milisegundos (pruebas de espera y cancelación)
            consulta = self.path.partition("?")[2]
            time.sleep(int(dict(p.partition("=")[::2] for p in consulta.split("&") if p).get("ms", "0")) / 1000)
            return self._json(200, {"ok": True})
        if ruta == "/basic":
            # Devuelve la credencial Basic bajo una clave que no se reconoce como sensible.
            return self._json(200, {"credencial_recibida": (self.headers.get("Authorization") or "").partition(" ")[2]})
        if ruta == "/filtra":
            return self._json(200, {"password": "hunter2-hunter2", "clave": "otra-clave-larga", "ok": 1,
                                    "anidado": {"api_key": "ak-0123456789", "bien": "visible"}},
                              [("Set-Cookie", "sid=valor-cookie-xyz; Path=/; HttpOnly"),
                               ("X-Api-Key", "apikey-ABCDEFGH"), ("X-Otro", "visible")])
        return self._responder(404, b"no")

    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _atender


class ServidorBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor = ThreadingHTTPServer(("127.0.0.1", 0), Manejador)
        cls.servidor.daemon_threads = True
        cls.servidor.estado = {}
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
        # El servidor de prueba es http en loopback, que el gate OPA rechaza: acá se prueba el ejecutor, no la política.
        gate = patch("omega.gate.evaluar", return_value=[])
        gate.start()
        self.addCleanup(gate.stop)
        self.servidor.estado.clear()
        self.host = f"127.0.0.1:{self.puerto}"

    def url(self, ruta):
        return f"http://{self.host}{ruta}"

    def pedir(self, ruta, comando="curl -sS"):
        pedido = analizar(f"{comando} {self.url(ruta)}")["pedidos"][0]
        return ejecutar(pedido, [self.host])
