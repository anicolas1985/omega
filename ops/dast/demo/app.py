"""Aplicación de demostración para probar el DAST de punta a punta. Solo biblioteca estándar.

/eco?q=...     refleja q SIN escapar: vulnerable a XSS reflejado a propósito.
/seguro?q=...  refleja q escapada con html.escape: no vulnerable.
"""
import html
import http.server
from urllib.parse import parse_qs, urlparse


class Demo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ruta = urlparse(self.path)
        q = parse_qs(ruta.query).get("q", [""])[0]
        if ruta.path == "/eco":
            cuerpo = f"<p>hola {q}</p>"
            estado = 200
        elif ruta.path == "/seguro":
            cuerpo = f"<p>hola {html.escape(q)}</p>"
            estado = 200
        else:
            cuerpo = "no existe"
            estado = 404
        datos = cuerpo.encode("utf-8")
        self.send_response(estado)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(datos)))
        self.end_headers()
        self.wfile.write(datos)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Demo).serve_forever()
