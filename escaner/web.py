"""Web de gestión de Omega: qué repos se escanean, cada cuánto, y qué pasó en cada corrida.

Corre en su propio contenedor, sin root y sin acceso a Docker ni a los tokens: solo edita la
programación y los ajustes, y muestra el historial y los informes en modo lectura. Los escaneos
los lanza el programador del servidor. Solo escucha en localhost del servidor (ver web.sh).
"""
from __future__ import annotations

import argparse
import html
import json
import mimetypes
import os
import secrets
from datetime import date, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

from . import __version__
from . import programacion as prog

CONFIG = Path(os.environ.get("OMEGA_WEB_CONFIG", "/config"))
HISTORIAL = Path(os.environ.get("OMEGA_WEB_HISTORIAL", "/historial"))
INFORMES = Path(os.environ.get("OMEGA_WEB_INFORMES", "/informes"))
LIMITE_FORMULARIO = 64 * 1024
CORRIDAS_VISIBLES = 100
TOKEN_FORMULARIOS = secrets.token_urlsafe(32)

CABECERAS_APP = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; "
                               "frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
# Los informes son HTML generados con contenido de los repos: se muestran aislados del resto de la web.
CABECERAS_INFORME = {"Content-Security-Policy": "sandbox allow-scripts", "X-Content-Type-Options": "nosniff",
                     "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}

ESTILO = """
body{font-family:system-ui,sans-serif;margin:0;color:#1f2328;background:#f6f8fa}
header{background:#1f2328;color:#fff;padding:12px 24px;display:flex;gap:24px;align-items:center}
header a{color:#fff;text-decoration:none}header strong{font-size:18px;margin-right:16px}
main{max-width:1100px;margin:24px auto;padding:0 24px}
h1{font-size:22px}h2{font-size:17px;margin-top:32px}
table{border-collapse:collapse;width:100%;background:#fff}
th,td{border:1px solid #d0d7de;padding:6px 8px;text-align:left;font-size:14px;vertical-align:top}
th{background:#eaeef2}
form.linea{display:inline}
fieldset{background:#fff;border:1px solid #d0d7de;padding:12px 16px}
label{display:block;margin:8px 0 2px;font-size:14px}
input,select{padding:5px;font-size:14px}
button{padding:5px 10px;font-size:13px;cursor:pointer}
.aviso{background:#fff8c5;border:1px solid #d4a72c;padding:8px 12px}
.error{background:#ffebe9;border:1px solid #cf222e;padding:8px 12px}
.ok{color:#1a7f37}.falla{color:#cf222e}.nota{color:#57606a;font-size:13px}
"""

e = html.escape


# ---------------------------------------------------------------- vistas

def pagina(titulo: str, cuerpo: str, mensaje: str = "", es_error: bool = False) -> str:
    aviso = f'<p class="{"error" if es_error else "aviso"}">{e(mensaje)}</p>' if mensaje else ""
    return (f'<!doctype html><html lang="es"><head><meta charset="utf-8"><title>{e(titulo)} · Omega</title>'
            f'<link rel="stylesheet" href="/estilo.css"></head><body><header><strong>Omega</strong>'
            f'<a href="/">Programación</a><a href="/historial">Historial</a><a href="/ajustes">Ajustes</a>'
            f'<a href="/ver/informes/informe_global.html">Informe único</a>'
            f'<span class="nota">v{e(__version__)}</span></header><main><h1>{e(titulo)}</h1>{aviso}{cuerpo}'
            f'</main></body></html>')


def campo_token() -> str:
    return f'<input type="hidden" name="token" value="{TOKEN_FORMULARIOS}">'


def boton(identificador: str, accion: str, texto: str) -> str:
    return (f'<form class="linea" method="post" action="/programas/accion">{campo_token()}'
            f'<input type="hidden" name="id" value="{e(identificador)}">'
            f'<input type="hidden" name="accion" value="{accion}"><button>{e(texto)}</button></form>')


def fila_programa(programa: dict, estado: dict) -> str:
    identificador = programa.get("id", "")
    activo = programa.get("activo", True)
    if estado.get("en_curso") == programa.get("repo"):
        proxima = "escaneando ahora"
    elif programa.get("ahora"):
        proxima = "en cola (pedido manual)"
    else:
        proxima = estado.get("proximas", {}).get(identificador, "—") if activo else "pausado"
    acciones = " ".join([
        boton(identificador, "ahora", "Escanear ahora"),
        boton(identificador, "pausar" if activo else "activar", "Pausar" if activo else "Activar"),
        f'<a href="/editar?id={quote(identificador)}">Editar</a>',
        f'<a href="/borrar?id={quote(identificador)}">Borrar</a>',
    ])
    return (f"<tr><td>{e(programa.get('repo', ''))}</td><td>{e(prog.describir(programa))}</td>"
            f"<td>{e(str(proxima).replace('T', ' '))}</td>"
            f"<td>{e(str(programa.get('ultima') or '—').replace('T', ' '))}</td><td>{acciones}</td></tr>")


def opciones(valores: dict | list, elegido) -> str:
    pares = valores.items() if isinstance(valores, dict) else enumerate(valores)
    return "".join(f'<option value="{e(str(v))}"{" selected" if str(v) == str(elegido) else ""}>{e(t)}</option>'
                   for v, t in pares)


def formulario(programa: dict | None = None) -> str:
    p = programa or {"frecuencia": "semanal", "dia_semana": 0, "dia_mes": 1, "hora": "02:00", "activo": True,
                     "desde": date.today().isoformat()}
    identificador = p.get("id", "")
    repo = (f'<input type="hidden" name="repo" value="{e(p["repo"])}"><p><strong>{e(p["repo"])}</strong></p>'
            if identificador else
            '<label>Repo (dueño/repo)</label><input name="repo" required size="40" placeholder="mi-org/pagos-api">')
    return (f'<form method="post" action="/programas/guardar"><fieldset>{campo_token()}'
            f'<input type="hidden" name="id" value="{e(identificador)}">{repo}'
            f'<label>Frecuencia</label><select name="frecuencia">{opciones(prog.FRECUENCIAS, p["frecuencia"])}</select>'
            f'<label>Día de la semana <span class="nota">(solo semanal)</span></label>'
            f'<select name="dia_semana">{opciones(prog.DIAS_SEMANA, p.get("dia_semana", 0))}</select>'
            f'<label>Día del mes <span class="nota">(solo mensual, de 1 a {prog.DIA_MES_MAXIMO})</span></label>'
            f'<input type="number" name="dia_mes" min="1" max="{prog.DIA_MES_MAXIMO}" value="{e(str(p.get("dia_mes", 1)))}">'
            f'<label>Primera fecha <span class="nota">(solo cada 15 días)</span></label>'
            f'<input type="date" name="desde" value="{e(p.get("desde", date.today().isoformat()))}">'
            f'<label>Hora del servidor</label><input type="time" name="hora" required value="{e(p["hora"])}">'
            f'<label><input type="checkbox" name="activo" value="1"{" checked" if p.get("activo", True) else ""}> '
            f'Activo</label><p><button>{"Guardar cambios" if identificador else "Agregar"}</button></p>'
            f'</fieldset></form>')


def vista_programacion(mensaje: str = "", es_error: bool = False) -> str:
    with prog.bloqueo(CONFIG):
        programas = prog.cargar_programas(CONFIG)
    estado = prog.leer(CONFIG / "estado.json", {})
    ajustes = prog.cargar_ajustes(CONFIG)
    filas = "".join(fila_programa(p, estado) for p in programas) or \
        '<tr><td colspan="5">Todavía no hay repos programados.</td></tr>'
    envio = "activado" if ajustes["enviar_defectdojo"] else "desactivado"
    programador = estado.get("actualizado")
    salud = (f"El programador revisó por última vez a las {e(programador.replace('T', ' '))}."
             if programador else "El programador todavía no corrió: revisá que esté instalado (./programar.sh estado).")
    cuerpo = (f'<p class="nota">{salud} Envío a DefectDojo: {envio} (se cambia en Ajustes).</p>'
              f'<table><tr><th>Repo</th><th>Cuándo</th><th>Próxima</th><th>Última</th><th>Acciones</th></tr>'
              f'{filas}</table><h2>Agregar un repo</h2>{formulario()}')
    return pagina("Programación", cuerpo, mensaje, es_error)


def vista_editar(identificador: str) -> str:
    with prog.bloqueo(CONFIG):
        programa = prog.buscar(prog.cargar_programas(CONFIG), identificador)
    return pagina(f"Editar {programa['repo']}", formulario(programa) + '<p><a href="/">Volver</a></p>')


def vista_borrar(identificador: str) -> str:
    with prog.bloqueo(CONFIG):
        programa = prog.buscar(prog.cargar_programas(CONFIG), identificador)
    cuerpo = (f"<p>{e(programa['repo'])} sale de la programación. Sus informes y su historial no se borran.</p>"
              f"{boton(identificador, 'borrar', 'Sí, sacarlo de la programación')} <a href=\"/\">Cancelar</a>")
    return pagina(f"¿Sacar {programa['repo']}?", cuerpo)


def leer_corridas() -> list[dict]:
    try:
        lineas = (HISTORIAL / "corridas.jsonl").read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    corridas = []
    for linea in lineas[-CORRIDAS_VISIBLES:]:
        try:
            corridas.append(json.loads(linea))
        except ValueError:
            continue
    return list(reversed(corridas))


def fila_corrida(corrida: dict) -> str:
    ok = corrida.get("resultado") == "ok"
    resultado = "OK" if ok else f"Falló en {corrida.get('paso_fallido') or '?'}"
    informe = (f'<a href="/ver/informes/{quote(corrida["informe"])}/informe.html">Ver</a>'
               if corrida.get("informe") else "—")
    log = f'<a href="/ver/historial/{quote(corrida["log"])}">Log</a>' if corrida.get("log") else "—"
    return (f"<tr><td>{e(str(corrida.get('inicio', '')).replace('T', ' '))}</td><td>{e(corrida.get('repo', ''))}</td>"
            f"<td>{e(corrida.get('motivo', ''))}</td><td class=\"{'ok' if ok else 'falla'}\">{e(resultado)}</td>"
            f"<td>{'Sí' if corrida.get('enviado') else 'No'}</td><td>{informe}</td><td>{log}</td></tr>")


def vista_historial() -> str:
    filas = "".join(fila_corrida(c) for c in leer_corridas()) or '<tr><td colspan="7">Sin corridas todavía.</td></tr>'
    cuerpo = ('<table><tr><th>Inicio</th><th>Repo</th><th>Motivo</th><th>Resultado</th><th>Enviado a DD</th>'
              f'<th>Informe</th><th>Log</th></tr>{filas}</table>'
              f'<p class="nota">Se muestran las últimas {CORRIDAS_VISIBLES} corridas.</p>')
    return pagina("Historial", cuerpo)


def vista_ajustes(mensaje: str = "", es_error: bool = False) -> str:
    a = prog.cargar_ajustes(CONFIG)

    def marcado(clave: str) -> str:
        return " checked" if a[clave] else ""

    cuerpo = (f'<form method="post" action="/ajustes"><fieldset>{campo_token()}'
              f'<label><input type="checkbox" name="enviar_defectdojo" value="1"{marcado("enviar_defectdojo")}> '
              f'Enviar a DefectDojo después de cada escaneo programado</label>'
              f'<label>URL de DefectDojo</label><input name="dd_url" size="50" value="{e(a["dd_url"])}" '
              f'placeholder="https://defectdojo.tuempresa.com">'
              f'<label>Tipo de producto</label><input name="dd_tipo_producto" size="30" value="{e(a["dd_tipo_producto"])}">'
              f'<label>Prefijo para el nombre de cada producto <span class="nota">(vacío en producción; '
              f'por ejemplo PRUEBA- para probar)</span></label>'
              f'<input name="dd_prefijo_producto" size="20" value="{e(a["dd_prefijo_producto"])}">'
              f'<label><input type="checkbox" name="consultar_kev" value="1"{marcado("consultar_kev")}> '
              f'Consultar KEV y EPSS para priorizar</label><p><button>Guardar</button></p></fieldset></form>'
              f'<p class="nota">El token de DefectDojo no se carga acá: se guarda en el servidor con '
              f'<code>./programar.sh tokens</code>.</p>')
    return pagina("Ajustes", cuerpo, mensaje, es_error)


# ---------------------------------------------------------------- acciones

def guardar_programa(datos: dict) -> str:
    with prog.bloqueo(CONFIG):
        programas = prog.cargar_programas(CONFIG)
        limpio = prog.validar_programa(datos, date.today())
        if datos.get("id"):
            prog.actualizar(programas, datos["id"], limpio)
            mensaje = f"Guardados los cambios de {limpio['repo']}."
        else:
            prog.agregar(programas, limpio, datetime.now())
            mensaje = f"{limpio['repo']} quedó programado."
        prog.guardar_programas(CONFIG, programas)
    return mensaje


def accion_programa(datos: dict) -> str:
    with prog.bloqueo(CONFIG):
        programas = prog.cargar_programas(CONFIG)
        programa = prog.buscar(programas, datos.get("id", ""))
        accion = datos.get("accion")
        if accion == "ahora":
            programa["ahora"] = True
            mensaje = f"{programa['repo']}: el programador lo toma en menos de un minuto."
        elif accion in ("pausar", "activar"):
            programa["activo"] = accion == "activar"
            mensaje = f"{programa['repo']}: {'activado' if programa['activo'] else 'pausado'}."
        elif accion == "borrar":
            programas.remove(programa)
            mensaje = f"{programa['repo']} salió de la programación. Sus informes no se borran."
        else:
            raise prog.ErrorProgramacion("Acción desconocida")
        prog.guardar_programas(CONFIG, programas)
    return mensaje


def guardar_ajustes(datos: dict) -> str:
    with prog.bloqueo(CONFIG):
        prog.guardar_ajustes(CONFIG, datos)
    return "Ajustes guardados. Se aplican desde el próximo escaneo."


# ---------------------------------------------------------------- servidor

def archivo_seguro(base: Path, relativo: str) -> Path | None:
    destino = (base / relativo).resolve()
    try:
        destino.relative_to(base.resolve())
    except ValueError:
        return None
    return destino if destino.is_file() else None


class Manejador(BaseHTTPRequestHandler):
    server_version = "Omega"
    sys_version = ""

    def log_message(self, formato, *args):  # sin datos del pedido en los logs del contenedor
        return

    def responder(self, cuerpo: bytes, tipo: str, cabeceras: dict, estado: HTTPStatus = HTTPStatus.OK) -> None:
        self.send_response(estado)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(cuerpo)))
        for clave, valor in cabeceras.items():
            self.send_header(clave, valor)
        self.end_headers()
        self.wfile.write(cuerpo)

    def html(self, contenido: str, estado: HTTPStatus = HTTPStatus.OK) -> None:
        self.responder(contenido.encode(), "text/html; charset=utf-8", CABECERAS_APP, estado)

    def redirigir(self, destino: str) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", destino)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):  # noqa: N802
        partes = urlsplit(self.path)
        consulta = {k: v[0] for k, v in parse_qs(partes.query).items()}
        ruta = partes.path
        try:
            if ruta == "/":
                self.html(vista_programacion(consulta.get("m", ""), consulta.get("err") == "1"))
            elif ruta == "/editar":
                self.html(vista_editar(consulta.get("id", "")))
            elif ruta == "/borrar":
                self.html(vista_borrar(consulta.get("id", "")))
            elif ruta == "/historial":
                self.html(vista_historial())
            elif ruta == "/ajustes":
                self.html(vista_ajustes(consulta.get("m", ""), consulta.get("err") == "1"))
            elif ruta == "/estilo.css":
                self.responder(ESTILO.encode(), "text/css; charset=utf-8", {"Cache-Control": "no-store"})
            elif ruta == "/salud":
                self.responder(b"ok\n", "text/plain; charset=utf-8", CABECERAS_APP)
            elif ruta.startswith("/ver/informes/") or ruta.startswith("/ver/historial/"):
                self.servir_archivo(ruta)
            else:
                self.html(pagina("No existe", "<p>Esa página no existe.</p>"), HTTPStatus.NOT_FOUND)
        except prog.ErrorProgramacion as error:
            self.html(pagina("Error", f"<p>{e(str(error))}</p>"), HTTPStatus.BAD_REQUEST)

    def servir_archivo(self, ruta: str) -> None:
        base, relativo = (INFORMES, ruta[len("/ver/informes/"):]) if ruta.startswith("/ver/informes/") else \
            (HISTORIAL, ruta[len("/ver/historial/"):])
        archivo = archivo_seguro(base, unquote(relativo))
        if archivo is None:
            self.html(pagina("No existe", "<p>Ese archivo no existe o todavía no se generó.</p>"), HTTPStatus.NOT_FOUND)
            return
        tipo = mimetypes.guess_type(archivo.name)[0] or "text/plain"
        if archivo.suffix in (".log", ".sarif", ".txt"):
            tipo = "text/plain"
        if tipo.startswith("text/") or tipo in ("application/json", "image/svg+xml"):
            tipo += "; charset=utf-8"
        self.responder(archivo.read_bytes(), tipo, CABECERAS_INFORME)

    def leer_formulario(self) -> dict | None:
        largo = int(self.headers.get("Content-Length") or 0)
        if largo > LIMITE_FORMULARIO:
            return None
        datos = {k: v[0] for k, v in parse_qs(self.rfile.read(largo).decode("utf-8", "replace")).items()}
        return datos if secrets.compare_digest(datos.get("token", ""), TOKEN_FORMULARIOS) else None

    def do_POST(self):  # noqa: N802
        acciones = {"/programas/guardar": (guardar_programa, "/"), "/programas/accion": (accion_programa, "/"),
                    "/ajustes": (guardar_ajustes, "/ajustes")}
        ruta = urlsplit(self.path).path
        if ruta not in acciones:
            self.html(pagina("No existe", "<p>Esa acción no existe.</p>"), HTTPStatus.NOT_FOUND)
            return
        datos = self.leer_formulario()
        if datos is None:
            self.html(pagina("Formulario vencido", '<p>Recargá la página y volvé a intentar.</p>'), HTTPStatus.FORBIDDEN)
            return
        funcion, volver = acciones[ruta]
        try:
            self.redirigir(f"{volver}?m={quote(funcion(datos))}")
        except prog.ErrorProgramacion as error:
            self.redirigir(f"{volver}?err=1&m={quote(str(error))}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="web", description="Web de gestión de Omega")
    p.add_argument("--host", default="0.0.0.0", help="dentro del contenedor; web.sh lo publica solo en localhost")
    p.add_argument("--puerto", type=int, default=8080)
    args = p.parse_args(argv)
    servidor = ThreadingHTTPServer((args.host, args.puerto), Manejador)
    print(f"Omega web escuchando en el puerto {args.puerto}", flush=True)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
