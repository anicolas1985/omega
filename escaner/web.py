"""Web de gestión de Omega: qué repos se escanean, cada cuánto, y qué pasó en cada corrida.

Corre sin root y sin acceso a Docker: edita la programación y los ajustes, y muestra el historial y
los informes en modo lectura. Los escaneos los lanza el programador. Solo escucha en localhost.

Escaneo único (solo en modo servicio): el token que se escribe en el formulario no se guarda en la
configuración ni en el historial; pasa al programador en un archivo temporal en RAM que se borra al
usarlo (ver escaner/unicos.py).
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
from . import unicos
from .carriles import GRUPOS
from .clonado import PROVEEDORES, ErrorOrigen, interpretar_url, validar_ref, validar_subcarpeta

CONFIG = Path(os.environ.get("OMEGA_WEB_CONFIG", "/config"))
HISTORIAL = Path(os.environ.get("OMEGA_WEB_HISTORIAL", "/historial"))
INFORMES = Path(os.environ.get("OMEGA_WEB_INFORMES", "/informes"))
LIMITE_FORMULARIO = 64 * 1024
CORRIDAS_VISIBLES = 100
TOKEN_FORMULARIOS = secrets.token_urlsafe(32)
MODO_SERVICIO = os.environ.get("OMEGA_MODO") == "servicio"
PEDIDOS_VISIBLES = 20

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
.opcion{display:flex;gap:8px;align-items:flex-start;margin:6px 0}.opcion input{margin-top:3px}
textarea{font-family:monospace;font-size:13px;padding:5px}
"""
AYUDA_PROVEEDOR = {
    "github": "URL: https://github.com/dueño/repo · Token fine-grained con Contents: Read-only, solo para ese repo.",
    "gitlab": "URL: https://gitlab.com/grupo/repo · Usuario: el tuyo u oauth2 · Token con read_repository.",
    "codecommit": "URL: https://git-codecommit.REGIÓN.amazonaws.com/v1/repos/REPO · Usuario y contraseña: "
                  "las credenciales Git HTTPS del usuario IAM, con permiso solo de lectura.",
}

e = html.escape


# ---------------------------------------------------------------- vistas

def pagina(titulo: str, cuerpo: str, mensaje: str = "", es_error: bool = False, refrescar: int = 0) -> str:
    aviso = f'<p class="{"error" if es_error else "aviso"}">{e(mensaje)}</p>' if mensaje else ""
    refresco = f'<meta http-equiv="refresh" content="{refrescar}">' if refrescar else ""
    return (f'<!doctype html><html lang="es"><head><meta charset="utf-8">{refresco}<title>{e(titulo)} · Omega</title>'
            f'<link rel="stylesheet" href="/estilo.css"></head><body><header><strong>Omega</strong>'
            f'<a href="/">Programación</a><a href="/unico">Escaneo único</a><a href="/historial">Historial</a>'
            f'<a href="/ajustes">Ajustes</a><a href="/ver/informes/informe_global.html">Informe global</a>'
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
              f'Consultar KEV y EPSS para priorizar</label>'
              f'<label>Servidores de Git permitidos para el escaneo único <span class="nota">(uno por línea; '
              f'* reemplaza una parte del nombre, por ejemplo git-codecommit.*.amazonaws.com)</span></label>'
              f'<textarea name="servidores_git" rows="5" cols="50">{e(chr(10).join(a["servidores_git"]))}</textarea>'
              f'<p><button>Guardar</button></p></fieldset></form>'
              f'<p class="nota">El token de DefectDojo no se carga acá: se guarda con '
              f'<code>docker compose exec omega omega tokens</code>.</p>')
    return pagina("Ajustes", cuerpo, mensaje, es_error)

def vista_unico(mensaje: str = "", es_error: bool = False) -> str:
    if not MODO_SERVICIO:
        return pagina("Escaneo único", "<p>El escaneo único está disponible cuando Omega corre como servicio "
                                       "(docker compose).</p>")
    ayudas = "".join(f"<li><strong>{e(PROVEEDORES[p])}:</strong> {e(t)}</li>" for p, t in AYUDA_PROVEEDOR.items())
    cuerpo = (f'<p>Escanea un repo una sola vez, sin programarlo. Primero se clona y se analiza qué contiene; '
              f'después elegís qué escanear.</p>'
              f'<form method="post" action="/unico/nuevo" autocomplete="off"><fieldset>{campo_token()}'
              f'<label>Proveedor</label><select name="proveedor">{opciones(PROVEEDORES, "github")}</select>'
              f'<label>URL del repo</label><input name="url" required size="70" '
              f'placeholder="https://github.com/mi-org/pagos-api">'
              f'<label>Usuario <span class="nota">(GitLab y CodeCommit; en GitHub puede quedar vacío)</span></label>'
              f'<input name="usuario" size="30" autocomplete="off">'
              f'<label>Token o contraseña <span class="nota">(se usa una vez y se descarta; vacío para repos '
              f'públicos)</span></label><input type="password" name="secreto" size="50" autocomplete="new-password">'
              f'<label><input type="checkbox" name="usar_guardado" value="1"> Usar el token guardado '
              f'<span class="nota">(el que se cargó con omega tokens)</span></label>'
              f'<label>Rama, tag o commit <span class="nota">(opcional; vacío = rama principal; un commit va con '
              f'sus 40 caracteres)</span></label><input name="ref" size="40">'
              f'<label>Subcarpeta <span class="nota">(opcional, para escanear solo una parte)</span></label>'
              f'<input name="subcarpeta" size="40" placeholder="servicios/pagos">'
              f'<label><input type="checkbox" name="historia" value="1"> Historial completo '
              f'<span class="nota">(busca secretos también en commits viejos; tarda más)</span></label>'
              f'<p><button>Analizar repo</button></p></fieldset></form>'
              f'<ul class="nota">{ayudas}</ul>{tabla_pedidos()}')
    return pagina("Escaneo único", cuerpo, mensaje, es_error)


def tabla_pedidos() -> str:
    pedidos = unicos.listar(CONFIG)[:PEDIDOS_VISIBLES]
    if not pedidos:
        return ""
    filas = "".join(
        f'<tr><td>{e(str(p.get("creado", "")).replace("T", " "))}</td><td>{e(p.get("descripcion", ""))}</td>'
        f'<td>{e(unicos.NOMBRES_ESTADO.get(p.get("estado"), p.get("estado", "")))}</td>'
        f'<td><a href="/unico/ver?id={quote(p["id"])}">Abrir</a></td></tr>' for p in pedidos)
    return (f'<h2>Últimos pedidos</h2><table><tr><th>Creado</th><th>Repo</th><th>Estado</th><th></th></tr>'
            f'{filas}</table>')


def vista_pedido(identificador: str, mensaje: str = "", es_error: bool = False) -> str:
    pedido = unicos.leer(CONFIG, identificador)
    estado = pedido.get("estado")
    titulo = f"Escaneo único: {pedido.get('descripcion', '')}"
    datos = (f'<p><strong>Estado:</strong> {e(unicos.NOMBRES_ESTADO.get(estado, estado))}'
             f'{" · " + e(pedido["ref"]) if pedido.get("ref") else ""}'
             f'{" · subcarpeta " + e(pedido["subcarpeta"]) if pedido.get("subcarpeta") else ""}'
             f'{" · commit " + e(pedido["commit"][:12]) if pedido.get("commit") else ""}</p>')
    if pedido.get("mensaje"):
        datos += f'<p class="error">{e(pedido["mensaje"])}</p>'
    log = f'<a href="/ver/historial/logs/unico_{quote(identificador)}.log">Ver log</a>'
    if estado in unicos.EN_CURSO:
        cuerpo = (f'{datos}<p class="nota">Esta página se actualiza sola cada 5 segundos.</p><p>{log}</p>'
                  f'{boton_pedido(identificador, "/unico/cancelar", "Cancelar")}')
        return pagina(titulo, cuerpo, mensaje, es_error, refrescar=5)
    if estado == "analizado":
        cuerpo = datos + formulario_carriles(pedido) + f'<p>{log}</p>'
    elif estado == "terminado":
        informe = (f'<a href="/ver/informes/{quote(pedido["informe"])}/informe.html">Ver informe</a> · '
                   if pedido.get("informe") else "")
        envio = " · Enviado a DefectDojo" if pedido.get("enviado") else ""
        cuerpo = f'{datos}<p>{informe}{log}{envio}</p><p><a href="/unico">Hacer otro escaneo único</a></p>'
    else:
        cuerpo = f'{datos}<p>{log}</p><p><a href="/unico">Volver a intentar</a></p>'
    return pagina(titulo, cuerpo, mensaje, es_error)


def formulario_carriles(pedido: dict) -> str:
    ajustes = prog.cargar_ajustes(CONFIG)
    sugeridos = set(pedido.get("sugeridos", []))
    encontrado = (f'<p>Se encontró: lenguajes <strong>{e(", ".join(pedido.get("lenguajes", [])) or "ninguno")}'
                  f'</strong> · infraestructura <strong>{e(", ".join(pedido.get("tecnologias", [])) or "ninguna")}'
                  f'</strong> · {e(str(pedido.get("archivos", 0)))} archivos.</p>')
    casillas = "".join(
        f'<label class="opcion"><input type="checkbox" name="g_{g}" value="1"{" checked" if g in sugeridos else ""}>'
        f'<span>{e(texto)}{"" if g in sugeridos else " <span class=nota>(no parece aplicar a este repo)</span>"}'
        f'</span></label>' for g, texto in GRUPOS.items())
    kev = " checked" if ajustes["consultar_kev"] else ""
    sin_dd = "" if ajustes["dd_url"] else " disabled"
    nota_dd = "" if ajustes["dd_url"] else ' <span class="nota">(falta la URL de DefectDojo en Ajustes)</span>'
    return (f'{encontrado}<form method="post" action="/unico/escanear"><fieldset>{campo_token()}'
            f'<input type="hidden" name="id" value="{e(pedido["id"])}"><p><strong>Qué escanear</strong></p>{casillas}'
            f'<p><strong>Opciones</strong></p>'
            f'<label class="opcion"><input type="checkbox" name="kev" value="1"{kev}><span>Consultar KEV y EPSS '
            f'para priorizar</span></label>'
            f'<label class="opcion"><input type="checkbox" name="enviar" value="1"{sin_dd}><span>Enviar el resultado '
            f'a DefectDojo{nota_dd}</span></label>'
            f'<p><button>Escanear</button></p></fieldset></form>'
            f'{boton_pedido(pedido["id"], "/unico/cancelar", "Cancelar")}')


def boton_pedido(identificador: str, accion: str, texto: str) -> str:
    return (f'<form class="linea" method="post" action="{accion}">{campo_token()}'
            f'<input type="hidden" name="id" value="{e(identificador)}"><button>{e(texto)}</button></form>')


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


def nuevo_unico(datos: dict) -> tuple[str, str]:
    if not MODO_SERVICIO:
        raise prog.ErrorProgramacion("El escaneo único está disponible cuando Omega corre como servicio")
    ajustes = prog.cargar_ajustes(CONFIG)
    proveedor = datos.get("proveedor", "")
    secreto = datos.get("secreto", "")
    usuario = datos.get("usuario", "").strip()
    try:
        origen = interpretar_url(proveedor, datos.get("url", ""), ajustes["servidores_git"])
        ref = validar_ref(datos.get("ref", ""))
        subcarpeta = validar_subcarpeta(datos.get("subcarpeta", ""))
    except ErrorOrigen as error:
        raise prog.ErrorProgramacion(str(error)) from None
    if len(usuario) > 100 or any(c in usuario for c in ":\r\n\t "):
        raise prog.ErrorProgramacion("El usuario no es válido")
    if len(secreto) > 4096 or any(c in secreto for c in "\r\n"):
        raise prog.ErrorProgramacion("El token no es válido")
    if proveedor == "codecommit" and not secreto and not datos.get("usar_guardado"):
        raise prog.ErrorProgramacion("CodeCommit necesita usuario y contraseña de las credenciales Git HTTPS")
    pedido = {"proveedor": origen.proveedor, "servidor": origen.servidor, "ruta": list(origen.ruta),
              "descripcion": origen.descripcion, "usuario": usuario, "ref": ref, "subcarpeta": subcarpeta,
              "historia": bool(datos.get("historia")),
              "usar_guardado": bool(datos.get("usar_guardado")) and not secreto}
    identificador = unicos.crear(CONFIG, pedido, secreto)
    return "Pedido creado: Omega está clonando y analizando el repo.", f"/unico/ver?id={identificador}"


def elegir_carriles(datos: dict) -> tuple[str, str]:
    identificador = datos.get("id", "")
    grupos = [g for g in GRUPOS if datos.get(f"g_{g}")]
    if not grupos:
        raise prog.ErrorProgramacion("Elegí al menos una opción de escaneo")
    unicos.cambiar_estado(CONFIG, identificador, ("analizado",), "pendiente-escaneo", grupos=grupos,
                          kev=bool(datos.get("kev")), enviar=bool(datos.get("enviar")))
    unicos.despertar(CONFIG)
    return "Escaneo en cola.", f"/unico/ver?id={identificador}"


def cancelar_unico(datos: dict) -> tuple[str, str]:
    identificador = datos.get("id", "")
    unicos.cambiar_estado(CONFIG, identificador, ("pendiente-analisis", "analizado", "pendiente-escaneo"),
                          "cancelado", mensaje="Cancelado desde la web")
    unicos.descartar_token(identificador)
    return "Pedido cancelado.", f"/unico/ver?id={identificador}"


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
            elif ruta == "/unico":
                self.html(vista_unico(consulta.get("m", ""), consulta.get("err") == "1"))
            elif ruta == "/unico/ver":
                self.html(vista_pedido(consulta.get("id", ""), consulta.get("m", ""), consulta.get("err") == "1"))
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
                    "/ajustes": (guardar_ajustes, "/ajustes"), "/unico/nuevo": (nuevo_unico, "/unico"),
                    "/unico/escanear": (elegir_carriles, "/unico"), "/unico/cancelar": (cancelar_unico, "/unico")}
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
            resultado = funcion(datos)
        except prog.ErrorProgramacion as error:
            separador = "&" if "?" in volver else "?"
            self.redirigir(f"{volver}{separador}err=1&m={quote(str(error))}")
            return
        finally:
            datos.pop("secreto", None)
        mensaje, destino = resultado if isinstance(resultado, tuple) else (resultado, volver)
        separador = "&" if "?" in destino else "?"
        self.redirigir(f"{destino}{separador}m={quote(mensaje)}")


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
