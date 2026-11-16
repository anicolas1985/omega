"""Web de gestión de Omega: programación, escaneo único, historial con el detalle de cada corrida y ajustes.

Corre sin root y sin acceso a Docker: edita la programación y los ajustes, y muestra el historial y los
informes en modo lectura. Los escaneos los lanza el programador. Solo escucha en localhost.

Seguridad de la página: CSP sin scripts ni estilos en línea (todo el diseño está en /estilo.css), formularios
con token anti-CSRF, y los informes generados (HTML con contenido de los repos) se sirven aislados con
"sandbox". Escaneo único (solo en modo servicio): el token del formulario no se guarda en la configuración
ni en el historial; pasa al programador en un archivo temporal en RAM que se borra al usarlo (escaner/unicos.py).
"""
from __future__ import annotations

import argparse
import html
import json
import mimetypes
import os
import re
import secrets
import time
from datetime import date, datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

from .web_diagramas import ESTILO_DG, pagina_diagramas
from . import __version__
from . import programacion as prog
from . import borrado, cripto, practicas
from . import repos as repos_locales
from . import progreso as prg
from . import unicos
from .carriles import GRUPOS, FRAMEWORKS_CHECKOV, marcos_viables
from .deteccion import QUE_REVISA
from .modelo import motivo_incompleta
from .procesamiento import generar_consolidado
from .clonado import PROVEEDORES, ErrorOrigen, interpretar_url, validar_ref, validar_subcarpeta

CONFIG = Path(os.environ.get("OMEGA_WEB_CONFIG", "/config"))
HISTORIAL = Path(os.environ.get("OMEGA_WEB_HISTORIAL", "/historial"))
INFORMES = Path(os.environ.get("OMEGA_WEB_INFORMES", "/informes"))
REPOS = Path(os.environ.get("OMEGA_WEB_REPOS", "/datos/repos"))
DATOS = Path(os.environ["OMEGA_DATOS"]) if os.environ.get("OMEGA_DATOS") else None
LIMITE_FORMULARIO = 64 * 1024
CORRIDAS_VISIBLES = 100
TOKEN_FORMULARIOS = secrets.token_urlsafe(32)
MODO_SERVICIO = os.environ.get("OMEGA_MODO") == "servicio"
PEDIDOS_VISIBLES = 8
LINEAS_LOG = 3000
SEGMENTO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
ORDEN_PRIORIDAD = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}
ORDEN_SEVERIDAD = {"critica": 0, "alta": 1, "media": 2, "baja": 3, "info": 4}
ORDEN_RIESGO = {"Crítico": 0, "Alto": 1, "Medio": 2, "Bajo": 3}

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

AYUDA_PROVEEDOR = {
    "github": "URL: https://github.com/dueño/repo · Token fine-grained con Contents: Read-only, solo para ese repo.",
    "gitlab": "URL: https://gitlab.com/grupo/repo · Usuario: el tuyo u oauth2 · Token con read_repository.",
    "codecommit": "URL: https://git-codecommit.REGIÓN.amazonaws.com/v1/repos/REPO · Usuario y contraseña: "
                  "las credenciales Git HTTPS del usuario IAM, con permiso solo de lectura.",
}
NOTA_PROVEEDOR = {"github": "github.com o servidor propio", "gitlab": "gitlab.com o servidor propio",
                  "codecommit": "por región"}
DESCRIPCION_GRUPO = {
    "sca": ("Trivy, Grype, OSV-Scanner", "Librerías con vulnerabilidades conocidas, priorizadas por si se explotan hoy."),
    "sast": ("Semgrep", "Inyecciones, criptografía débil, validaciones que faltan."),
    "datos": ("Semgrep con reglas propias", "Tarjetas, cuentas, tokens y datos sensibles en el código y en los logs."),
    "flujo": ("Bearer", "Por dónde viajan los datos sensibles y a qué servicios de terceros."),
    "secretos": ("Trivy", "Claves, contraseñas y tokens escritos en el código."),
    "iac": ("Checkov, Trivy", "Dockerfile, Terraform, Kubernetes y CI con configuraciones inseguras."),
    "sbom": ("cdxgen", "Lista de componentes del proyecto. Base del diagrama de dependencias y del SCA."),
    "cbom": ("cdxgen", "Inventario de criptografía: qué algoritmos y librerías de cifrado usa el código. "
                       "Hoy cubre sobre todo Java y Python; suma tiempo al escaneo."),
    "practicas": ("Scorecard + Omega", "Workflows peligrosos, permisos del CI, dependencias sin fijar, binarios, "
                                      "lockfiles, archivos .env y otras prácticas del repo. Tarda segundos."),
}
ORDEN_GRUPOS = ("sca", "sast", "datos", "flujo", "secretos", "iac", "practicas", "sbom", "cbom")

ESTILO = """
*{box-sizing:border-box}
body{margin:0;font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;font-size:14px;color:#1B1F27;background:#F6F7F9;line-height:1.45}
a{color:#2F5BEA}a:hover{color:#1E40AF}
code,pre,.mono{font-family:ui-monospace,"JetBrains Mono",Menlo,Consolas,monospace;font-size:13px}
.app{display:flex;flex-wrap:wrap;min-height:100vh}
.lateral{flex:1 1 220px;max-width:260px;background:#fff;border-right:1px solid #E3E6EB;padding:20px 14px;display:flex;flex-direction:column;gap:4px}
.marca{display:flex;align-items:center;gap:10px;padding:4px 12px 20px}
.marca-logo{width:32px;height:32px;border-radius:8px;background:#1B1F27;color:#fff;display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:600}
.marca-nombre{font-size:18px;font-weight:600;letter-spacing:.04em}
.marca-sub{font-size:12px;color:#5B6472}
.nav{display:flex;align-items:center;gap:10px;min-height:40px;padding:0 12px;border-radius:8px;color:#1B1F27;text-decoration:none}
.nav:hover{background:#F2F4F7;color:#1B1F27}
.nav.activo{background:#EAF0FF;color:#2F5BEA;font-weight:600}
.pie{margin-top:auto;padding:16px 12px 0;border-top:1px solid #E3E6EB;font-size:12px;color:#5B6472;display:flex;flex-direction:column;gap:6px}
.punto{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:#98A2B3}
.punto.ok{background:#067647}.punto.mal{background:#B42318}.punto.aviso{background:#B54708}
main{flex:999 1 560px;min-width:0;padding:32px 40px 48px}
.contenido{max-width:1120px;margin:0 auto;display:flex;flex-direction:column;gap:24px}
.migas{font-size:13px;color:#5B6472}
.cabecera{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap}
h1{margin:0;font-size:26px;font-weight:600}
h2{margin:0;font-size:17px;font-weight:600}
h3{margin:0;font-size:15px;font-weight:600}
.bajada{margin:4px 0 0;color:#5B6472}
.acciones{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.tarjeta{background:#fff;border:1px solid #E3E6EB;border-radius:12px;padding:20px 24px}
.tarjeta.compacta{padding:16px 18px}
.tarjeta.destacada{border-color:#C7D4FB}
.tarjeta.info{background:#EAF0FF;border-color:#C7D4FB}
.tarjeta.alerta{background:#FEE4E2;border-color:#FDA29B}
.titulo-tarjeta{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px}
.grilla{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px}
.grilla.angosta{grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.grilla.ancha{grid-template-columns:repeat(auto-fit,minmax(300px,1fr))}
.metrica-etiqueta{font-size:13px;color:#5B6472}
.metrica-valor{font-size:24px;font-weight:600;margin-top:4px}
.metrica-nota{font-size:13px;color:#5B6472;margin-top:2px}
.nota{font-size:13px;color:#5B6472}
.boton,button{display:inline-flex;align-items:center;gap:6px;white-space:nowrap;min-height:40px;padding:0 14px;border-radius:8px;font:inherit;font-weight:500;text-decoration:none;background:#fff;color:#1B1F27;border:1px solid #D0D5DD;cursor:pointer}
.boton:hover,button:hover{background:#F2F4F7;color:#1B1F27}
.boton.primario,button.primario{background:#2F5BEA;border-color:#2F5BEA;color:#fff}
.boton.primario:hover,button.primario:hover{background:#1E40AF;color:#fff}
.boton.chico,button.chico{min-height:34px;padding:0 10px;font-size:13px}
form.linea{display:inline}
.tabla{overflow-x:auto}
table{width:100%;border-collapse:collapse;min-width:720px}
th{text-align:left;font-size:12px;font-weight:500;color:#5B6472;padding:10px 12px;border-bottom:1px solid #E3E6EB;white-space:nowrap}
td{padding:12px;border-bottom:1px solid #E3E6EB;vertical-align:middle}
tr:last-child td{border-bottom:0}
.sub{display:block;font-size:13px;color:#5B6472}
.etiqueta{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:6px;font-size:12px;font-weight:500;white-space:nowrap;background:#EEF1F5;color:#475467}
.e-P0,.e-critico,.e-mal{background:#FEE4E2;color:#B42318}
.e-P1,.e-alto{background:#FFEAD5;color:#B93815}
.e-P2,.e-medio,.e-aviso{background:#FEF0C7;color:#93370D}
.e-P3{background:#EEF1F5;color:#475467}
.e-P4{background:#F2F4F7;color:#6B7280}
.e-bajo,.e-ok{background:#DCFAE6;color:#067647}
.e-info{background:#EAF0FF;color:#2F5BEA}
.metodo{display:inline-block;min-width:60px;text-align:center;font-family:ui-monospace,Menlo,monospace;font-size:12px;font-weight:600;padding:2px 6px;border-radius:6px;background:#EAF0FF;color:#2F5BEA}
.m-POST{background:#DCFAE6;color:#067647}.m-PUT,.m-PATCH{background:#FEF0C7;color:#93370D}.m-DELETE{background:#FEE4E2;color:#B42318}
.chips{display:flex;gap:8px;flex-wrap:wrap}
.chip{padding:4px 10px;border-radius:999px;border:1px solid #E3E6EB;background:#fff;font-size:13px}
.aviso{background:#FEF0C7;border:1px solid #FEC84B;color:#93370D;padding:10px 14px;border-radius:8px}
.error{background:#FEE4E2;border:1px solid #FDA29B;color:#B42318;padding:10px 14px;border-radius:8px}
.exito{background:#DCFAE6;border:1px solid #75E0A7;color:#067647;padding:10px 14px;border-radius:8px}
.formulario{display:flex;flex-direction:column;gap:18px}
label.campo{display:flex;flex-direction:column;gap:6px;font-weight:500}
label.campo .nota{font-weight:400}
input[type=text],input[type=url],input[type=password],input[type=number],input[type=date],input[type=time],input[type=search],select,textarea{min-height:40px;padding:0 12px;border:1px solid #D0D5DD;border-radius:8px;font:inherit;font-weight:400;background:#fff;width:100%}
textarea{padding:10px 12px;font-family:ui-monospace,Menlo,monospace;font-size:13px}
input:focus,select:focus,textarea:focus,button:focus-visible,.boton:focus-visible{outline:2px solid #2F5BEA;outline-offset:1px}
label.casilla{display:flex;gap:10px;align-items:flex-start;font-weight:400}
label.casilla input{margin-top:3px;width:16px;height:16px;flex-shrink:0}
.marcos{display:flex;flex-direction:column;gap:6px;margin-top:10px;padding-top:10px;border-top:1px solid #E3E6EB}
.marcos .casilla{font-size:13px}
.opciones-prov{display:flex;gap:10px;flex-wrap:wrap}
.opcion-prov{flex:1 1 180px;display:flex;gap:10px;align-items:flex-start;padding:14px;border-radius:10px;border:1px solid #E3E6EB;background:#fff;cursor:pointer}
.opcion-prov:has(input:checked){border:2px solid #2F5BEA;background:#EAF0FF}
.opcion-grupo{display:flex;gap:12px;align-items:flex-start;padding:16px;border-radius:12px;border:1px solid #E3E6EB;background:#fff;cursor:pointer}
.opcion-grupo:has(input:checked){border:2px solid #2F5BEA;background:#EAF0FF}
.opcion-grupo input{margin-top:3px;width:16px;height:16px}
.opcion-titulo{display:block;font-weight:600;font-size:15px}
.opcion-herr{display:block;font-size:12px;color:#5B6472;margin-top:2px}
.opcion-desc{display:block;font-size:13px;margin-top:8px}
.opcion-nota{display:block;font-size:12px;color:#93370D;margin-top:6px}
details>summary{cursor:pointer;font-weight:500}
.columnas{display:flex;gap:20px;flex-wrap:wrap;align-items:flex-start}
.col-principal{flex:999 1 520px;min-width:0}
.col-lateral{flex:1 1 260px;display:flex;flex-direction:column;gap:16px}
.pasos{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.paso{display:flex;align-items:center;gap:8px;color:#6B7280}
.paso .num{width:28px;height:28px;border-radius:50%;border:1px solid #E3E6EB;background:#fff;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:600;color:#5B6472}
.paso.hecho{color:#067647}.paso.hecho .num{background:#067647;border-color:#067647;color:#fff}
.paso.actual{color:#1B1F27;font-weight:600}.paso.actual .num{background:#2F5BEA;border-color:#2F5BEA;color:#fff}
.paso.falla .num{background:#B42318;border-color:#B42318;color:#fff}
.separador{flex:1 1 24px;min-width:16px;height:1px;background:#E3E6EB}
.barra{height:8px;border-radius:4px;background:#EAF0FF;overflow:hidden}
.barra>span{display:block;height:8px;background:#2F5BEA}
.estado{display:inline-flex;align-items:center;gap:6px;font-weight:500;white-space:nowrap}
.st-ok{color:#067647}.st-falla{color:#B42318}.st-corre{color:#2F5BEA}.st-espera,.st-no{color:#6B7280}
.corre-nombre{font-weight:600}
.girando{animation:girar 1s linear infinite}
@keyframes girar{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.girando{animation:none}}
.consola{margin:12px 0 0;background:#0F172A;color:#CBD5E1;border-radius:8px;padding:14px 16px;line-height:1.7;overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.consola .l-ok{color:#4ADE80}.consola .l-falla{color:#F87171}.consola .l-aviso{color:#FBBF24}.consola .l-titulo{color:#93C5FD;font-weight:600}
.secciones{display:flex;gap:4px;flex-wrap:wrap;border-bottom:1px solid #E3E6EB;padding-bottom:8px}
.secciones a{padding:8px 12px;border-radius:8px;color:#1B1F27;text-decoration:none}
.secciones a:hover{background:#F2F4F7}
.diagrama{height:110px;border-radius:8px;background:#F6F7F9;display:flex;align-items:center;justify-content:center;gap:8px;padding:0 10px;flex-wrap:wrap}
.caja{padding:6px 10px;border-radius:8px;border:1px solid #98A2B3;background:#fff;font-size:12px;font-weight:500}
.caja.mal{border-color:#B42318;color:#B42318;background:#FEE4E2}
.caja.aviso{border-color:#B54708;color:#93370D;background:#FEF0C7}
.caja.azul{border-color:#2F5BEA;color:#2F5BEA;background:#EAF0FF}
.flecha{color:#98A2B3}
.filtros{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.filtro{display:inline-flex;align-items:center;min-height:36px;padding:0 12px;border-radius:8px;text-decoration:none;background:#fff;color:#1B1F27;border:1px solid #E3E6EB}
.filtro.activo{background:#1B1F27;color:#fff;border-color:#1B1F27}
.buscador{margin-left:auto;display:flex;gap:8px;align-items:center}
.buscador input{width:200px}
.vacio{text-align:center;padding:32px;color:#5B6472}
fieldset{border:0;padding:0;margin:0;min-width:0}legend{padding:0;margin-bottom:8px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.lista{display:flex;flex-direction:column}
.fila-reciente{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:10px 0;border-top:1px solid #E3E6EB;color:#1B1F27;text-decoration:none}
.fila-reciente:hover{color:#2F5BEA}
button.peligro{background:#B42318;border-color:#B42318;color:#fff}button.peligro:hover{background:#912018}
.vista-dg{color:#1B1F27;text-decoration:none;display:block}.vista-dg:hover{border-color:#C7D4FB;color:#1B1F27}
""" + "".join(f".w-{n}{{width:{n}%}}" for n in range(0, 101, 5)) + ESTILO_DG

e = html.escape


def icono(nombre: str, clase: str = "") -> str:
    trazos = {
        "cal": '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 10h18"/>',
        "rayo": '<path d="M13 3L4 14h7l-1 7 9-11h-7l1-7z"/>',
        "hist": '<path d="M12 8v4l3 2"/><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
        "ajustes": '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',
        "ok": '<circle cx="12" cy="12" r="9"/><path d="M8 12l3 3 5-6"/>',
        "falla": '<circle cx="12" cy="12" r="9"/><path d="M15 9l-6 6M9 9l6 6"/>',
        "corre": '<path d="M12 3a9 9 0 1 0 9 9"/>',
        "espera": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
        "no": '<circle cx="12" cy="12" r="9"/><path d="M5.7 5.7l12.6 12.6"/>',
        "bajar": '<path d="M12 3v12M7 10l5 5 5-5M5 21h14"/>',
        "abrir": '<path d="M14 4h6v6M10 14L20 4M19 13v6a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h6"/>',
        "candado": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
        "escudo": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/>',
        "mas": '<path d="M12 5v14M5 12h14"/>',
        "terminal": '<path d="M4 17l6-5-6-5M12 19h8"/>',
        "carpeta": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/>',
        "lupa": '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
        "basura": '<path d="M4 7h16M10 11v6M14 11v6M5 7l1 13h12l1-13M9 7V4h6v3"/>',
    }[nombre]
    return (f'<svg class="{clase}" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{trazos}</svg>')


def etiqueta(texto: str, clase: str = "") -> str:
    return f'<span class="etiqueta {clase}">{e(texto)}</span>'


def etiqueta_riesgo(nivel: str | None) -> str:
    if not nivel:
        return etiqueta("Sin datos")
    clase = {"Crítico": "e-critico", "Alto": "e-alto", "Medio": "e-medio", "Bajo": "e-bajo"}.get(nivel, "")
    return etiqueta(f"Riesgo {nivel.lower()}", clase)


def boton(texto: str, href: str, primario: bool = False, chico: bool = False, ico: str = "") -> str:
    clases = "boton" + (" primario" if primario else "") + (" chico" if chico else "")
    return f'<a class="{clases}" href="{e(href)}">{icono(ico) if ico else ""}{e(texto)}</a>'


def metrica(etiqueta_: str, valor: str, nota: str = "", clase_valor: str = "") -> str:
    return (f'<div class="tarjeta compacta"><div class="metrica-etiqueta">{e(etiqueta_)}</div>'
            f'<div class="metrica-valor {clase_valor}">{e(valor)}</div>'
            + (f'<div class="metrica-nota">{e(nota)}</div>' if nota else "") + '</div>')


def tabla(cabeceras: list[str], filas: list[str], vacio: str = "Todavía no hay nada para mostrar.") -> str:
    if not filas:
        return f'<p class="vacio">{e(vacio)}</p>'
    return ('<div class="tabla"><table><tr>' + "".join(f"<th>{e(c)}</th>" for c in cabeceras) + "</tr>"
            + "".join(filas) + "</table></div>")


def fila(*celdas: str) -> str:
    return "<tr>" + "".join(f"<td>{c}</td>" for c in celdas) + "</tr>"


def fecha(texto: str | None) -> str:
    if not texto:
        return "—"
    try:
        momento = datetime.fromisoformat(str(texto))
    except ValueError:
        return e(str(texto).replace("T", " "))
    hoy = date.today()
    if momento.date() == hoy:
        return f"hoy {momento:%H:%M}"
    if momento.date() == hoy - timedelta(days=1):
        return f"ayer {momento:%H:%M}"
    return f"{momento:%d/%m %H:%M}"


def duracion(segundos: float | None) -> str:
    if segundos is None:
        return "—"
    segundos = int(round(segundos))
    if segundos < 60:
        return f"{segundos} s"
    minutos, resto = divmod(segundos, 60)
    if minutos < 60:
        return f"{minutos} min {resto:02d} s" if resto else f"{minutos} min"
    horas, minutos = divmod(minutos, 60)
    return f"{horas} h {minutos:02d} min"


def campo_token() -> str:
    return f'<input type="hidden" name="token" value="{TOKEN_FORMULARIOS}">'


def opciones(valores: dict | list, elegido) -> str:
    pares = valores.items() if isinstance(valores, dict) else enumerate(valores)
    return "".join(f'<option value="{e(str(v))}"{" selected" if str(v) == str(elegido) else ""}>{e(t)}</option>'
                   for v, t in pares)


def estado_servicio() -> dict:
    estado = prog.leer(CONFIG / "estado.json", {})
    actualizado = estado.get("actualizado")
    vivo = False
    if actualizado:
        try:
            vivo = datetime.now() - datetime.fromisoformat(actualizado) < timedelta(minutes=3)
        except ValueError:
            vivo = False
    bases = tokens = None
    if DATOS is not None:
        registro = prog.leer(DATOS / "bases" / "bases.json", None)
        if isinstance(registro, dict):
            bases = {"completas": registro.get("completo") is True,
                     "hace": time.time() - (DATOS / "bases" / "bases.json").stat().st_mtime}
        secretos = DATOS / "secretos"
        tokens = {n: (secretos / f"{n}.token").is_file() or Path(f"/run/secrets/{n}").is_file()
                  for n in ("github", "defectdojo")}
    return {"estado": estado, "vivo": vivo, "bases": bases, "tokens": tokens}


def pagina(titulo: str, cuerpo: str, activo: str = "", mensaje: str = "", es_error: bool = False,
           refrescar: int = 0) -> str:
    aviso = f'<p class="{"error" if es_error else "exito"}" role="status">{e(mensaje)}</p>' if mensaje else ""
    refresco = f'<meta http-equiv="refresh" content="{refrescar}">' if refrescar else ""
    secciones = [("Programación", "/", "cal"), ("Escaneo único", "/unico", "rayo"), ("Repos", "/repos", "carpeta"),
                 ("Historial", "/historial", "hist"), ("Ajustes", "/ajustes", "ajustes")]
    actual = ' aria-current="page"'
    nav = "".join(f'<a class="nav{" activo" if nombre == activo else ""}" href="{href}"'
                  f'{actual if nombre == activo else ""}>{icono(ico)}{nombre}</a>'
                  for nombre, href, ico in secciones)
    s = estado_servicio()
    pie = [f'<div><span class="punto {"ok" if s["vivo"] else "aviso"}"></span>'
           f'{"Programador activo" if s["vivo"] else "Programador sin señales"}</div>']
    if s["bases"]:
        horas = int(s["bases"]["hace"] // 3600)
        pie.append(f'<div><span class="punto {"ok" if s["bases"]["completas"] and horas < 26 else "aviso"}"></span>'
                   f'Bases {"al día" if s["bases"]["completas"] else "incompletas"} · hace {horas} h</div>')
    if s["tokens"]:
        pie.append("<div>Token GitHub: " + ("cargado" if s["tokens"]["github"] else "falta") + "</div>")
    return (f'<!doctype html><html lang="es"><head><meta charset="utf-8">{refresco}'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{e(titulo)} · Omega</title><link rel="stylesheet" href="/estilo.css"></head><body>'
            f'<div class="app"><nav class="lateral" aria-label="Secciones"><div class="marca"><div class="marca-logo" aria-hidden="true">Ω</div>'
            f'<div><div class="marca-nombre">OMEGA</div><div class="marca-sub">{e(__version__)}</div></div></div>{nav}'
            f'<div class="pie">{"".join(pie)}</div></nav>'
            f'<main><div class="contenido">{aviso}{cuerpo}</div></main></div></body></html>')


def cabecera(titulo: str, bajada: str = "", acciones: str = "", migas: str = "") -> str:
    return ((f'<div class="migas">{migas}</div>' if migas else "")
            + f'<div class="cabecera"><div><h1>{e(titulo)}</h1>'
            + (f'<p class="bajada">{bajada}</p>' if bajada else "")
            + f'</div><div class="acciones">{acciones}</div></div>')


# ---------------------------------------------------------------- datos de los escaneos

def leer_corridas() -> list[dict]:
    try:
        lineas = (HISTORIAL / "corridas.jsonl").read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    corridas = []
    for linea in lineas[-CORRIDAS_VISIBLES:]:
        try:
            corrida = json.loads(linea)
        except ValueError:
            continue
        if isinstance(corrida, dict):
            corridas.append(corrida)
    return list(reversed(corridas))


def carpeta_informe(relativo: str) -> Path | None:
    """'repo/escaneo' → la carpeta del escaneo, solo si es válida y está dentro de los informes."""
    partes = (relativo or "").split("/")
    if len(partes) != 2 or not all(SEGMENTO.match(p) for p in partes):
        return None
    carpeta = (INFORMES / partes[0] / partes[1]).resolve()
    try:
        carpeta.relative_to(INFORMES.resolve())
    except ValueError:
        return None
    return carpeta if carpeta.is_dir() else None


def _json(ruta: Path, defecto):
    try:
        return json.loads(ruta.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return defecto


_cache_resumen: dict[str, tuple[float, dict]] = {}


def resumen_informe(relativo: str) -> dict | None:
    """Lo que la web muestra de un escaneo: conteo por prioridad, riesgo, hallazgos y metadatos."""
    carpeta = carpeta_informe(relativo)
    if carpeta is None or not (carpeta / "hallazgos.json").is_file():
        return None
    marca = (carpeta / "hallazgos.json").stat().st_mtime
    guardado = _cache_resumen.get(relativo)
    if guardado and guardado[0] == marca:
        return guardado[1]
    datos = _json(carpeta / "hallazgos.json", {})
    hallazgos = [h for h in datos.get("hallazgos", []) if isinstance(h, dict)] if isinstance(datos, dict) else []
    conteo = {p: 0 for p in ORDEN_PRIORIDAD}
    for h in hallazgos:
        if h.get("prioridad") in conteo:
            conteo[h["prioridad"]] += 1
    if conteo["P0"]:
        nivel = "Crítico"
    elif conteo["P1"] or any(h.get("severidad") == "critica" for h in hallazgos):
        nivel = "Alto"
    elif any(h.get("severidad") in ("alta", "media") for h in hallazgos):
        nivel = "Medio"
    else:
        nivel = "Bajo"
    hallazgos.sort(key=lambda h: (ORDEN_PRIORIDAD.get(h.get("prioridad"), 9), ORDEN_SEVERIDAD.get(h.get("severidad"), 9)))
    resumen = {"carpeta": carpeta, "relativo": relativo, "conteo": conteo, "nivel": nivel, "hallazgos": hallazgos,
               "nuevos": sum(1 for h in hallazgos if h.get("nuevo")),
               "meta": _json(carpeta / "metadata.json", {}),
               "carriles": (_json(carpeta / "resumen.json", {}) or {}).get("carriles", []),
               "contrato": _json(carpeta / "contrato.json", None),
               "datos": _json(carpeta / "datos_sensibles.json", None)}
    _cache_resumen[relativo] = (marca, resumen)
    return resumen


def mini_prioridades(conteo: dict) -> str:
    partes = [etiqueta(f"{p} · {conteo[p]}", f"e-{p}") for p in ("P0", "P1", "P2") if conteo.get(p)]
    return f'<div class="chips">{"".join(partes)}</div>' if partes else '<span class="sub">Sin urgentes</span>'


def ultima_corrida_por_repo(corridas: list[dict]) -> dict[str, dict]:
    ultimas: dict[str, dict] = {}
    for corrida in corridas:
        ultimas.setdefault(corrida.get("repo", ""), corrida)
    return ultimas


def progreso_actual() -> dict | None:
    estado = prog.leer(CONFIG / "estado.json", {})
    if not estado.get("en_curso"):
        return None
    datos = prg.leer(HISTORIAL / "en_curso.json") or {"carriles": {}, "etapa": "preparando"}
    datos["repo_en_curso"] = estado["en_curso"]
    datos.setdefault("inicio", None)
    return datos


def avance(datos: dict) -> tuple[int, int, int]:
    carriles = [c for c in datos.get("carriles", {}).values() if c.get("estado") != "no"]
    hechos = sum(1 for c in carriles if c.get("estado") in ("ok", "falla"))
    fallas = sum(1 for c in carriles if c.get("estado") == "falla")
    return hechos, len(carriles), fallas


# ---------------------------------------------------------------- piezas compartidas

ESTADOS_CARRIL = {"ok": ("ok", "Terminada", "st-ok"), "falla": ("falla", "Falló", "st-falla"),
                  "corre": ("corre", "Corriendo", "st-corre"), "espera": ("espera", "En espera", "st-espera"),
                  "no": ("no", "No elegida", "st-no")}


def tabla_carriles(carriles: dict, ahora: float) -> str:
    orden = {"corre": 0, "falla": 1, "ok": 2, "espera": 3, "no": 4}
    filas = []
    for nombre, c in sorted(carriles.items(), key=lambda kv: (orden.get(kv[1].get("estado"), 9), kv[0])):
        ico, texto, clase = ESTADOS_CARRIL.get(c.get("estado"), ESTADOS_CARRIL["espera"])
        if c.get("estado") == "corre" and c.get("desde"):
            tiempo = duracion(ahora - float(c["desde"]))
        elif c.get("duracion") is not None and c.get("estado") in ("ok", "falla"):
            tiempo = duracion(float(c["duracion"]))
        else:
            tiempo = "—"
        detalle = e(c.get("motivo", "")) if c.get("estado") in ("falla", "no") and c.get("motivo") else ""
        girando = "girando" if c.get("estado") == "corre" else ""
        filas.append(fila(f'<span class="estado {clase}">{icono(ico, girando)}{texto}</span>',
                          f'<span class="{"corre-nombre" if c.get("estado") == "corre" else ""}">{e(c.get("herramienta", nombre))}</span>'
                          f'<span class="sub">{e(nombre)}</span>',
                          f'<span class="sub">{e(c.get("que", ""))}</span>', e(tiempo), f'<span class="sub">{detalle}</span>'))
    return tabla(["Estado", "Herramienta", "Qué revisa", "Tiempo", ""], filas, "Preparando la lista de herramientas…")


def panel_progreso(datos: dict | None, log: str = "") -> str:
    if not datos:
        return '<div class="tarjeta"><p class="nota">Preparando el escaneo…</p></div>'
    ahora = time.time()
    hechos, total, fallas = avance(datos)
    porcentaje = int(round(100 * hechos / total / 5) * 5) if total else 0
    transcurrido = duracion(ahora - float(datos["inicio"])) if datos.get("inicio") else "—"
    etapa = prg.ETAPAS.get(datos.get("etapa", ""), "Preparando")
    detalle = ""
    if log:
        detalle = (f'<div class="tarjeta compacta"><details><summary>{icono("terminal")} Detalle técnico</summary>'
                   f'<p class="nota">Lo que va escribiendo el escaneo. <a href="/log?f={quote(log)}">Abrir completo</a></p>'
                   f'{consola(HISTORIAL / log, 40)}</details></div>')
    corriendo = sum(1 for c in datos.get("carriles", {}).values() if c.get("estado") == "corre")
    return (f'<p class="nota">{e(etapa)}</p><div class="grilla">'
            f'{metrica("Corriendo ahora", str(corriendo), "herramientas en paralelo")}'
            f'{metrica("Avance", f"{hechos} de {total}" if total else "—", "herramientas terminadas")}'
            f'{metrica("Tiempo", transcurrido)}'
            f'{metrica("Con falla", str(fallas), "herramientas", "st-falla" if fallas else "")}</div>'
            f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>Herramientas</h2>'
            f'<span class="nota">Se actualiza solo cada 5 segundos</span></div>'
            f'<div class="barra" role="progressbar" aria-valuenow="{porcentaje}" aria-valuemin="0" aria-valuemax="100">'
            f'<span class="w-{porcentaje}"></span></div>{tabla_carriles(datos.get("carriles", {}), ahora)}</div>{detalle}')


def clase_linea(linea: str) -> str:
    baja = linea.lower()
    if linea.startswith("==="):
        return "l-titulo"
    if "[ok]" in baja or baja.startswith("clonado") or "bases al día" in baja:
        return "l-ok"
    if any(m in baja for m in ("[fallo]", "[timeout]", "[!]", "falló", "error", "fatal", "traceback")):
        return "l-falla"
    if any(m in baja for m in ("[parcial]", "[omitido]", "aviso", "warning")):
        return "l-aviso"
    return ""


def consola(ruta: Path, ultimas: int = LINEAS_LOG) -> str:
    try:
        lineas = ruta.read_text(encoding="utf-8", errors="replace").splitlines()[-ultimas:]
    except OSError:
        return '<p class="nota">Todavía no hay nada escrito.</p>'
    return ('<pre class="consola">' + "\n".join(f'<span class="{clase_linea(l)}">{e(l)}</span>' for l in lineas)
            + '</pre>')


def pasos(actual: int, falla: bool = False) -> str:
    nombres = ["Repo", "Qué escanear", "Escanear", "Informe"]
    piezas = []
    for i, nombre in enumerate(nombres, 1):
        if i < actual:
            clase, marca = "hecho", "✓"
        elif i == actual:
            clase, marca = ("falla" if falla else "actual"), ("!" if falla else str(i))
        else:
            clase, marca = "", str(i)
        marca_actual = ' aria-current="step"' if i == actual else ""
        piezas.append(f'<div class="paso {clase}"{marca_actual}>'
                      f'<span class="num">{marca}</span>{nombre}</div>')
    return '<div class="tarjeta compacta"><div class="pasos">' + '<div class="separador"></div>'.join(piezas) + '</div></div>'


# ---------------------------------------------------------------- Programación

def boton_programa(identificador: str, accion: str, texto: str, primario: bool = False) -> str:
    return (f'<form class="linea" method="post" action="/programas/accion">{campo_token()}'
            f'<input type="hidden" name="id" value="{e(identificador)}">'
            f'<input type="hidden" name="accion" value="{accion}">'
            f'<button class="chico{" primario" if primario else ""}">{e(texto)}</button></form>')


def formulario(programa: dict | None = None) -> str:
    p = programa or {"frecuencia": "semanal", "dia_semana": 0, "dia_mes": 1, "hora": "02:00", "activo": True,
                     "desde": date.today().isoformat()}
    identificador = p.get("id", "")
    repo = (f'<input type="hidden" name="repo" value="{e(p["repo"])}"><p><strong>{e(p["repo"])}</strong></p>'
            if identificador else
            '<label class="campo">Repo <span class="nota">dueño/repo en GitHub</span>'
            '<input type="text" name="repo" required placeholder="mi-org/pagos-api"></label>')
    return (f'<form method="post" action="/programas/guardar" class="formulario">{campo_token()}'
            f'<input type="hidden" name="id" value="{e(identificador)}">{repo}<div class="grilla">'
            f'<label class="campo">Frecuencia<select name="frecuencia">{opciones(prog.FRECUENCIAS, p["frecuencia"])}</select></label>'
            f'<label class="campo">Hora del servidor<input type="time" name="hora" required value="{e(p["hora"])}"></label>'
            f'<label class="campo">Día de la semana <span class="nota">Solo semanal</span>'
            f'<select name="dia_semana">{opciones(prog.DIAS_SEMANA, p.get("dia_semana", 0))}</select></label>'
            f'<label class="campo">Día del mes <span class="nota">Solo mensual, de 1 a {prog.DIA_MES_MAXIMO}</span>'
            f'<input type="number" name="dia_mes" min="1" max="{prog.DIA_MES_MAXIMO}" value="{e(str(p.get("dia_mes", 1)))}"></label>'
            f'<label class="campo">Primera fecha <span class="nota">Solo cada 15 días</span>'
            f'<input type="date" name="desde" value="{e(p.get("desde", date.today().isoformat()))}"></label></div>'
            f'<label class="casilla"><input type="checkbox" name="activo" value="1"{" checked" if p.get("activo", True) else ""}>'
            f'<span>Activo</span></label>'
            f'<div class="acciones"><button class="primario">{"Guardar cambios" if identificador else "Agregar"}</button>'
            f'{boton("Cancelar", "/") if identificador else ""}</div></form>')


def banner_en_curso() -> str:
    datos = progreso_actual()
    if not datos:
        return ""
    hechos, total, _ = avance(datos)
    porcentaje = int(round(100 * hechos / total / 5) * 5) if total else 0
    corriendo = [c.get("herramienta", n) for n, c in datos.get("carriles", {}).items() if c.get("estado") == "corre"]
    detalle = f"herramienta {hechos + 1} de {total}" if total else prg.ETAPAS.get(datos.get("etapa", ""), "Preparando")
    if corriendo:
        detalle += f" ({', '.join(dict.fromkeys(corriendo))})"
    return (f'<div class="tarjeta destacada"><div class="cabecera"><div><h2>{icono("corre", "girando")} '
            f'Escaneando ahora: {e(datos["repo_en_curso"])}</h2><p class="bajada">{e(detalle)}</p></div>'
            f'{boton("Ver progreso", "/progreso")}</div><div class="barra"><span class="w-{porcentaje}"></span></div></div>')


def vista_programacion(mensaje: str = "", es_error: bool = False) -> str:
    with prog.bloqueo(CONFIG):
        programas = prog.cargar_programas(CONFIG)
    estado = prog.leer(CONFIG / "estado.json", {})
    corridas = leer_corridas()
    ultimas = ultima_corrida_por_repo(corridas)
    filas, peor = [], None
    for p in programas:
        identificador = p.get("id", "")
        activo = p.get("activo", True)
        if estado.get("en_curso") == p.get("repo"):
            proxima = etiqueta("Escaneando", "e-info")
        elif p.get("ahora"):
            proxima = etiqueta("En cola", "e-info")
        elif not activo:
            proxima = etiqueta("Pausado")
        else:
            proxima = e(fecha(estado.get("proximas", {}).get(identificador)))
        ultima = ultimas.get(p.get("repo", ""))
        resumen = resumen_informe(ultima["informe"]) if ultima and ultima.get("informe") else None
        if ultima is None:
            ultimo_txt = '<span class="sub">Todavía no se escaneó</span>'
        elif ultima.get("resultado") == "ok":
            ultimo_txt = f'<span class="st-ok">Terminado</span><span class="sub">{e(fecha(ultima.get("inicio")))}</span>'
        else:
            ultimo_txt = (f'<span class="st-falla">Falló en {e(ultima.get("paso_fallido") or "?")}</span>'
                          f'<span class="sub">{e(fecha(ultima.get("inicio")))}</span>')
        if resumen and (peor is None or ORDEN_RIESGO[resumen["nivel"]] < ORDEN_RIESGO[peor[0]]):
            peor = (resumen["nivel"], p.get("repo", ""))
        ver = boton("Ver último", f"/corrida?i={quote(ultima['informe'])}", chico=True) if resumen else ""
        acciones = (f'<div class="acciones">{boton_programa(identificador, "ahora", "Escanear ahora")}{ver}'
                    f'{boton_programa(identificador, "pausar" if activo else "activar", "Pausar" if activo else "Reanudar")}'
                    f'{boton("Editar", f"/editar?id={quote(identificador)}", chico=True)}'
                    f'{boton("Borrar", f"/borrar?id={quote(identificador)}", chico=True)}</div>')
        filas.append(fila(f'<strong>{e(p.get("repo", ""))}</strong>', e(prog.describir(p)), proxima, ultimo_txt,
                          etiqueta_riesgo(resumen["nivel"] if resumen else None), acciones))
    activos = sum(1 for p in programas if p.get("activo", True))
    proximas = sorted(v for v in estado.get("proximas", {}).values() if v)
    hace_7 = datetime.now() - timedelta(days=7)
    semana = []
    for c in corridas:
        try:
            if datetime.fromisoformat(str(c.get("inicio"))) >= hace_7:
                semana.append(c)
        except ValueError:
            continue
    fallas = sum(1 for c in semana if c.get("resultado") != "ok")
    ajustes = prog.cargar_ajustes(CONFIG)
    metricas = (f'<div class="grilla">{metrica("Repos programados", str(len(programas)), f"{activos} activos · {len(programas) - activos} pausados")}'
                f'{metrica("Próximo escaneo", fecha(proximas[0]) if proximas else "—")}'
                f'{metrica("Últimos 7 días", f"{len(semana)} escaneos", f"{len(semana) - fallas} terminados · {fallas} con falla")}'
                f'{metrica("Peor riesgo actual", peor[0] if peor else "—", peor[1] if peor else "", "st-falla" if peor and ORDEN_RIESGO[peor[0]] <= 1 else "")}</div>')
    envio = "activado" if ajustes["enviar_defectdojo"] else "desactivado"
    cuerpo = (cabecera("Programación", "Qué repos escanea Omega, cada cuánto y cómo salió el último escaneo.",
                       boton("Escaneo único", "/unico", ico="rayo") + boton("Agregar repo", "#agregar", primario=True, ico="mas"))
              + banner_en_curso() + metricas
              + f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>Repos programados</h2>'
                f'<span class="nota">Envío a DefectDojo: {envio} · se cambia en <a href="/ajustes">Ajustes</a></span></div>'
              + tabla(["Repo", "Cuándo", "Próximo", "Último escaneo", "Riesgo", ""], filas,
                      "Todavía no hay repos programados. Agregá el primero abajo.") + '</div>'
              + f'<div class="tarjeta" id="agregar"><div class="titulo-tarjeta"><h2>Agregar un repo</h2></div>{formulario()}</div>')
    return pagina("Programación", cuerpo, "Programación", mensaje, es_error)


def vista_editar(identificador: str) -> str:
    with prog.bloqueo(CONFIG):
        programa = prog.buscar(prog.cargar_programas(CONFIG), identificador)
    cuerpo = cabecera(f"Editar {programa['repo']}", migas='<a href="/">Programación</a> / Editar') + \
        f'<div class="tarjeta">{formulario(programa)}</div>'
    return pagina(f"Editar {programa['repo']}", cuerpo, "Programación")


def vista_borrar(identificador: str) -> str:
    with prog.bloqueo(CONFIG):
        programa = prog.buscar(prog.cargar_programas(CONFIG), identificador)
    cuerpo = (cabecera(f"¿Sacar {programa['repo']} de la programación?", migas='<a href="/">Programación</a> / Borrar')
              + f'<div class="tarjeta"><p>{e(programa["repo"])} deja de escanearse. Sus informes y su historial no se borran.</p>'
                f'<div class="acciones">{boton_programa(identificador, "borrar", "Sí, sacarlo de la programación", True)}'
                f'{boton("Cancelar", "/")}</div></div>')
    return pagina(f"¿Sacar {programa['repo']}?", cuerpo, "Programación")


# ---------------------------------------------------------------- Escaneo único

def vista_unico(mensaje: str = "", es_error: bool = False) -> str:
    if not MODO_SERVICIO:
        cuerpo = cabecera("Escaneo único") + ('<div class="tarjeta"><p>El escaneo único está disponible cuando Omega '
                                              'corre como servicio (docker compose).</p></div>')
        return pagina("Escaneo único", cuerpo, "Escaneo único", mensaje, es_error)
    proveedores = "".join(
        f'<label class="opcion-prov"><input type="radio" name="proveedor" value="{p}"{" checked" if p == "github" else ""}>'
        f'<span><strong>{e(n)}</strong><span class="sub">{e(NOTA_PROVEEDOR[p])}</span></span></label>'
        for p, n in PROVEEDORES.items())
    ayudas = "".join(f'<li><strong>{e(PROVEEDORES[p])}:</strong> {e(t)}</li>' for p, t in AYUDA_PROVEEDOR.items())
    formulario_repo = (
        f'<form method="post" action="/unico/nuevo" autocomplete="off" class="formulario">{campo_token()}'
        f'<fieldset class="formulario" style-free><legend class="campo"><strong>¿Dónde está el repo?</strong></legend>'
        f'<div class="opciones-prov">{proveedores}</div></fieldset>'
        f'<label class="campo">URL del repo<input type="url" name="url" required placeholder="https://github.com/mi-org/pagos-api">'
        f'<span class="nota">La dirección del repo, como aparece en el navegador.</span></label>'
        f'<div class="grilla"><label class="campo">Usuario<input type="text" name="usuario" autocomplete="off">'
        f'<span class="nota">GitLab y CodeCommit. En GitHub puede quedar vacío.</span></label>'
        f'<label class="campo">Token o contraseña<input type="password" name="secreto" autocomplete="new-password">'
        f'<span class="nota">Vacío para repos públicos.</span></label></div>'
        f'<label class="casilla"><input type="checkbox" name="usar_guardado" value="1"><span>Usar el token guardado'
        f'<span class="sub">El que se cargó con omega tokens, en lugar de escribir uno.</span></span></label>'
        f'<details><summary>Opciones avanzadas</summary><div class="formulario"><div class="grilla">'
        f'<label class="campo">Rama, tag o commit<input type="text" name="ref" placeholder="main">'
        f'<span class="nota">Vacío: la rama principal. Un commit va con sus 40 caracteres.</span></label>'
        f'<label class="campo">Subcarpeta<input type="text" name="subcarpeta" placeholder="servicios/pagos">'
        f'<span class="nota">Para escanear solo una parte.</span></label></div>'
        f'<label class="casilla"><input type="checkbox" name="historia" value="1"><span>Historial completo'
        f'<span class="sub">Busca secretos también en commits viejos. Tarda más.</span></span></label></div></details>'
        f'<div class="acciones"><button class="primario">Analizar repo</button>'
        f'<span class="nota">Omega lo clona, ve qué contiene y te propone qué escanear.</span></div></form>'
        f'<details><summary class="nota">Ayuda por proveedor</summary><ul class="nota">{ayudas}</ul></details>')
    formulario_repo = formulario_repo.replace(" style-free", "")
    recientes = []
    for p in unicos.listar(CONFIG)[:PEDIDOS_VISIBLES]:
        clase = {"terminado": "e-ok", "error": "e-mal", "escaneando": "e-info", "analizando": "e-info",
                 "pendiente-analisis": "e-info", "pendiente-escaneo": "e-info", "analizado": "e-aviso"}.get(p.get("estado"), "")
        recientes.append(f'<a class="fila-reciente" href="/unico/ver?id={quote(p["id"])}">'
                         f'<span><strong>{e(p.get("ruta", ["?"])[-1])}</strong><span class="sub">{e(fecha(p.get("creado")))}</span></span>'
                         f'{etiqueta(unicos.NOMBRES_ESTADO.get(p.get("estado"), p.get("estado", "")), clase)}</a>')
    lateral = ('<div class="tarjeta compacta"><h3>' + icono("candado") + ' El token se usa una vez</h3>'
               '<p class="nota">Solo sirve para clonar este repo y se descarta enseguida. No queda en la configuración, '
               'el historial ni los logs.</p></div>'
               + (f'<div class="tarjeta compacta"><h3>Escaneos únicos recientes</h3><div class="lista">{"".join(recientes)}</div></div>'
                  if recientes else ""))
    cuerpo = (cabecera("Escaneo único", "Escaneá un repo una sola vez, sin programarlo.") + pasos(1)
              + f'<div class="columnas"><div class="col-principal"><div class="tarjeta">{formulario_repo}</div></div>'
                f'<div class="col-lateral">{lateral}</div></div>')
    return pagina("Escaneo único", cuerpo, "Escaneo único", mensaje, es_error)


# ---------------------------------------------------------------- repos disponibles

def ultimo_escaneo_de(nombre: str) -> dict | None:
    for c in leer_corridas():
        if c.get("repo", "").rstrip("/").endswith(nombre) and c.get("informe"):
            return c
    return None


def vista_repos(mensaje: str = "", es_error: bool = False) -> str:
    disponibles = repos_locales.listar(REPOS)
    filas = []
    for r in disponibles:
        detalle = " · ".join(x for x in [f"{r.archivos}{'+' if r.aproximado else ''} archivos", r.tamanio] if x)
        git = (f'<span class="sub">rama {e(r.rama)}{" · " + e(r.commit[:7]) if r.commit else ""}</span>'
               if r.rama else '<span class="sub">sin historial de git</span>')
        ultimo = ultimo_escaneo_de(r.nombre)
        escaneo = (f'<a href="/corrida?i={quote(ultimo["informe"])}">{e(fecha(ultimo.get("inicio")))}</a>'
                   if ultimo else '<span class="sub">todavía no</span>')
        acciones = (f'<form class="linea" method="post" action="/repos/preparar">{campo_token()}'
                    f'<input type="hidden" name="r" value="{e(r.nombre)}">'
                    f'<button class="primario chico">{icono("lupa")}Revisar y escanear</button></form> '
                    f'<form class="linea" method="post" action="/repos/borrar">{campo_token()}'
                    f'<input type="hidden" name="r" value="{e(r.nombre)}">'
                    f'<button class="chico">{icono("basura")}Borrar</button></form>')
        filas.append(fila(f'<strong>{e(r.nombre)}</strong>{git}', f'<span class="sub">{e(detalle)}</span>',
                          escaneo, acciones))
    aviso = ""
    if not repos_locales.se_puede_escribir(REPOS):
        aviso = ('<div class="tarjeta alerta"><h2>Omega no puede escribir en la carpeta de repos</h2>'
                 '<p>Los repos copiados a mano se pueden escanear igual, pero el escaneo único va a fallar al clonar. '
                 'El job de despliegue la deja lista solo. Si Omega se levantó a mano, en la máquina, desde la carpeta '
                 'que tiene <code>compose.yml</code> (sirve con Docker y con Podman):</p>'
                 f'<pre class="consola">docker run --rm --user 0:10001 --entrypoint sh -v "$PWD/repos:/r" '
                 f'ghcr.io/anicolas1985/omega:{e(__version__)} -c \'chgrp 10001 /r &amp;&amp; chmod 2775 /r\'</pre>'
                 '<p class="nota">10001 es el usuario sin privilegios con el que corre Omega. La carpeta sigue '
                 'siendo tuya para copiar repos, y Omega puede dejar ahí los que clona.</p></div>')
    ayuda = ('<div class="tarjeta info"><h2>Cómo poner un repo a mano</h2>'
             f'<p>Todo lo que haya en <code>{e(str(REPOS))}</code> se toma como un repo entero para escanear. '
             'En la máquina donde corre Omega, esa carpeta es <code>repos/</code>, al lado de <code>compose.yml</code>: '
             'copiá ahí la carpeta del repo (o descomprimí un .zip) y aparece en esta lista.</p>'
             '<p class="nota">Los repos que baja el escaneo único también quedan acá, así los volvés a escanear sin '
             'volver a pegar el token. Ocupan disco hasta que los borres.</p></div>')
    cuerpo = (cabecera("Repos disponibles", "Lo que está listo para escanear, venga de un clonado o copiado a mano.",
                       boton("Bajar uno nuevo", "/unico", primario=True, ico="rayo"))
              + aviso + '<div class="tarjeta">'
              + tabla(["Repo", "Tamaño", "Último escaneo", ""], filas,
                      "Todavía no hay repos. Bajá uno con Escaneo único o copiá una carpeta.") + '</div>' + ayuda)
    return pagina("Repos", cuerpo, "Repos", mensaje, es_error)


def preparar_repo(datos: dict) -> tuple[str, str]:
    """Revisión rápida de un repo de la carpeta y alta del pedido, ya listo para elegir qué escanear."""
    from .carriles import grupos_sugeridos
    from .deteccion import detectar_repo
    nombre = datos.get("r", "")
    try:
        ruta = repos_locales.ruta_de(REPOS, nombre)
    except repos_locales.ErrorRepo as error:
        raise prog.ErrorProgramacion(str(error)) from None
    det, _ = detectar_repo(ruta)
    pedido = {"origen": "local", "carpeta": nombre, "ruta": [nombre], "descripcion": f"carpeta local {nombre}",
              "proveedor": "local", "servidor": "", "usuario": "", "ref": "", "subcarpeta": "", "historia": False,
              "usar_guardado": False}
    identificador = unicos.crear(CONFIG, pedido, "")
    rama, commit = repos_locales.info_git(ruta)
    unicos.cambiar_estado(CONFIG, identificador, ("pendiente-analisis",), "analizado", commit=commit,
                          lenguajes=list(det.lenguajes), tecnologias=list(det.tecnologias), archivos=det.archivos,
                          marcos_iac=list(det.marcos_iac), sugeridos=sorted(grupos_sugeridos(det)), mensaje="")
    return f"Revisamos {nombre}: elegí qué escanear.", f"/unico/ver?id={identificador}"


def borrar_repo(datos: dict) -> tuple[str, str]:
    nombre = datos.get("r", "")
    try:
        repos_locales.borrar(REPOS, nombre)
    except repos_locales.ErrorRepo as error:
        raise prog.ErrorProgramacion(str(error)) from None
    return f"Se borró la carpeta del repo {nombre}.", "/repos"


def boton_pedido(identificador: str, accion: str, texto: str) -> str:
    return (f'<form class="linea" method="post" action="{accion}">{campo_token()}'
            f'<input type="hidden" name="id" value="{e(identificador)}"><button>{e(texto)}</button></form>')


def casillas_marcos(pedido: dict) -> str:
    """Los marcos de Checkov que tienen algo que revisar en este repo; IaC puede ser caro y no siempre se quiere todo."""
    viables = [m for m in FRAMEWORKS_CHECKOV if m != "secrets" and m in set(pedido.get("marcos_iac", []))]
    if not viables:
        return ('<span class="opcion-nota">No se encontraron archivos de infraestructura (Terraform, Kubernetes, '
                'Dockerfile, CI): si lo dejás marcado, Checkov no corre.</span>')
    casillas = "".join(f'<label class="casilla"><input type="checkbox" name="m_{m}" value="1" checked>'
                       f'<span>{e(QUE_REVISA.get(m, m))}</span></label>' for m in viables)
    return (f'<span class="opcion-desc">Qué revisar, de lo que encontramos en este repo:</span>'
            f'<span class="marcos">{casillas}</span>')


def formulario_carriles(pedido: dict) -> str:
    ajustes = prog.cargar_ajustes(CONFIG)
    sugeridos = set(pedido.get("sugeridos", []))
    chips = [f'<span class="chip">{e(x)}</span>' for x in pedido.get("lenguajes", []) + pedido.get("tecnologias", [])]
    chips.append(f'<span class="chip">{e(str(pedido.get("archivos", 0)))} archivos</span>')
    origen = ("Es una carpeta de la lista de repos: no se clona nada." if pedido.get("origen") == "local"
              else "Omega clonó el repo y lo dejó en la lista de repos disponibles.")
    encontrado = (f'<div class="tarjeta compacta"><h3>Qué encontró Omega</h3><div class="chips">{"".join(chips)}</div>'
                  f'<p class="nota">{e(origen)} Marcamos lo que tiene sentido para este repo. Podés cambiarlo.</p></div>')
    casillas = []
    for g in ORDEN_GRUPOS:
        herramientas, descripcion = DESCRIPCION_GRUPO[g]
        marcada = g in sugeridos
        nota = "" if marcada else '<span class="opcion-nota">No parece aplicar a este repo</span>'
        extra = casillas_marcos(pedido) if g == "iac" else ""
        casillas.append(f'<label class="opcion-grupo"><input type="checkbox" name="g_{g}" value="1"{" checked" if marcada else ""}>'
                        f'<span><span class="opcion-titulo">{e(GRUPOS[g])}</span><span class="opcion-herr">{e(herramientas)}</span>'
                        f'<span class="opcion-desc">{e(descripcion)}</span>{nota}{extra}</span></label>')
    kev = " checked" if ajustes["consultar_kev"] else ""
    dd = "" if ajustes["dd_url"] else " disabled"
    nota_dd = "" if ajustes["dd_url"] else '<span class="sub">Falta la URL de DefectDojo en Ajustes.</span>'
    return (f'{encontrado}<form method="post" action="/unico/escanear" class="formulario">{campo_token()}'
            f'<input type="hidden" name="id" value="{e(pedido["id"])}"><div class="titulo-tarjeta"><h2>Qué escanear</h2>'
            f'<span class="nota">El contrato OpenAPI y los diagramas se generan siempre</span></div>'
            f'<div class="grilla ancha">{"".join(casillas)}</div>'
            f'<div class="tarjeta compacta formulario">'
            f'<label class="casilla"><input type="checkbox" name="kev" value="1"{kev}><span>Consultar KEV y EPSS'
            f'<span class="sub">Usa datos de explotación real para priorizar. Necesita internet.</span></span></label>'
            f'<label class="casilla"><input type="checkbox" name="enviar" value="1"{dd}><span>Enviar el resultado a DefectDojo{nota_dd}</span></label></div>'
            f'<div class="acciones"><button class="primario">Escanear</button>'
            f'<button formaction="/unico/cancelar" formnovalidate>Cancelar</button></div></form>')


def vista_pedido(identificador: str, mensaje: str = "", es_error: bool = False) -> str:
    pedido = unicos.leer(CONFIG, identificador)
    estado = pedido.get("estado")
    detalle = " · ".join(x for x in [
        e(pedido["ref"]) if pedido.get("ref") else "", f'subcarpeta {e(pedido["subcarpeta"])}' if pedido.get("subcarpeta") else "",
        f'commit {e(pedido["commit"][:12])}' if pedido.get("commit") else ""] if x)
    log = f"logs/unico_{identificador}.log"
    local = pedido.get("origen") == "local"
    seccion = ("Repos", "/repos") if local else ("Escaneo único", "/unico")
    migas = f'<a href="{seccion[1]}">{seccion[0]}</a> / ' + e(pedido.get("ruta", ["?"])[-1])
    cancelar = boton_pedido(identificador, "/unico/cancelar", "Cancelar")
    if estado in ("pendiente-analisis", "analizando"):
        titulo, refrescar = "Analizando el repo", 5
        contenido = (pasos(1) + f'<div class="tarjeta destacada"><h2>{icono("corre", "girando")} '
                     f'{e(unicos.NOMBRES_ESTADO[estado])}</h2><p class="bajada">Omega clona el repo y detecta qué lenguajes '
                     f'e infraestructura tiene. Suele tardar menos de un minuto.</p></div>'
                     f'<div class="tarjeta compacta"><details><summary>{icono("terminal")} Detalle técnico</summary>'
                     f'{consola(HISTORIAL / log, 40)}</details></div>')
        acciones = cancelar
    elif estado == "analizado":
        titulo, refrescar, acciones = "Elegí qué escanear", 0, ""
        contenido = pasos(2) + formulario_carriles(pedido)
    elif estado in ("pendiente-escaneo", "escaneando"):
        titulo, refrescar = "Escaneando", 5
        en_curso = progreso_actual() if estado == "escaneando" else None
        contenido = pasos(3) + (panel_progreso(en_curso, log) if en_curso else
                                '<div class="tarjeta destacada"><h2>En cola</h2><p class="bajada">Empieza apenas termine '
                                'el escaneo que está corriendo.</p></div>')
        acciones = cancelar if estado == "pendiente-escaneo" else ""
    elif estado == "terminado":
        titulo, refrescar = "Escaneo terminado", 0
        resumen = resumen_informe(pedido["informe"]) if pedido.get("informe") else None
        envio = " · Enviado a DefectDojo" if pedido.get("enviado") else ""
        resultado = ""
        if resumen:
            c = resumen["conteo"]
            resultado = (f'<div class="grilla angosta">{"".join(metrica(p, str(c[p]), "", "st-falla" if p in ("P0", "P1") and c[p] else "") for p in ORDEN_PRIORIDAD)}</div>')
        acciones = (boton("Ver el detalle", f"/corrida?i={quote(pedido['informe'])}", primario=True) if pedido.get("informe") else "") \
            + boton("Otro escaneo único", "/unico", ico="rayo")
        contenido = (pasos(4) + f'<div class="tarjeta"><div class="cabecera"><div><h2>{icono("ok")} Listo</h2>'
                     f'<p class="bajada">{etiqueta_riesgo(resumen["nivel"]) if resumen else ""}{envio}</p></div></div></div>{resultado}')
    else:
        titulo, refrescar = unicos.NOMBRES_ESTADO.get(estado, "Pedido"), 0
        paso = 1 if not pedido.get("commit") else (2 if estado in ("cancelado", "vencido") and not pedido.get("grupos") else 3)
        contenido = (pasos(paso, falla=estado == "error")
                     + f'<div class="tarjeta alerta"><h2>{icono("falla")} {e(unicos.NOMBRES_ESTADO.get(estado, estado))}</h2>'
                       f'<p>{e(pedido.get("mensaje") or "")}</p></div>'
                       f'<div class="tarjeta compacta"><details open><summary>{icono("terminal")} Detalle técnico</summary>'
                       f'{consola(HISTORIAL / log, 60)}</details></div>')
        acciones = boton("Volver a intentar", seccion[1], primario=True)
    cuerpo = cabecera(titulo, f'{e(pedido.get("descripcion", ""))}{" · " + detalle if detalle else ""}', acciones, migas) + contenido
    return pagina(titulo, cuerpo, seccion[0], mensaje, es_error, refrescar)


def vista_progreso() -> str:
    datos = progreso_actual()
    if not datos:
        cuerpo = cabecera("Progreso") + ('<div class="tarjeta"><p>No hay ningún escaneo corriendo ahora. '
                                         '<a href="/historial">Ver el historial</a></p></div>')
        return pagina("Progreso", cuerpo, "Programación")
    cuerpo = cabecera(f"Escaneando {datos['repo_en_curso']}", e(prg.ETAPAS.get(datos.get("etapa", ""), "")),
                      migas='<a href="/">Programación</a> / Progreso') + panel_progreso(datos)
    return pagina("Progreso", cuerpo, "Programación", refrescar=5)


# ---------------------------------------------------------------- Historial y detalle

def vista_historial(filtro: str = "", busqueda: str = "") -> str:
    corridas = leer_corridas()
    estado = prog.leer(CONFIG / "estado.json", {})
    if filtro == "programados":
        corridas = [c for c in corridas if c.get("motivo") != "único"]
    elif filtro == "unicos":
        corridas = [c for c in corridas if c.get("motivo") == "único"]
    elif filtro == "fallas":
        corridas = [c for c in corridas if c.get("resultado") != "ok"]
    if busqueda:
        corridas = [c for c in corridas if busqueda.lower() in str(c.get("repo", "")).lower()]
    filas = []
    if estado.get("en_curso") and filtro in ("", "programados", "unicos") and busqueda.lower() in str(estado["en_curso"]).lower():
        filas.append(fila("ahora", f'<strong>{e(estado["en_curso"])}</strong>', "", etiqueta("Escaneando", "e-info"),
                          "—", "—", "", boton("Ver progreso", "/progreso", chico=True)))
    for c in corridas:
        resumen = resumen_informe(c["informe"]) if c.get("informe") else None
        tipo = etiqueta("Único", "e-info") if c.get("motivo") == "único" else etiqueta("Programado" if c.get("motivo") != "manual" else "Manual")
        if c.get("resultado") == "ok":
            resultado = etiqueta("Terminado", "e-ok") + (' ' + etiqueta("A DefectDojo") if c.get("enviado") else "")
        else:
            resultado = etiqueta(f"Falló en {c.get('paso_fallido') or '?'}", "e-mal")
        try:
            tiempo = duracion((datetime.fromisoformat(c["fin"]) - datetime.fromisoformat(c["inicio"])).total_seconds())
        except (KeyError, ValueError, TypeError):
            tiempo = "—"
        if resumen:
            abrir = (boton("Abrir", f"/corrida?i={quote(c['informe'])}", chico=True)
                     + boton("Borrar", f"/escaneos/borrar?i={quote(c['informe'])}", chico=True, ico="basura"))
        elif c.get("log"):
            abrir = boton("Ver qué pasó", f"/log?f={quote(c['log'])}", chico=True)
        else:
            abrir = ""
        commit = resumen["meta"].get("commit", "")[:7] if resumen else ""
        filas.append(fila(e(fecha(c.get("inicio"))), f'<strong>{e(c.get("repo", ""))}</strong>'
                          + (f'<span class="sub mono">{e(commit)}</span>' if commit else ""), tipo, resultado,
                          etiqueta_riesgo(resumen["nivel"]) if resumen else "—",
                          mini_prioridades(resumen["conteo"]) if resumen else "—", e(tiempo), abrir))
    filtros = "".join(f'<a class="filtro{" activo" if filtro == clave else ""}" href="/historial{"?f=" + clave if clave else ""}">{texto}</a>'
                      for clave, texto in (("", "Todos"), ("programados", "Programados"), ("unicos", "Únicos"), ("fallas", "Con falla")))
    buscador = (f'<form class="buscador" method="get" action="/historial"><input type="hidden" name="f" value="{e(filtro)}">'
                f'<label class="campo"><span class="sr">Buscar repo</span><input type="search" name="q" value="{e(busqueda)}" '
                f'placeholder="Buscar repo"></label></form>')
    cuerpo = (cabecera("Historial", "Cada escaneo, programado o único, con su resultado y su informe.",
                       boton("Informe global", "/ver/informes/informe_global.html", ico="abrir"))
              + f'<div class="filtros">{filtros}{buscador}</div>'
              + '<div class="tarjeta">' + tabla(["Inicio", "Repo", "Tipo", "Estado", "Riesgo", "Hallazgos principales", "Duración", ""],
                                                filas, "Sin escaneos todavía.") + '</div>'
              + f'<p class="nota">Se muestran los últimos {CORRIDAS_VISIBLES} escaneos.</p>')
    return pagina("Historial", cuerpo, "Historial")


def corrida_de(relativo: str) -> dict | None:
    for c in leer_corridas():
        if c.get("informe") == relativo:
            return c
    return None


def migas_corrida(resumen: dict, extra: str = "") -> str:
    base = f'<a href="/historial">Historial</a> / <a href="/corrida?i={quote(resumen["relativo"])}">{e(resumen["meta"].get("repo") or resumen["relativo"])}</a>'
    return base + (f" / {e(extra)}" if extra else "")


def descargas(resumen: dict) -> str:
    rel = quote(resumen["relativo"])
    carpeta: Path = resumen["carpeta"]
    enlaces = []
    if carpeta.with_name(carpeta.name + ".zip").is_file():
        enlaces.append(boton("Todo (.zip)", f"/ver/informes/{quote(carpeta.parent.name)}/{quote(carpeta.name)}.zip", ico="bajar"))
    for archivo, texto in (("hallazgos.json", "hallazgos.json"), ("bom_unificado.cdx.json", "SBOM"), ("sbom.cdx.json", "SBOM"),
                           *((("cbom.cdx.json", "CBOM"),) if "cbom" in (resumen["meta"].get("grupos") or ["cbom"]) else ()),
                           ("openapi.json", "openapi.json")):
        if (carpeta / archivo).is_file() and not (texto == "SBOM" and any("SBOM" in x for x in enlaces)):
            enlaces.append(boton(texto, f"/ver/informes/{rel}/{archivo}", ico="bajar"))
    return f'<div class="acciones" id="descargas">{"".join(enlaces)}</div>'


def vista_corrida(relativo: str) -> str:
    resumen = resumen_informe(relativo)
    if resumen is None:
        raise prog.ErrorProgramacion("Ese escaneo no existe o todavía no terminó")
    meta, c, rel = resumen["meta"], resumen["conteo"], quote(relativo)
    corrida = corrida_de(relativo) or {}
    carriles = resumen["carriles"]
    ok = sum(1 for x in carriles if x.get("estado") in ("ok", "omitido"))
    tipo = "Escaneo único" if corrida.get("motivo") == "único" else "Escaneo programado"
    bajada = " · ".join(x for x in [tipo, e(fecha(corrida.get("inicio") or meta.get("inicio"))),
                                    f'rama {e(meta["rama"])}' if meta.get("rama") else "",
                                    f'commit <span class="mono">{e(str(meta.get("commit", ""))[:7])}</span>' if meta.get("commit") else "",
                                    f"{ok} de {len(carriles)} herramientas"] if x)
    acciones = (etiqueta_riesgo(resumen["nivel"]) + boton("Abrir informe completo", f"/ver/informes/{rel}/informe.html", ico="abrir")
                + boton("Borrar", f"/escaneos/borrar?i={rel}", ico="basura"))
    secciones = ('<nav class="secciones" aria-label="En este escaneo"><a href="#resumen">Resumen</a><a href="#hallazgos">Hallazgos</a>'
                 f'<a href="/corrida/diagramas?i={rel}">Diagramas</a><a href="/corrida/datos?i={rel}">Datos sensibles</a>'
                 f'<a href="/corrida/cripto?i={rel}">Criptografía</a><a href="/corrida/practicas?i={rel}">Buenas prácticas</a>'
                 f'<a href="/corrida/contrato?i={rel}">Contrato OpenAPI</a>'
                 f'<a href="#herramientas">Herramientas</a>'
                 '<a href="#descargas">Descargas</a></nav>')
    nombres = {"P0": "explotada", "P1": "urgente", "P2": "alta", "P3": "media", "P4": "baja"}
    metricas = ('<div id="resumen" class="grilla angosta">' + "".join(
        metrica(f"{p} · {nombres[p]}", str(c[p]), "", "st-falla" if p in ("P0", "P1") and c[p] else "") for p in ORDEN_PRIORIDAD) + '</div>'
        + f'<p class="nota">{len(resumen["hallazgos"])} hallazgos únicos, después de unir lo que encontraron las herramientas'
        + (f' · <strong class="st-falla">{resumen["nuevos"]} nuevos</strong> desde el escaneo anterior' if resumen["nuevos"] else "") + '.</p>')
    urgentes = [fila(etiqueta(h.get("prioridad") or "—", f'e-{h.get("prioridad")}'), e(h.get("titulo", "")),
                     f'<code>{e(h.get("archivo") or h.get("paquete") or "")}{":" + str(h["linea"]) if h.get("linea") else ""}</code>',
                     f'<span class="sub">{e(", ".join(h.get("herramientas", [])))}</span>') for h in resumen["hallazgos"][:8]]
    hallazgos = (f'<div class="tarjeta" id="hallazgos"><div class="titulo-tarjeta"><h2>Lo más urgente</h2>'
                 f'{boton("Ver los " + str(len(resumen["hallazgos"])) + " hallazgos", f"/ver/informes/{rel}/informe.html", chico=True, ico="abrir")}</div>'
                 + tabla(["Prioridad", "Hallazgo", "Dónde", "Herramientas"], urgentes, "Sin hallazgos.") + '</div>')
    def dg(vista: str, titulo: str, desc: str, dibujo: str) -> str:
        return (f'<a class="tarjeta compacta vista-dg" href="/corrida/diagramas?i={rel}&amp;v={vista}">'
                f'<div class="diagrama" aria-hidden="true">{dibujo}</div><h3>{titulo}</h3><p class="nota">{desc}</p></a>')
    fl = '<span class="flecha">→</span>'
    diagramas = ('<div id="diagramas" class="formulario"><h2>Diagramas</h2><div class="grilla">'
                 + dg("partes", "Partes y servicios", "Qué tiene el repo, con quién habla y dónde están los hallazgos.",
                      f'<span class="caja">Usuario</span>{fl}<span class="caja mal">{e(meta.get("repo", "app"))}</span>{fl}<span class="caja">Servicio</span>')
                 + dg("actualizar", "Qué actualizo primero", "Dependencias vulnerables como lista de tareas.",
                      '<span class="caja mal">1</span><span class="caja aviso">2</span><span class="caja">3</span>')
                 + dg("datos", "Cómo viajan los datos", "Recorrido de cada dato sensible y si tiene la protección que necesita.",
                      f'<span class="caja aviso">Dato</span>{fl}<span class="caja">Código</span>{fl}<span class="caja azul">Destino</span>')
                 + dg("endpoints", "Endpoints y sus datos", "Qué entra, qué sale y qué riesgo tiene cada ruta.",
                      '<span class="caja mal">POST</span><span class="caja aviso">GET</span><span class="caja">DELETE</span>')
                 + '</div></div>')
    datos, contrato = resumen["datos"] or {}, resumen["contrato"] or {}
    chips_datos = "".join(etiqueta(f'{d["dato"]} · {d["cantidad"]}', f'e-{d.get("peor") or "P4"}') for d in datos.get("por_dato", [])[:6])
    terceros = ", ".join(t["nombre"] for t in datos.get("terceros", [])[:4])
    origen = "Especificación del repo + código" if contrato.get("origen") == "especificacion-del-repo-y-codigo" else "Inferido del código"
    tarjetas = (f'<div class="grilla ancha"><div class="tarjeta"><h2>Datos sensibles</h2><p class="nota">'
                f'{datos.get("total_lugares", 0)} lugares con datos sensibles'
                + (f" · viajan a {e(terceros)}" if terceros else "") + f'.</p><div class="chips">{chips_datos}</div>'
                f'<p><a href="/corrida/datos?i={rel}">Ver datos sensibles</a></p></div>'
                f'<div class="tarjeta"><h2>Contrato OpenAPI</h2><p class="nota">{contrato.get("total", 0)} endpoints, '
                f'listos para que ARGUS los recorra con DAST.</p><div class="chips">'
                + (etiqueta(origen, "e-info") if contrato.get("total") else "")
                + (etiqueta(f'{contrato["sin_documentar"]} sin documentar', "e-aviso") if contrato.get("sin_documentar") else "")
                + (etiqueta(f'{contrato["con_hallazgos"]} con hallazgos', "e-mal") if contrato.get("con_hallazgos") else "")
                + f'</div><p><a href="/corrida/contrato?i={rel}">Ver contrato</a></p></div></div>')
    filas_carriles = []
    for x in carriles:
        herramienta, que = prg.describir(x.get("nombre", ""))
        clase = {"ok": "st-ok", "omitido": "st-no", "parcial": "st-falla"}.get(x.get("estado"), "st-falla")
        texto = {"ok": "Terminada", "omitido": "No corrió", "parcial": "Parcial", "fallo": "Falló", "timeout": "Se pasó de tiempo"}.get(x.get("estado"), x.get("estado", ""))
        filas_carriles.append(fila(f'<strong>{e(herramienta)}</strong><span class="sub">{e(x.get("nombre", ""))}</span>',
                                   f'<span class="sub">{e(que)}</span>', f'<span class="{clase}">{e(texto)}</span>',
                                   e(duracion(x.get("duracion_s")) if x.get("estado") != "omitido" else "—"),
                                   f'<span class="sub">{e(x.get("motivo", ""))}</span>'))
    motivo = motivo_incompleta(carriles)
    aviso_cobertura = (f'<div class="tarjeta alerta"><h2>Cobertura incompleta</h2><p>No corrió todo: {e(motivo)}.</p>'
                       f'<p class="nota">Que algo no aparezca en este informe no significa que no exista. '
                       f'El detalle de cada herramienta está más abajo.</p></div>') if motivo else ""
    herramientas = ('<div class="tarjeta" id="herramientas"><div class="titulo-tarjeta"><h2>Herramientas</h2>'
                    + (boton("Detalle técnico", f"/log?f={quote(corrida['log'])}", chico=True, ico="terminal") if corrida.get("log") else "")
                    + '</div>' + tabla(["Herramienta", "Qué revisa", "Estado", "Tiempo", ""], filas_carriles) + '</div>')
    cuerpo = (cabecera(meta.get("repo") or relativo, bajada, acciones, '<a href="/historial">Historial</a> / ' + e(fecha(corrida.get("inicio") or meta.get("inicio"))))
              + secciones + aviso_cobertura + metricas + hallazgos + diagramas + tarjetas + herramientas + '<h2>Descargas</h2>' + descargas(resumen))
    return pagina(f"{meta.get('repo') or relativo}", cuerpo, "Historial")


def vista_datos(relativo: str) -> str:
    resumen = resumen_informe(relativo)
    if resumen is None:
        raise prog.ErrorProgramacion("Ese escaneo no existe o todavía no terminó")
    datos = resumen["datos"] or {}
    tarjetas = "".join(
        f'<div class="tarjeta compacta"><div class="titulo-tarjeta">{etiqueta(d["dato"], "e-" + (d.get("peor") or "P4"))}'
        f'<span class="metrica-valor">{d["cantidad"]}</span></div><div class="nota">Prioridad más alta: {e(d.get("peor") or "—")}</div></div>'
        for d in datos.get("por_dato", []))
    terceros = "".join(
        f'<div class="tarjeta compacta"><h3>{e(resumen["meta"].get("repo", "app"))} <span class="flecha">→</span> {e(t["nombre"])}</h3>'
        f'<p class="nota">{e(t.get("tipo") or "Servicio de terceros")} · aparece en {len(t.get("lugares", []))} lugares</p>'
        + (f'<p class="nota mono">{e(", ".join(t["lugares"][:3]))}</p>' if t.get("lugares") else "") + '</div>'
        for t in datos.get("terceros", []))
    tipos_flujo = "".join(f'<span class="chip">{e(t["nombre"])} · {t["lugares"]}</span>' for t in datos.get("tipos_flujo", []))
    filas = [fila(etiqueta(l["dato"], "e-" + (l.get("prioridad") or "P4")), e(l.get("titulo", "")),
                  f'<code>{e(l.get("archivo", ""))}{":" + str(l["linea"]) if l.get("linea") else ""}</code>',
                  etiqueta(l.get("prioridad") or "—", "e-" + (l.get("prioridad") or "P4"))) for l in datos.get("lugares", [])[:200]]
    sin_flujo = '' if datos.get("hay_flujo") else ('<p class="nota">El flujo de datos (Bearer) no corrió en este escaneo: '
                                                    'no hay datos de terceros.</p>')
    cuerpo = (cabecera("Datos sensibles", "Qué datos personales o secretos aparecen en el código, dónde y hacia quién viajan.",
                       boton("Ver cómo viajan los datos", f"/corrida/diagramas?i={quote(relativo)}&v=datos", ico="abrir"),
                       migas_corrida(resumen, "Datos sensibles"))
              + (f'<div class="grilla">{tarjetas}</div>' if tarjetas else '<div class="tarjeta"><p>No se encontraron datos sensibles.</p></div>')
              + '<h2>Hacia qué terceros viajan</h2>' + sin_flujo
              + (f'<div class="grilla ancha">{terceros}</div>' if terceros else ('<p class="nota">No se detectaron servicios de terceros.</p>' if datos.get("hay_flujo") else ""))
              + (f'<div class="tarjeta compacta"><h3>Tipos de dato que maneja el código</h3><div class="chips">{tipos_flujo}</div></div>' if tipos_flujo else "")
              + f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>Dónde aparecen</h2><span class="nota">{datos.get("total_lugares", 0)} lugares</span></div>'
              + tabla(["Dato", "Qué pasa", "Dónde", "Prioridad"], filas, "Sin lugares para mostrar.") + '</div>')
    return pagina("Datos sensibles", cuerpo, "Historial")


# ---------------------------------------------------------------- borrar escaneos

def _destino_borrado(datos: dict) -> tuple[str, str | None]:
    """(repo, escaneo) desde ?i=repo/escaneo (uno) o ?r=repo (todos)."""
    if datos.get("i"):
        partes = datos["i"].split("/")
        if len(partes) != 2:
            raise prog.ErrorProgramacion("Escaneo inválido")
        return partes[0], partes[1]
    return datos.get("r", ""), None


def vista_borrar_escaneos(consulta: dict) -> str:
    repo, escaneo = _destino_borrado(consulta)
    try:
        plan = borrado.planear(INFORMES, HISTORIAL, repo, escaneo)
    except borrado.ErrorBorrado as error:
        raise prog.ErrorProgramacion(str(error)) from None
    cantidad = len(plan.escaneos)
    if not cantidad and not plan.corridas:
        raise prog.ErrorProgramacion(f"No hay escaneos de {repo} para borrar")
    que = (f"el escaneo del {e(fecha_escaneo(escaneo))} de <b>{e(repo)}</b>" if escaneo
           else f"<b>el único escaneo</b> de <b>{e(repo)}</b>" if cantidad == 1
           else f"<b>los {cantidad} escaneos</b> de <b>{e(repo)}</b>" if cantidad
           else f"lo que quedó en el historial de <b>{e(repo)}</b> (corridas que no llegaron a dejar informe)")
    detalle = [texto for numero, texto in (
        (cantidad, f"{cantidad} informe{'s' if cantidad != 1 else ''} con sus archivos y su .zip "
                   f"({repos_locales.RepoLocal('', Path('.'), 0, plan.bytes, False, '', '', 0).tamanio})"),
        (plan.corridas, f"{plan.corridas} línea{'s' if plan.corridas != 1 else ''} del historial"),
        (len(plan.logs), f"{len(plan.logs)} log{'s' if len(plan.logs) != 1 else ''}")) if numero]
    oculto = (f'<input type="hidden" name="i" value="{e(repo)}/{e(escaneo)}">' if escaneo
              else f'<input type="hidden" name="r" value="{e(repo)}">')
    otro = ("" if not escaneo else
            f'<p class="nota">¿Querés borrar todos los escaneos de este repo? <a href="/escaneos/borrar?r={quote(repo)}">Ver qué se borraría</a></p>')
    volver = f"/corrida?i={quote(repo + '/' + escaneo)}" if escaneo else "/historial"
    cuerpo = (cabecera("Borrar escaneos", "Esto no se puede deshacer.", "", '<a href="/historial">Historial</a> / Borrar')
              + f'<div class="tarjeta alerta"><h2>Vas a borrar {que}</h2><ul>'
              + "".join(f"<li>{x}</li>" for x in detalle)
              + '</ul><p>El repo en la carpeta de repos, la programación y lo enviado a DefectDojo no se tocan. '
                'El informe único se vuelve a armar sin estos escaneos.</p>'
              + f'<form class="linea" method="post" action="/escaneos/borrar">{campo_token()}{oculto}'
              + f'<button class="peligro">{icono("basura")}Sí, borrar</button> {boton("Cancelar", volver)}</form>'
              + otro + '</div>')
    return pagina("Borrar escaneos", cuerpo, "Historial")


def borrar_escaneos(datos: dict) -> tuple[str, str]:
    repo, escaneo = _destino_borrado(datos)
    try:
        plan = borrado.borrar(INFORMES, HISTORIAL, repo, escaneo)
    except borrado.ErrorBorrado as error:
        raise prog.ErrorProgramacion(str(error)) from None
    _cache_resumen.clear()
    try:
        generar_consolidado(INFORMES)
        consolidado = ""
    except Exception as error:  # noqa: BLE001 - el informe único es un extra: el borrado ya se hizo
        consolidado = f" No se pudo rehacer el informe único ({error})."
    que = "el escaneo" if escaneo else f"{len(plan.escaneos)} escaneos"
    return f"Se borró {que} de {repo}.{consolidado}", "/historial"


def fecha_escaneo(nombre: str) -> str:
    """'20261115-200035_3b1f611' → '15/11/2026 20:00'."""
    try:
        return datetime.strptime(nombre[:15], "%Y%m%d-%H%M%S").strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return nombre


def vista_practicas(relativo: str) -> str:
    """Buenas prácticas del repo: Scorecard en modo local y la lista de higiene de Omega."""
    resumen = resumen_informe(relativo)
    if resumen is None:
        raise prog.ErrorProgramacion("Ese escaneo no existe o todavía no terminó")
    carpeta, meta = resumen["carpeta"], resumen["meta"]
    scorecard = prog.leer(carpeta / "scorecard.json", None)
    higiene_ = prog.leer(carpeta / "extra" / "higiene.json", None)
    cabeza = cabecera("Buenas prácticas del repo", "Cómo está armado el repo y su CI, más allá de las vulnerabilidades.",
                      "", migas_corrida(resumen, "Buenas prácticas"))
    if scorecard is None and higiene_ is None:
        pedida = "practicas" in meta["grupos"] if isinstance(meta.get("grupos"), list) else None
        texto = ("En este escaneo no se pidieron las buenas prácticas. En el próximo, tildá <b>Buenas prácticas del repo</b>; "
                 "los escaneos programados las revisan siempre." if pedida is False else
                 "Este escaneo es anterior a 1.4.0, que es cuando se sumó esta revisión. Volvé a escanear el repo para verla."
                 if pedida is None else "La revisión no dejó resultados: mirá el detalle de la herramienta Scorecard.")
        return pagina("Buenas prácticas", cabeza + f'<div class="tarjeta info"><p>{texto}</p></div>', "Historial")
    datos = practicas.resumir(scorecard, higiene_)
    sello_ = {"ok": ("Cumple", "e-ok"), "mal": ("No cumple", "e-P1"), "aviso": ("A medias", "e-P2"), "na": ("No aplica", "")}

    def problemas(lista: list[dict], mas: int) -> str:
        if not lista:
            return ""
        filas = "".join(f'<li>{e(p["texto"])}' + (f' <code>{e(p["archivo"])}{":" + str(p["linea"]) if p["linea"] else ""}</code>'
                                                    if p["archivo"] else "") + '</li>' for p in lista)
        return f'<ul class="cves">{filas}</ul>' + (f'<p class="nota">y {mas} más</p>' if mas else "")

    filas_sc = []
    for c in datos["scorecard"]:
        texto, clase = sello_[c["estado"]]
        detalle = (f'<details><summary class="nota">{len(c["problemas"]) + c["mas"]} caso(s)</summary>'
                   f'{problemas(c["problemas"], c["mas"])}</details>') if c["problemas"] else (
            "" if c["estado"] == "ok" else f'<span class="sub">{e(c["motivo"])}</span>')
        arreglo = f'<div class="nota">Cómo arreglarlo: {e(c["arreglo"])}</div>' if c["estado"] in ("mal", "aviso") else ""
        filas_sc.append(fila(f'<strong>{e(c["control"])}</strong><div class="nota">{e(c["que"])}</div>{arreglo}',
                             etiqueta(texto, clase) + (f'<div class="sub">{c["puntaje"]}/10</div>' if c["puntaje"] >= 0 else ""),
                             detalle))
    filas_hg = []
    for c in datos["higiene"]:
        texto, clase = sello_[c["estado"]]
        evidencia = ("<ul class=\"cves\">" + "".join(f"<li><code>{e(x)}</code></li>" for x in c["evidencia"]) + "</ul>"
                     + (f'<p class="nota">y {c["mas"]} más</p>' if c["mas"] else "")) if c["evidencia"] else ""
        arreglo = f'<div class="nota">Cómo arreglarlo: {e(c["arreglo"])}</div>' if c["estado"] in ("mal", "aviso") else ""
        filas_hg.append(fila(f'<strong>{e(c["control"])}</strong><div class="nota">{e(c["que"])}</div>{arreglo}',
                             etiqueta(texto, clase), evidencia or f'<span class="sub">{e(c["detalle"])}</span>'))
    metricas = ('<div class="grilla angosta">'
                + metrica("Controles que cumple", f'{datos["cumple"]} de {datos["evaluados"]}')
                + metrica("No cumple", str(datos["problemas"]), "los más importantes están primero")
                + metrica("Revisado con", "Scorecard + Omega", "sin red ni token, sobre el código") + '</div>')
    sc = ('<div class="tarjeta"><div class="titulo-tarjeta"><h2>OpenSSF Scorecard</h2><span class="nota">modo local</span></div>'
          + (tabla(["Control", "Resultado", "Dónde"], filas_sc, "") if datos["hay_scorecard"] else
             '<p class="nota">Scorecard no dejó resultados en este escaneo: mirá su detalle en la página del escaneo.</p>')
          + '</div>')
    hg = ('<div class="tarjeta"><div class="titulo-tarjeta"><h2>Higiene del repo</h2><span class="nota">revisión de Omega</span></div>'
          + tabla(["Control", "Resultado", "Dónde"], filas_hg, "No se revisó en este escaneo.") + '</div>')
    fuera = ('<div class="tarjeta info"><h2>Lo que no se puede ver desde el código</h2><p>'
             + e((lambda t: t[:1].upper() + t[1:])(", ".join(datos["no_locales"])))
             + '. Eso se configura en GitHub o GitLab y se revisa ahí, no en los archivos del repo.</p></div>')
    return pagina("Buenas prácticas", cabeza + metricas + sc + hg + fuera, "Historial")


def vista_cripto(relativo: str) -> str:
    """La CBOM en pantalla: qué criptografía usa el código y qué es un riesgo."""
    resumen = resumen_informe(relativo)
    if resumen is None:
        raise prog.ErrorProgramacion("Ese escaneo no existe o todavía no terminó")
    carpeta, meta = resumen["carpeta"], resumen["meta"]
    archivo = carpeta / "cbom.cdx.json"
    pedida = "cbom" in meta["grupos"] if isinstance(meta.get("grupos"), list) else None
    migas = migas_corrida(resumen, "Criptografía")
    descarga = boton("Bajar la CBOM", f"/ver/informes/{quote(relativo)}/cbom.cdx.json", ico="bajar") if archivo.is_file() and pedida is not False else ""
    cabeza = cabecera("Criptografía (CBOM)", "Qué algoritmos, claves y certificados aparecen en el código, y cuáles son un riesgo.",
                      descarga, migas)
    if pedida is False or (pedida is None and not archivo.is_file()):
        aviso = ('<div class="tarjeta info"><h2>En este escaneo no se pidió la CBOM</h2><p>Para tenerla, en el próximo escaneo '
                 'tildá <b>Inventario de criptografía (CBOM)</b>. Los escaneos programados la hacen siempre.</p></div>')
        return pagina("Criptografía", cabeza + aviso, "Historial")
    datos = cripto.resumir(prog.leer(archivo, {}))
    if not datos["total"]:
        lenguajes = ", ".join((prog.leer(carpeta / "detected.json", {}) or {}).get("lenguajes", [])) or "no detectados"
        viejo = ('<p class="nota">Este escaneo es anterior a 1.4.0: no se puede saber si se pidió la CBOM o si salió vacía.</p>'
                 if pedida is None else "")
        aviso = ('<div class="tarjeta info"><h2>La CBOM salió vacía</h2><p>cdxgen no encontró criptografía en este repo. Hoy detecta '
                 'sobre todo <b>Java y Python</b>; en otros lenguajes suele no encontrar nada aunque el código cifre.</p>'
                 f'<p class="nota">Lenguajes de este repo: {e(lenguajes)}.</p>{viejo}</div>')
        return pagina("Criptografía", cabeza + aviso, "Historial")
    metricas = ('<div class="grilla angosta">' + metrica("Activos criptográficos", str(datos["total"]))
                + metrica("Claves privadas en el repo", str(datos["privadas"]), "deberían estar en un gestor de secretos")
                + metrica("Algoritmos débiles", str(datos["debiles"])) + '</div>')
    clase = {"critico": ("crítico", "e-critico"), "alto": ("alto", "e-alto"), "medio": ("revisar", "e-medio")}
    bloques = []
    for grupo in datos["grupos"]:
        filas = []
        for a in grupo["activos"]:
            riesgo = (etiqueta(clase[a["riesgo"]][0], clase[a["riesgo"]][1]) + f'<div class="nota">{e(a["motivo"])}</div>'
                      if a["riesgo"] else etiqueta("sin riesgo detectado", "e-ok"))
            lugares = "<br>".join(f'<code>{e(l["archivo"])}{":" + str(l["linea"]) if l["linea"] else ""}</code>'
                                  for l in a["lugares"][:3]) or '<span class="sub">sin ubicación</span>'
            detalle = f'<span class="sub">{e(a["detalle"])}{" · OID " + e(a["oid"]) if a["oid"] else ""}</span>' if a["detalle"] or a["oid"] else ""
            filas.append(fila(f'<strong>{e(a["nombre"])}</strong>{detalle}', e(a["que"]), lugares, riesgo))
        bloques.append(f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>{e(grupo["nombre"])}</h2>'
                       f'<span class="nota">{len(grupo["activos"])}</span></div>'
                       + tabla(["Nombre", "Qué es", "Dónde", "Riesgo"], filas, "") + '</div>')
    return pagina("Criptografía", cabeza + metricas + "".join(bloques), "Historial")


def vista_contrato(relativo: str, filtro: str = "") -> str:
    resumen = resumen_informe(relativo)
    if resumen is None:
        raise prog.ErrorProgramacion("Ese escaneo no existe o todavía no terminó")
    contrato, rel = resumen["contrato"] or {}, quote(relativo)
    endpoints = contrato.get("endpoints", [])
    if filtro == "sin":
        endpoints = [x for x in endpoints if x.get("sin_documentar")]
    elif filtro == "hallazgos":
        endpoints = [x for x in endpoints if x.get("hallazgos")]
    hay = (resumen["carpeta"] / "openapi.json").is_file()
    if contrato.get("origen") == "especificacion-del-repo-y-codigo":
        explicacion = (f'<h3>{icono("escudo")} Especificación del repo + código</h3><p class="nota">La base es la especificación que '
                       f'trae el repo ({e(", ".join(contrato.get("especificaciones", [])))}). Se agregaron las rutas que aparecen en el '
                       f'código y no están documentadas: son APIs que nadie revisa y conviene probarlas primero.</p>')
    else:
        explicacion = (f'<h3>{icono("escudo")} Inferido del código</h3><p class="nota">El repo no trae una especificación propia. '
                       'Omega armó el contrato leyendo las rutas del código: tiene rutas, métodos y parámetros de ruta, pero no el '
                       'formato de los cuerpos, los tipos ni la autenticación.</p>')
    explicacion += '<p class="nota">La dirección del servidor queda como variable para que ARGUS la complete según el ambiente.</p>'
    filas = []
    for x in endpoints:
        if x.get("documentado"):
            doc = etiqueta("Documentado", "e-ok")
        elif x.get("sin_documentar"):
            doc = etiqueta("Sin documentar", "e-aviso")
        else:
            doc = etiqueta("Inferido", "e-info")
        metodo = x.get("metodo", "GET")
        filas.append(fila(f'<span class="metodo m-{e(metodo)}">{e(metodo)}</span>' + ('<span class="sub">método no seguro</span>' if x.get("metodo_incierto") else ""),
                          f'<code>{e(x.get("ruta", ""))}</code>', f'<span class="sub mono">{e(", ".join(x.get("archivos", [])[:2]))}</span>',
                          doc, etiqueta(str(x["hallazgos"]), "e-mal") if x.get("hallazgos") else "—"))
    filtros = "".join(f'<a class="filtro{" activo" if filtro == clave else ""}" href="/corrida/contrato?i={rel}{"&f=" + clave if clave else ""}">{texto}</a>'
                      for clave, texto in (("", "Todos"), ("sin", "Sin documentar"), ("hallazgos", "Con hallazgos")))
    vista_previa = ""
    if hay:
        try:
            texto = (resumen["carpeta"] / "openapi.json").read_text(encoding="utf-8").splitlines()[:60]
        except OSError:
            texto = []
        vista_previa = (f'<div class="tarjeta compacta"><details><summary>Vista previa de openapi.json</summary>'
                        f'<pre class="consola">{e(chr(10).join(texto))}</pre></details></div>')
    acciones = boton("Descargar openapi.json", f"/ver/informes/{rel}/openapi.json", primario=True, ico="bajar") if hay else ""
    cuerpo = (cabecera("Contrato OpenAPI", "Mapa de la API, para que ARGUS la recorra con pruebas DAST.", acciones,
                       migas_corrida(resumen, "Contrato OpenAPI"))
              + (f'<div class="tarjeta info">{explicacion}</div>' if contrato.get("total") else
                 '<div class="tarjeta"><p>No se encontraron endpoints en este repo, así que no hay contrato.</p></div>')
              + f'<div class="grilla">{metrica("Endpoints", str(contrato.get("total", 0)), ", ".join(contrato.get("frameworks", [])))}'
                f'{metrica("Sin documentar", str(contrato.get("sin_documentar", 0)), "en el código, no en la especificación", "st-falla" if contrato.get("sin_documentar") else "")}'
                f'{metrica("Con hallazgos", str(contrato.get("con_hallazgos", 0)), "conviene empezar el DAST por estos")}'
                f'{metrica("Formato", "OpenAPI 3.0.3", "importable en ZAP")}</div>'
              + f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>Endpoints</h2><div class="filtros">{filtros}</div></div>'
              + tabla(["Método", "Ruta", "Dónde está", "Documentación", "Hallazgos"], filas, "Sin endpoints para mostrar.") + '</div>'
              + vista_previa)
    return pagina("Contrato OpenAPI", cuerpo, "Historial")


def vista_log(relativo: str) -> str:
    archivo = archivo_seguro(HISTORIAL, relativo) if relativo.startswith("logs/") else None
    if archivo is None:
        raise prog.ErrorProgramacion("Ese registro no existe")
    cuerpo = (cabecera("Detalle técnico", e(relativo), boton("Descargar", f"/ver/historial/{quote(relativo)}", ico="bajar"),
                       '<a href="/historial">Historial</a> / Detalle técnico')
              + '<div class="tarjeta compacta"><p class="nota"><span class="st-ok">Verde</span>: terminó bien · '
                '<span class="st-falla">rojo</span>: falló · ámbar: aviso.</p>' + consola(archivo) + '</div>')
    return pagina("Detalle técnico", cuerpo, "Historial")


# ---------------------------------------------------------------- Ajustes

def vista_ajustes(mensaje: str = "", es_error: bool = False) -> str:
    a = prog.cargar_ajustes(CONFIG)
    s = estado_servicio()

    def marcado(clave: str) -> str:
        return " checked" if a[clave] else ""

    tokens = ""
    if s["tokens"] is not None:
        tokens = "".join(f'<div class="titulo-tarjeta"><span><strong>{n}</strong><span class="sub">{d}</span></span>'
                         f'{etiqueta("Cargado", "e-ok") if s["tokens"][k] else etiqueta("Falta", "e-aviso")}</div>'
                         for k, n, d in (("github", "GitHub", "Para los escaneos programados"),
                                         ("defectdojo", "DefectDojo", "Para enviar resultados")))
    bases = s["bases"]
    servicio = "".join(f'<div class="titulo-tarjeta"><span class="nota">{k}</span><span>{e(v)}</span></div>' for k, v in [
        ("Versión", f"Omega {__version__}"),
        ("Programador", "activo" if s["vivo"] else "sin señales en los últimos minutos"),
        ("Bases de vulnerabilidades", (("completas" if bases["completas"] else "incompletas") + f' · hace {int(bases["hace"] // 3600)} h') if bases else "—"),
        ("Escaneos en el historial", str(len(leer_corridas())))])
    cuerpo = (cabecera("Ajustes", "Cómo se comporta Omega en esta máquina.")
              + f'<form method="post" action="/ajustes" class="formulario">{campo_token()}<div class="grilla ancha">'
                f'<div class="tarjeta formulario"><h2>DefectDojo</h2>'
                f'<label class="casilla"><input type="checkbox" name="enviar_defectdojo" value="1"{marcado("enviar_defectdojo")}>'
                f'<span>Enviar a DefectDojo después de cada escaneo programado<span class="sub">Los escaneos únicos preguntan cada vez.</span></span></label>'
                f'<label class="campo">URL de DefectDojo<input type="url" name="dd_url" value="{e(a["dd_url"])}" '
                f'placeholder="https://defectdojo.miempresa.com"><span class="nota">Solo https.</span></label>'
                f'<label class="campo">Tipo de producto<input type="text" name="dd_tipo_producto" value="{e(a["dd_tipo_producto"])}"></label>'
                f'<label class="campo">Prefijo para el nombre de cada producto<input type="text" name="dd_prefijo_producto" '
                f'value="{e(a["dd_prefijo_producto"])}" placeholder="PRUEBA-"><span class="nota">Vacío en producción.</span></label></div>'
                f'<div class="tarjeta formulario"><h2>Priorización</h2>'
                f'<label class="casilla"><input type="checkbox" name="consultar_kev" value="1"{marcado("consultar_kev")}>'
                f'<span>Consultar KEV y EPSS<span class="sub">Marca como P0 lo que se está explotando hoy. Necesita internet.</span></span></label>'
                f'<h2>Servidores de Git permitidos</h2><label class="campo"><span class="nota">El escaneo único solo se conecta '
                f'a estos. Uno por línea; * reemplaza una parte del nombre.</span>'
                f'<textarea name="servidores_git" rows="5">{e(chr(10).join(a["servidores_git"]))}</textarea></label></div>'
                f'</div><div class="acciones"><button class="primario">Guardar cambios</button></div></form>'
              + f'<div class="grilla ancha"><div class="tarjeta"><h2>Tokens</h2><p class="nota">No se cargan desde la web. '
                f'En la terminal: <code>docker compose exec omega omega tokens</code></p>{tokens}</div>'
                f'<div class="tarjeta"><h2>Servicio</h2>{servicio}</div></div>')
    return pagina("Ajustes", cuerpo, "Ajustes", mensaje, es_error)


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
    marcos = [m for m in FRAMEWORKS_CHECKOV if datos.get(f"m_{m}")] or list(FRAMEWORKS_CHECKOV)
    unicos.cambiar_estado(CONFIG, identificador, ("analizado",), "pendiente-escaneo", grupos=grupos, marcos=marcos,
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
        mensaje, es_error = consulta.get("m", ""), consulta.get("err") == "1"
        vistas = {
            "/": lambda: vista_programacion(mensaje, es_error),
            "/editar": lambda: vista_editar(consulta.get("id", "")),
            "/borrar": lambda: vista_borrar(consulta.get("id", "")),
            "/unico": lambda: vista_unico(mensaje, es_error),
            "/repos": lambda: vista_repos(mensaje, es_error),
            "/unico/ver": lambda: vista_pedido(consulta.get("id", ""), mensaje, es_error),
            "/progreso": vista_progreso,
            "/historial": lambda: vista_historial(consulta.get("f", ""), consulta.get("q", "")[:100]),
            "/corrida": lambda: vista_corrida(consulta.get("i", "")),
            "/corrida/datos": lambda: vista_datos(consulta.get("i", "")),
            "/corrida/cripto": lambda: vista_cripto(consulta.get("i", "")),
            "/corrida/practicas": lambda: vista_practicas(consulta.get("i", "")),
            "/escaneos/borrar": lambda: vista_borrar_escaneos(consulta),
            "/corrida/diagramas": lambda: pagina_diagramas(consulta.get("i", ""), consulta),
            "/corrida/contrato": lambda: vista_contrato(consulta.get("i", ""), consulta.get("f", "")),
            "/log": lambda: vista_log(consulta.get("f", "")),
            "/ajustes": lambda: vista_ajustes(mensaje, es_error),
        }
        try:
            if ruta in vistas:
                self.html(vistas[ruta]())
            elif ruta == "/estilo.css":
                self.responder(ESTILO.encode(), "text/css; charset=utf-8", {"Cache-Control": "no-store"})
            elif ruta == "/salud":
                self.responder(b"ok\n", "text/plain; charset=utf-8", CABECERAS_APP)
            elif ruta.startswith("/ver/informes/") or ruta.startswith("/ver/historial/"):
                self.servir_archivo(ruta)
            else:
                self.html(pagina("No existe", cabecera("Esa página no existe") + '<p><a href="/">Volver al inicio</a></p>'),
                          HTTPStatus.NOT_FOUND)
        except prog.ErrorProgramacion as error:
            self.html(pagina("Error", cabecera("No se pudo mostrar") + f'<p class="error">{e(str(error))}</p>'),
                      HTTPStatus.BAD_REQUEST)

    def servir_archivo(self, ruta: str) -> None:
        base, relativo = (INFORMES, ruta[len("/ver/informes/"):]) if ruta.startswith("/ver/informes/") else \
            (HISTORIAL, ruta[len("/ver/historial/"):])
        archivo = archivo_seguro(base, unquote(relativo))
        if archivo is None:
            self.html(pagina("No existe", cabecera("Ese archivo no existe o todavía no se generó")), HTTPStatus.NOT_FOUND)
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
                    "/unico/escanear": (elegir_carriles, "/unico"), "/unico/cancelar": (cancelar_unico, "/unico"),
                    "/repos/preparar": (preparar_repo, "/repos"), "/repos/borrar": (borrar_repo, "/repos"),
                    "/escaneos/borrar": (borrar_escaneos, "/historial")}
        ruta = urlsplit(self.path).path
        if ruta not in acciones:
            self.html(pagina("No existe", cabecera("Esa acción no existe")), HTTPStatus.NOT_FOUND)
            return
        datos = self.leer_formulario()
        if datos is None:
            self.html(pagina("Formulario vencido", cabecera("El formulario venció") +
                             '<p>Recargá la página y volvé a intentar.</p>'), HTTPStatus.FORBIDDEN)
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
    p.add_argument("--host", default="0.0.0.0", help="dentro del contenedor; solo se publica en localhost")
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
