"""Captura de la evidencia de una prueba curl como SVG (sección 10 de docs/curls-adhoc-diseno.md).

El SVG es auto-contenido y determinista: solo `svg`, `title`, `rect`, `line` y `text`, fuente monoespaciada del
sistema, sin scripts, estilos, enlaces ni recursos externos, y ninguna fecha ni identificador aleatorio. Todo texto
(incluido lo que responde el servidor probado) se tapa y se escapa: `& < > " '` y todo carácter no ASCII salen como
referencias, y los de control, formato (como los que invierten el sentido del texto) o sin asignar salen como «·».
"""
from __future__ import annotations

import hashlib
import unicodedata

from .enmascarado import Enmascarador

COLUMNAS = 120
MAX_LINEAS_CUERPO = 40
MAX_LINEAS_CABECERAS = 30
MAX_LINEAS_TOTAL = 1500
TAMANO = 12
ANCHO_CARACTER = 0.6 * TAMANO
ALTO_LINEA = 16
MARGEN = 16
ANCHO = 2 * MARGEN + int(COLUMNAS * ANCHO_CARACTER + 0.999)
MARCA_TRUNCADO = "…[truncado]"

COLORES = {"fondo": "#111827", "barra": "#1f2937", "normal": "#e5e7eb", "tenue": "#9ca3af", "titulo": "#ffffff",
           "ok": "#34d399", "falla": "#f87171", "aviso": "#fbbf24", "linea": "#374151"}
_COLOR_ESTADO = {"cumplida": "ok", "incumplida": "falla", "error": "falla", "omitido": "aviso",
                 "no_ejecutada": "aviso"}
_REEMPLAZOS = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}


def escapar(texto) -> str:
    """Texto seguro para un nodo o atributo SVG: deja ASCII imprimible y pasa lo demás a referencias o «·»."""
    salida = []
    for c in str(texto):
        if c in _REEMPLAZOS:
            salida.append(_REEMPLAZOS[c])
        elif " " <= c <= "~":
            salida.append(c)
        elif unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") or c in "\ufffe\uffff":
            salida.append("·")
        else:
            salida.append(f"&#{ord(c)};")
    return "".join(salida)


def _partir(texto: str, sangria: int = 0) -> list[str]:
    ancho = max(COLUMNAS - sangria, 20)
    texto = texto.replace("\r", "").replace("\t", "    ")
    lineas = []
    for linea in texto.split("\n"):
        trozos = [linea[i:i + ancho] for i in range(0, len(linea), ancho)] or [""]
        lineas += [" " * sangria + t for t in trozos]
    return lineas


class _Lienzo:
    def __init__(self, enm: Enmascarador):
        self.enm = enm
        self.lineas: list[tuple[str, str]] = []  # (texto, clase de color) ; "---" es un separador
        self.truncada = False

    def linea(self, texto, color="normal", sangria=0):
        self._agregar(_partir(self.enm.texto(texto), sangria), color)

    def _agregar(self, partes, color):
        """Agrega líneas ya tapadas y cortadas al ancho (sin volver a enmascarar)."""
        for parte in partes:
            if len(self.lineas) >= MAX_LINEAS_TOTAL:
                self.truncada = True
                return
            self.lineas.append((parte, color))

    def separador(self):
        if len(self.lineas) < MAX_LINEAS_TOTAL:
            self.lineas.append(("", "---"))

    def acotado(self, textos, color, limite, sangria=0):
        """Escribe a lo sumo `limite` líneas ya cortadas al ancho y marca si faltó algo."""
        partidas = []
        for t in textos:
            partidas += _partir(self.enm.texto(t), sangria)
        self._agregar(partidas[:limite], color)
        if len(partidas) > limite:
            self.linea(" " * sangria + MARCA_TRUNCADO, "tenue")


def _aserciones(lienzo: _Lienzo, a: dict, nivel: int):
    sangria = 2 * nivel
    marca, color = ("[CUMPLE]", "ok") if a.get("cumplida") else ("[FALLA]", "falla")
    lienzo.linea(f"{marca} {a.get('descripcion', '')}", color, sangria)
    if not a.get("cumplida") and not a.get("hijos"):
        for etiqueta, clave in (("esperado", "esperado"), ("obtenido", "obtenido"), ("motivo", "motivo")):
            if a.get(clave):
                lienzo.linea(f"{etiqueta}: {a[clave]}", "tenue", sangria + 9)
    for hijo in a.get("hijos") or []:
        _aserciones(lienzo, hijo, nivel + 1)


def _bloque_http(lienzo: _Lienzo, primera: str, cabeceras, cuerpo, truncado=False):
    lienzo.linea(primera, "titulo")
    lienzo.acotado([f"{n}: {v}" for n, v in cabeceras or []], "normal", MAX_LINEAS_CABECERAS, 2)
    if cuerpo:
        lienzo.linea("", "normal")
        lienzo.acotado(cuerpo.split("\n"), "normal", MAX_LINEAS_CUERPO, 2)
        if truncado:
            lienzo.linea("  " + MARCA_TRUNCADO + " (el cuerpo es más largo)", "tenue")


def _paso(lienzo: _Lienzo, numero: int, paso: dict):
    lienzo.separador()
    estado = paso.get("estado", "")
    http = f" HTTP {paso['http_estado']}," if paso.get("http_estado") else ""
    lienzo.linea(f"Paso {numero} · {paso.get('id', '')} · {estado.upper()}{http} {paso.get('duracion_ms', 0)} ms",
                 _COLOR_ESTADO.get(estado, "normal"))
    if paso.get("motivo"):
        lienzo.linea(f"motivo: {paso['motivo']}", "aviso", 2)
    for a in paso.get("advertencias") or []:
        lienzo.linea(f"AVISO {a}", "aviso", 2)
    ev = paso.get("evidencia")
    if ev:
        p = ev["pedido"]
        _bloque_http(lienzo, f"PEDIDO  {p['metodo']} {p['url']}", p["cabeceras"], p["cuerpo"])
        r = ev.get("respuesta")
        if r:
            llegada = f"  (url final: {r['url_final']})" if r["redirecciones"] else ""
            _bloque_http(lienzo, f"RESPUESTA  {r['estado']} {r['razon']} · {r['tiempo_ms']} ms{llegada}",
                         r["cabeceras"], r["cuerpo"], r["truncado"])
            for salto in r["redirecciones"]:
                lienzo.linea(f"redirección {salto['estado']}: {salto['desde']} -> {salto['hacia']}", "tenue", 2)
    if paso.get("aserciones"):
        lienzo.linea("ASERCIONES", "titulo")
        _aserciones(lienzo, paso["aserciones"], 0)


def generar(resultado: dict, *, nombre: str = "", enmascarador: Enmascarador | None = None) -> str:
    """SVG de la evidencia de una prueba, a partir del resultado de variables.ejecutar_prueba.

    enmascarador: el de la ejecución (si se pasa, también tapa los valores secretos que conoce). Aun sin él, todo lo
    que parece una credencial se tapa. El mismo resultado produce siempre los mismos bytes."""
    enm = enmascarador or Enmascarador()
    estado = str(resultado.get("estado", "no_ejecutada"))
    lienzo = _Lienzo(enm)
    lienzo.linea(f"PRUEBA CURL · {nombre or resultado.get('nombre', '')}", "titulo")
    lienzo.linea(f"Resultado: {estado.upper()}", _COLOR_ESTADO.get(estado, "normal"))
    for a in resultado.get("advertencias") or []:
        lienzo.linea(f"AVISO {a}", "aviso")
    for n, paso in enumerate(resultado.get("pasos") or [], 1):
        _paso(lienzo, n, paso)
    if lienzo.truncada:
        lienzo.linea(MARCA_TRUNCADO + " (la captura es más larga)", "tenue")
    alto = 2 * MARGEN + ALTO_LINEA * len(lienzo.lineas)
    titulo = escapar(enm.texto(f"Evidencia de la prueba curl {nombre or resultado.get('nombre', '')}: {estado}"))
    partes = [f'<svg xmlns="http://www.w3.org/2000/svg" role="img" width="{ANCHO}" height="{alto}" '
              f'viewBox="0 0 {ANCHO} {alto}" font-family="monospace" font-size="{TAMANO}">',
              f"<title>{titulo}</title>",
              f'<rect x="0" y="0" width="{ANCHO}" height="{alto}" fill="{COLORES["fondo"]}"/>',
              f'<rect x="0" y="0" width="{ANCHO}" height="{MARGEN + ALTO_LINEA}" fill="{COLORES["barra"]}"/>']
    for i, (texto, color) in enumerate(lienzo.lineas):
        y = MARGEN + ALTO_LINEA * i
        if color == "---":
            partes.append(f'<line x1="{MARGEN}" y1="{y + 4}" x2="{ANCHO - MARGEN}" y2="{y + 4}" '
                          f'stroke="{COLORES["linea"]}" stroke-width="1"/>')
            continue
        if texto:
            partes.append(f'<text x="{MARGEN}" y="{y + 12}" fill="{COLORES[color]}" xml:space="preserve">'
                          f"{escapar(texto)}</text>")
    partes.append("</svg>")
    return "\n".join(partes) + "\n"


def hash_captura(svg: str) -> str:
    """SHA-256 del SVG (el `captura_hash` de los hallazgos)."""
    return hashlib.sha256(svg.encode("utf-8")).hexdigest()
