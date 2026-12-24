"""Generador PDF mínimo, sin dependencias: texto con Helvetica/Courier, A4, paginado.

No ejecuta ni incrusta contenido del repositorio: todo texto se escapa y se codifica en cp1252.
"""
from __future__ import annotations

import textwrap
import unicodedata

PAGE_W, PAGE_H = 595, 842
MARGIN = 50
STYLES = {  # fuente, tamaño, interlineado, ancho medio aproximado por carácter (em)
    "h1": ("F2", 16, 22, 0.56), "h2": ("F2", 12, 18, 0.56), "p": ("F1", 10, 14, 0.5),
    "small": ("F1", 8, 11, 0.5), "mono": ("F3", 8, 11, 0.6), "warn": ("F2", 10, 14, 0.56),
}

# Color de cada severidad (los mismos valores que --sev-* de la consola y .sev-* de report.css, tema claro).
SEV_COLOR = {"Crítica": "#b3203a", "Alta": "#a65200", "Media": "#7d6a00", "Baja": "#1f7a5a", "Info": "#2f6f9f"}


def _rgb(hexa: str) -> str:
    return " ".join(f"{int(hexa[i:i + 2], 16) / 255:.3f}" for i in (1, 3, 5))


# Equivalentes ASCII de símbolos frecuentes que cp1252 no tiene.
EQUIVALENTES = {
    "→": "->", "←": "<-", "↔": "<->", "⇒": "=>", "⇐": "<=", "↑": "^", "↓": "v", "≥": ">=", "≤": "<=", "≠": "!=",
    "✓": "[ok]", "✔": "[ok]", "✗": "[x]", "✘": "[x]", "−": "-", "‑": "-", "‒": "-", "∕": "/", "′": "'", "″": '"',
    "⁄": "/", "∞": "inf", "≈": "~",
}


def _transliterar(text: str) -> tuple[str, int]:
    """Devuelve el texto representable en cp1252 y cuántos caracteres no tuvieron equivalente (se dibujan como ?)."""
    salida: list[str] = []
    perdidos = 0
    for c in str(text):
        try:
            c.encode("cp1252")
            salida.append(c)
            continue
        except UnicodeEncodeError:
            pass
        if c in EQUIVALENTES:
            salida.append(EQUIVALENTES[c])
        elif unicodedata.category(c) in ("Cf", "Mn", "Me") or c == "\ufe0f":
            continue  # invisibles (unión de ancho cero, selectores de variante, marcas combinantes)
        else:
            base = unicodedata.normalize("NFKD", c)
            if base != c and all(ord(b) < 128 or unicodedata.category(b) == "Mn" for b in base):
                salida.append("".join(b for b in base if ord(b) < 128))
            else:
                salida.append("?")
                perdidos += 1
    return "".join(salida), perdidos


def _escape(text: str) -> str:
    raw = _transliterar(text)[0].encode("cp1252", "replace").decode("latin-1")
    return raw.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _cortar(palabra: str, ancho: int) -> list[str]:
    """Parte una palabra más larga que la columna: prefiere después de «/» o antes de «:», y nunca entre dos
    caracteres alfanuméricos si hay otra opción, para no partir números de línea ni nombres."""
    partes: list[str] = []
    while len(palabra) > ancho:
        corte = next((i for i in range(ancho, 0, -1) if palabra[i - 1] == "/" or palabra[i] == ":"), 0)
        if not corte:
            corte = next((i for i in range(ancho, 0, -1)
                          if not (palabra[i - 1].isalnum() and palabra[i].isalnum())), 0)
        if not corte or corte < ancho // 3:  # sin buen punto de corte cercano: corte duro
            corte = ancho
        partes.append(palabra[:corte])
        palabra = palabra[corte:]
    return partes + [palabra]


def _ajustar(parrafo: str, ancho: int) -> list[str]:
    lineas: list[str] = []
    for linea in textwrap.wrap(parrafo, ancho, break_long_words=False, break_on_hyphens=False) or [""]:
        lineas.extend(_cortar(linea, ancho) if len(linea) > ancho else [linea])
    return lineas


def _wrap(style: str, text: str) -> list[str]:
    _, size, _, em = STYLES[style]
    width = max(20, int((PAGE_W - 2 * MARGIN) / (size * em)))
    lines: list[str] = []
    for paragraph in str(text).splitlines() or [""]:
        lines.extend(_ajustar(paragraph, width))
    return lines


FILA_LEADING, FILA_SIZE, FILA_PAD = 11, 8, 4
BOTTOM = MARGIN + 20  # por debajo queda el pie de página


def _cell_lines(text: str, width: float, bold: bool) -> list[str]:
    em = 0.56 if bold else 0.5
    chars = max(6, int((width - 6) / (FILA_SIZE * em)))
    lines: list[str] = []
    for paragraph in str(text).splitlines() or [""]:
        lines.extend(_ajustar(paragraph, chars))
    return lines


def build(blocks: list[tuple[str, object]], footer: str) -> bytes:
    """blocks: lista de (estilo, texto). footer: leyenda en cada página.

    Estilos de texto: h1, h2, p, small, mono, warn. Los títulos (h1, h2) nunca quedan solos al final de una
    página: se pasan a la siguiente junto con sus primeras líneas. Estilos de tabla: ("fila", (anchos, celdas)) y
    ("fila_cab", (anchos, celdas)) con anchos como fracciones del ancho útil. Una fila no se corta entre páginas,
    salvo que sea más alta que una página entera, y el encabezado va siempre con la fila que le sigue.
    """
    titulo = next((str(t) for e, t in blocks if e == "h1"), "")
    perdidos = sum(_transliterar(c)[1] for e, t in blocks
                   for c in (t[1] if e in ("fila", "fila_cab") else (t,))) + _transliterar(footer)[1]
    if perdidos:
        aviso = (f"{perdidos} caracteres no se pudieron mostrar en este PDF (contando repeticiones) y figuran como «?»; "
                 "el informe HTML los muestra completos.")
        blocks = list(blocks)
        blocks.insert(1 if blocks and blocks[0][0] == "h1" else 0, ("warn", aviso))
    pages: list[list[str]] = [[]]
    y = PAGE_H - MARGIN
    util = PAGE_W - 2 * MARGIN
    alto_pagina = PAGE_H - MARGIN - BOTTOM

    def nueva_pagina() -> None:
        nonlocal y
        pages.append([])
        y = PAGE_H - MARGIN

    encabezado: list = []  # (anchos, celdas) del encabezado de la tabla en curso; vacío fuera de una tabla

    def fila(anchos, celdas, cabecera: bool, siguiente: int) -> None:
        nonlocal y
        if cabecera:
            encabezado[:] = [(anchos, celdas)]

        def pagina_de_tabla() -> None:
            nueva_pagina()
            if not cabecera and encabezado:  # la tabla sigue en otra página: se repiten los rótulos de columna
                fila(*encabezado[0], True, 0)
        columnas = [_cell_lines(c, util * a, cabecera) for a, c in zip(anchos, celdas)]
        while True:
            lineas = max(len(c) for c in columnas)
            alto = lineas * FILA_LEADING + FILA_PAD
            if y - alto - (siguiente if cabecera else 0) < BOTTOM and alto <= alto_pagina:
                pagina_de_tabla()
            quedan = int((y - BOTTOM - FILA_PAD) // FILA_LEADING)
            if lineas > quedan:  # fila más alta que la página: se parte por líneas
                if quedan < 1:
                    pagina_de_tabla()
                    continue
                parte, columnas = [c[:quedan] for c in columnas], [c[quedan:] for c in columnas]
                lineas, alto = quedan, quedan * FILA_LEADING + FILA_PAD
            else:
                parte, columnas = columnas, []
            fuente = "F2" if cabecera else "F1"
            if cabecera:
                pages[-1].append(f"0.93 g {MARGIN} {y - alto} {util} {alto} re f 0 g")
            x = float(MARGIN)
            rotulos = encabezado[0][1] if encabezado else ()
            for n, (ancho, contenido) in enumerate(zip(anchos, parte)):
                es_severidad = not cabecera and n < len(rotulos) and rotulos[n] == "Severidad"
                for i, linea in enumerate(contenido):
                    color = SEV_COLOR.get(linea) if es_severidad else None  # la severidad lleva color y texto
                    pages[-1].append((f"{_rgb(color)} rg " if color else "")
                                     + f"BT /{'F2' if color else fuente} {FILA_SIZE} Tf "
                                     + f"{int(x) + 3} {int(y - 9 - i * FILA_LEADING)} Td ({_escape(linea)}) Tj ET"
                                     + (" 0 g" if color else ""))
                x += util * ancho
            y -= alto
            pages[-1].append(f"0.8 G 0.5 w {MARGIN} {y} m {MARGIN + util} {y} l S 0 G")
            if not columnas or not any(columnas):
                return
            pagina_de_tabla()

    for style, text in blocks:
        if style in ("fila", "fila_cab"):
            anchos, celdas = text
            fila(anchos, celdas, style == "fila_cab", 2 * FILA_LEADING + FILA_PAD)
            continue
        encabezado.clear()
        font, size, leading, _ = STYLES.get(style, STYLES["p"])
        lines = _wrap(style if style in STYLES else "p", text)
        if style in ("h1", "h2"):
            y -= 6
            # El título viaja con las dos líneas siguientes.
            if y - leading - 2 * STYLES["p"][2] < BOTTOM:
                nueva_pagina()
                y -= 6
        for line in lines:
            if y - leading < BOTTOM:
                nueva_pagina()
            y -= leading
            pages[-1].append(f"BT /{font} {size} Tf {MARGIN} {y} Td ({_escape(line)}) Tj ET")
        if style in ("h1", "h2"):
            y -= 5  # espacio bajo el título: los descendentes no deben tocar la tabla ni el texto que sigue
    total = len(pages)
    objects: list[bytes] = []

    def add(body: str | bytes) -> int:
        objects.append(body.encode("latin-1") if isinstance(body, str) else body)
        return len(objects)

    info = ""
    if titulo:  # solo el título del informe: sin autor, herramienta ni fechas, para que el PDF sea reproducible
        info = " /Info %d 0 R" % (len(pages) * 2 + 6)
    add("<< /Type /Catalog /Pages 2 0 R /Lang (es-AR) /ViewerPreferences << /DisplayDocTitle true >> >>")
    add("")  # Pages, se completa al final
    fonts = [add("<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>" % name)
             for name in ("Helvetica", "Helvetica-Bold", "Courier")]
    resources = "<< /Font << /F1 %d 0 R /F2 %d 0 R /F3 %d 0 R >> >>" % tuple(fonts)
    kids = []
    for number, ops in enumerate(pages, 1):
        foot = f"BT /F1 7 Tf {MARGIN} 30 Td ({_escape(footer + f' · página {number}/{total}')}) Tj ET"
        stream = ("\n".join(ops + [foot])).encode("latin-1")
        content = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
        kids.append(add(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                        f"/Resources {resources} /Contents {content} 0 R >>"))
    objects[1] = ("<< /Type /Pages /Kids [%s] /Count %d >>" %
                  (" ".join(f"{k} 0 R" for k in kids), len(kids))).encode("latin-1")
    if titulo:
        assert len(objects) + 1 == len(pages) * 2 + 6
        add("<< /Title <FEFF%s> >>" % titulo.encode("utf-16-be").hex().upper())
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for index, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % index + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    # /Info solo con el título: el PDF no lleva metadatos de autor ni de herramienta.
    out += (b"trailer\n<< /Size %d /Root 1 0 R%s >>\nstartxref\n%d\n%%%%EOF\n"
            % (len(objects) + 1, info.encode(), xref))
    return bytes(out)
