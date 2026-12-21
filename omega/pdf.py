"""Generador PDF mínimo, sin dependencias: texto con Helvetica/Courier, A4, paginado.

No ejecuta ni incrusta contenido del repositorio: todo texto se escapa y se codifica en cp1252.
"""
from __future__ import annotations

import textwrap

PAGE_W, PAGE_H = 595, 842
MARGIN = 50
STYLES = {  # fuente, tamaño, interlineado, ancho medio aproximado por carácter (em)
    "h1": ("F2", 16, 22, 0.56), "h2": ("F2", 12, 18, 0.56), "p": ("F1", 10, 14, 0.5),
    "small": ("F1", 8, 11, 0.5), "mono": ("F3", 8, 11, 0.6), "warn": ("F2", 10, 14, 0.56),
}


def _escape(text: str) -> str:
    raw = text.encode("cp1252", "replace").decode("latin-1")
    return raw.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(style: str, text: str) -> list[str]:
    _, size, _, em = STYLES[style]
    width = max(20, int((PAGE_W - 2 * MARGIN) / (size * em)))
    lines: list[str] = []
    for paragraph in str(text).splitlines() or [""]:
        lines.extend(textwrap.wrap(paragraph, width, break_long_words=True,
                                   break_on_hyphens=False) or [""])
    return lines


FILA_LEADING, FILA_SIZE, FILA_PAD = 11, 8, 4
BOTTOM = MARGIN + 20  # por debajo queda el pie de página


def _cell_lines(text: str, width: float, bold: bool) -> list[str]:
    em = 0.56 if bold else 0.5
    chars = max(6, int((width - 6) / (FILA_SIZE * em)))
    lines: list[str] = []
    for paragraph in str(text).splitlines() or [""]:
        lines.extend(textwrap.wrap(paragraph, chars, break_long_words=True, break_on_hyphens=False) or [""])
    return lines


def build(blocks: list[tuple[str, object]], footer: str) -> bytes:
    """blocks: lista de (estilo, texto). footer: leyenda en cada página.

    Estilos de texto: h1, h2, p, small, mono, warn. Los títulos (h1, h2) nunca quedan solos al final de una
    página: se pasan a la siguiente junto con sus primeras líneas. Estilos de tabla: ("fila", (anchos, celdas)) y
    ("fila_cab", (anchos, celdas)) con anchos como fracciones del ancho útil. Una fila no se corta entre páginas,
    salvo que sea más alta que una página entera, y el encabezado va siempre con la fila que le sigue.
    """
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
            for ancho, contenido in zip(anchos, parte):
                for i, linea in enumerate(contenido):
                    pages[-1].append(f"BT /{fuente} {FILA_SIZE} Tf {int(x) + 3} {int(y - 9 - i * FILA_LEADING)} Td "
                                     f"({_escape(linea)}) Tj ET")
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
    total = len(pages)
    objects: list[bytes] = []

    def add(body: str | bytes) -> int:
        objects.append(body.encode("latin-1") if isinstance(body, str) else body)
        return len(objects)

    add("<< /Type /Catalog /Pages 2 0 R >>")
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
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for index, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % index + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    # Sin /Info: el PDF no lleva metadatos de autor ni de herramienta.
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return bytes(out)
