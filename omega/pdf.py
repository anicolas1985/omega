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


def build(blocks: list[tuple[str, str]], footer: str) -> bytes:
    """blocks: lista de (estilo, texto). footer: leyenda en cada página."""
    pages: list[list[str]] = [[]]
    y = PAGE_H - MARGIN
    for style, text in blocks:
        font, size, leading, _ = STYLES.get(style, STYLES["p"])
        if style in ("h1", "h2"):
            y -= 6
        for line in _wrap(style if style in STYLES else "p", text):
            if y - leading < MARGIN + 20:
                pages.append([])
                y = PAGE_H - MARGIN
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
