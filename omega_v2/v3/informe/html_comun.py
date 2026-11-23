"""Piezas HTML compartidas. Todo texto se escapa salvo que venga marcado como Html."""
from __future__ import annotations

from html import escape
from typing import Iterable, Sequence

from .modelo import ETIQUETA_SEVERIDAD, ETIQUETA_TIPO, Hallazgo

# El informe no carga nada de afuera: si un texto escapado fallara, igual no podría exfiltrar.
CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:"

CSS = """
:root{--borde:#d0d7de;--suave:#f6f8fa;--texto:#1f2328;--tenue:#57606a}
*{box-sizing:border-box}body{font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--texto);margin:0;padding:24px 32px;max-width:1500px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 10px;border-bottom:1px solid var(--borde);padding-bottom:4px}
h3{font-size:15px;margin:18px 0 8px}.meta{color:var(--tenue);margin-bottom:16px}
table{border-collapse:collapse;width:100%;margin:6px 0 12px}th,td{border:1px solid var(--borde);padding:5px 8px;text-align:left;vertical-align:top}
th{background:var(--suave);font-weight:600}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.tarjetas{display:flex;gap:12px;flex-wrap:wrap;margin:8px 0 16px}.tarjeta{border:1px solid var(--borde);border-radius:8px;padding:10px 16px;min-width:120px}
.tarjeta .valor{font-size:26px;font-weight:700}.tarjeta .rotulo{color:var(--tenue)}
.ins{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-weight:600;font-size:12px;white-space:nowrap}
.P0,.Crítico{background:#7f1d1d}.P1,.Alto{background:#c2410c}.P2{background:#b45309}.Medio{background:#a16207}
.P3{background:#1d4ed8}.P4{background:#57606a}.Bajo{background:#15803d}
.borde-P0{border-left:6px solid #7f1d1d}.borde-P1{border-left:6px solid #c2410c}.borde-P2{border-left:6px solid #b45309}
.borde-P3{border-left:6px solid #1d4ed8}.borde-P4{border-left:6px solid #57606a}
.avisos{background:#fff8c5;border:1px solid #d4a72c;border-radius:6px;padding:8px 14px;margin:10px 0}
.avisos li{margin:2px 0}.ok{color:#15803d}.mal{color:#b91c1c;font-weight:600}
.filtros{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0}.filtros select,.filtros input{padding:4px 6px}
button,a.boton{padding:6px 12px;border:1px solid var(--borde);border-radius:6px;background:var(--suave);cursor:pointer;color:var(--texto);text-decoration:none;font:inherit}
code{font-size:12px;background:var(--suave);padding:0 3px;border-radius:3px}.tenue{color:var(--tenue)}
@media print{@page{size:A4 landscape;margin:12mm}body{padding:0}.solo-pantalla,.detalle{display:none!important}}
"""

JS_FILTRO = """
function filtrar(id){
  const t=document.getElementById(id);if(!t)return;
  const sel=[...document.querySelectorAll('[data-filtro="'+id+'"]')];
  for(const fila of t.tBodies[0].rows){
    let ver=true;
    for(const s of sel){
      const v=s.value.trim().toLowerCase();if(!v)continue;
      if(s.dataset.campo==='texto'){ if(!fila.textContent.toLowerCase().includes(v)) ver=false; }
      else if((fila.dataset[s.dataset.campo]||'').toLowerCase()!==v) ver=false;
    }
    fila.style.display=ver?'':'none';
  }
}
function descargarCsv(id,nombre){
  const t=document.getElementById(id);if(!t)return;
  const esc=c=>'"'+c.textContent.trim().replace(/"/g,'""')+'"';
  const lineas=[...t.rows].map(f=>[...f.cells].map(esc).join(';'));
  const blob=new Blob(['\\ufeff'+lineas.join('\\r\\n')],{type:'text/csv;charset=utf-8'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=nombre;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}
"""


class Html(str):
    """Marca un fragmento ya escapado o armado por nosotros."""


def e(valor: object) -> str:
    if isinstance(valor, Html):
        return valor
    return escape("" if valor is None else str(valor), quote=True)


def pagina(titulo: str, cuerpo: Iterable[str], script: str = "") -> str:
    partes = [
        "<!DOCTYPE html>", '<html lang="es"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{e(titulo)}</title><style>{CSS}</style></head><body>",
        *cuerpo,
    ]
    if script:
        partes.append(f"<script>{script}</script>")
    partes.append("</body></html>")
    return "\n".join(partes)


def tabla(cabeceras: Sequence[str], filas: Iterable[Sequence[object]], ident: str = "",
          atributos: Iterable[dict[str, str]] | None = None, numericas: frozenset[int] = frozenset()) -> str:
    atributos = list(atributos) if atributos is not None else None
    cab = "".join(f'<th class="num">{e(c)}</th>' if i in numericas else f"<th>{e(c)}</th>" for i, c in enumerate(cabeceras))
    cuerpo = []
    for indice, fila in enumerate(filas):
        attrs = ""
        if atributos is not None:
            attrs = "".join(f' data-{k}="{e(v)}"' for k, v in atributos[indice].items())
        celdas = "".join(f'<td class="num">{e(c)}</td>' if i in numericas else f"<td>{e(c)}</td>" for i, c in enumerate(fila))
        cuerpo.append(f"<tr{attrs}>{celdas}</tr>")
    id_attr = f' id="{e(ident)}"' if ident else ""
    return f"<table{id_attr}><thead><tr>{cab}</tr></thead><tbody>{''.join(cuerpo)}</tbody></table>"


def insignia(texto: str) -> Html:
    return Html(f'<span class="ins {e(texto)}">{e(texto)}</span>')


def avisos(lista: Iterable[str]) -> str:
    items = [f"<li>{e(a)}</li>" for a in lista if a]
    return f'<div class="avisos"><strong>Atención</strong><ul>{"".join(items)}</ul></div>' if items else ""


def tarjetas(pares: Iterable[tuple[str, object, str]]) -> str:
    bloques = [f'<div class="tarjeta {e(clase)}"><div class="valor">{e(valor)}</div><div class="rotulo">{e(rotulo)}</div></div>'
               for rotulo, valor, clase in pares]
    return f'<div class="tarjetas">{"".join(bloques)}</div>'


def selector(ident_tabla: str, campo: str, rotulo: str, opciones: Iterable[str]) -> str:
    opts = "".join(f'<option value="{e(o)}">{e(o)}</option>' for o in opciones)
    return (f'<label>{e(rotulo)} <select data-filtro="{e(ident_tabla)}" data-campo="{e(campo)}" '
            f'onchange="filtrar(\'{e(ident_tabla)}\')"><option value="">Todos</option>{opts}</select></label>')


def buscador(ident_tabla: str) -> str:
    return (f'<input type="search" placeholder="Buscar…" data-filtro="{e(ident_tabla)}" data-campo="texto" '
            f'oninput="filtrar(\'{e(ident_tabla)}\')">')


def ubicacion(h: Hallazgo) -> str:
    if h.tipo == "sca":
        return f"{h.paquete}@{h.version}" if h.paquete else h.archivo
    return f"{h.archivo}:{h.linea}" if h.linea else h.archivo


def fila_hallazgo(h: Hallazgo) -> list[object]:
    epss = f"{h.epss * 100:.1f} %" if h.epss is not None else ""
    return [insignia(h.prioridad), ETIQUETA_SEVERIDAD[h.severidad], ETIQUETA_TIPO[h.tipo], h.regla, h.titulo,
            ubicacion(h), h.version_corregida, ", ".join(h.herramientas), epss, "Sí" if h.nuevo else ""]


CABECERAS_HALLAZGO = ("Prioridad", "Severidad", "Tipo", "Regla / CVE", "Descripción", "Ubicación", "Corrige en",
                      "Herramientas", "EPSS", "Nuevo")


def atributos_hallazgo(h: Hallazgo, **extra: str) -> dict[str, str]:
    return {"prioridad": h.prioridad, "tipo": ETIQUETA_TIPO[h.tipo], **extra}
