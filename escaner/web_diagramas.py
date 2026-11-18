"""Página de diagramas de un escaneo (/corrida/diagramas): cuatro vistas pensadas para entender, no para mirar.

Todo se arma en el servidor: cada vista, parte, dato o paso es un enlace. No hay JavaScript ni estilos en línea,
así la página respeta la misma política de seguridad (CSP) que el resto de la web.
"""
from __future__ import annotations

import html
import json
from pathlib import Path
from urllib.parse import quote, urlencode

from . import vistas

e = html.escape
VISTAS = [("partes", "1. Partes y servicios", "¿Qué tiene el repo y con quién habla?"),
          ("actualizar", "2. Qué actualizo primero", "Dependencias, como lista de tareas"),
          ("datos", "3. Cómo viajan los datos", "Recorrido y nivel de protección"),
          ("endpoints", "4. Endpoints y sus datos", "Qué entra, qué sale, qué riesgo")]
SIMBOLO = {"ok": ("✓", "s-ok", "verificado"), "mal": ("✗", "s-mal", "hallazgo de protección"), "aviso": ("!", "s-aviso", "revisar evidencia"),
           "nose": ("?", "s-nose", "no verificado")}
NOMBRE_CATEGORIA = {"credencial": "contraseña", "token": "token", "tarjeta": "tarjeta", "secreto": "secreto",
                    "financiero": "dato financiero", "personal": "dato personal", "email": "email", "sin_clasificar": "dato por clasificar"}
CLASE_CATEGORIA = {"credencial": "e-critico", "token": "e-critico", "tarjeta": "e-critico", "secreto": "e-critico",
                   "financiero": "e-alto", "personal": "e-alto", "email": "e-medio", "sin_clasificar": ""}
CLASE_NIVEL = {"Crítico": "e-critico", "Alto": "e-alto", "Medio": "e-medio"}
MAX_HALLAZGOS_PAGINA = 60

ESTILO_DG = """
.vistas{display:flex;gap:8px;flex-wrap:wrap}
.vista{display:flex;flex-direction:column;gap:2px;padding:12px 14px;border-radius:10px;border:1px solid #E3E6EB;background:#fff;color:#1B1F27;text-decoration:none;flex:1 1 200px}
.vista:hover{border-color:#C7D4FB;color:#1B1F27}
.vista.activo{border:2px solid #2F5BEA;background:#EAF0FF}
.vista b{font-size:14px}.vista span{font-size:12px;color:#5B6472}
.leer{display:flex;gap:10px;align-items:flex-start;background:#EAF0FF;border:1px solid #C7D4FB;border-radius:10px;padding:12px 14px;font-size:13px}
.leer svg{flex-shrink:0;color:#2F5BEA;margin-top:1px}
.lienzo{background:#fff;border:1px solid #E3E6EB;border-radius:12px;padding:12px;overflow-x:auto}
.lienzo svg{display:block;min-width:860px;width:100%;height:auto;font-family:Inter,system-ui,sans-serif}
.lienzo a:hover rect.parte{stroke:#2F5BEA;stroke-width:2.5}
.lienzo rect.sel{stroke:#2F5BEA;stroke-width:3}
.leyenda{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:#5B6472;align-items:center}
.cuadro{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:5px;vertical-align:-1px;border:1px solid}
.cu-P1{background:#FEE4E2;border-color:#B42318}.cu-P2{background:#FFEAD5;border-color:#B93815}.cu-P3{background:#FEF0C7;border-color:#B54708}.cu-ok{background:#F6F7F9;border-color:#98A2B3}
.hz{border:1px solid #E3E6EB;border-radius:10px;background:#fff;margin-top:8px}
.hz>summary{list-style:none;display:grid;grid-template-columns:auto 1fr auto;gap:12px;align-items:center;padding:12px 14px;font-weight:400}
.hz>summary::-webkit-details-marker{display:none}
.hz[open]>summary{border-bottom:1px solid #E3E6EB}
.hz-titulo{font-weight:600;overflow-wrap:anywhere}
.hz-cuerpo{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px;padding:14px}
.dato-hz{font-size:13px;margin:0 0 10px;overflow-wrap:anywhere}.dato-hz b{display:block;font-size:12px;color:#5B6472;font-weight:500;margin-bottom:2px}
.codigo{margin:6px 0 0;background:#0F172A;color:#CBD5E1;border-radius:8px;padding:10px 0;font-size:12px;line-height:1.6;overflow-x:auto;white-space:pre}
.codigo span{display:block;padding:0 12px}.codigo .ln{display:inline;padding:0;color:#64748B}
.codigo .marcada{background:#7F1D1D;color:#FECACA}
.accion{display:grid;grid-template-columns:28px 1fr auto;gap:12px;align-items:center;padding:14px 0;border-top:1px solid #E3E6EB}
.accion:first-of-type{border-top:0}
.orden{width:28px;height:28px;border-radius:50%;background:#1B1F27;color:#fff;display:flex;align-items:center;justify-content:center;font-weight:600;font-size:13px}
.version{font-family:ui-monospace,Menlo,monospace;font-size:13px}
.version del{color:#B42318}.version ins{color:#067647;text-decoration:none;font-weight:600}
.ruta-dep{font-size:12px;color:#5B6472;margin-top:4px}
.ruta-dep code{font-size:12px;background:#F2F4F7;padding:1px 5px;border-radius:4px}
.accion details{grid-column:2 / 4}.accion summary{font-size:12px;color:#2F5BEA;font-weight:400}
.cves{font-size:12px;color:#5B6472;margin:6px 0 0;padding-left:18px}
.centro{text-align:center}
.sello{display:inline-flex;width:24px;height:24px;border-radius:50%;align-items:center;justify-content:center;font-weight:700;font-size:13px;flex-shrink:0}
.s-ok{background:#DCFAE6;color:#067647}.s-mal{background:#FEE4E2;color:#B42318}.s-aviso{background:#FEF0C7;color:#93370D}.s-nose{background:#EEF1F5;color:#475467}.s-na{color:#98A2B3}
.fila-dato td a{color:#1B1F27;text-decoration:none;display:block}
.fila-dato:hover td{background:#F6F7F9}.fila-dato.sel td{background:#EAF0FF}
.barrita{margin-top:4px;width:80px;height:6px;border-radius:3px;background:#EEF1F5;overflow:hidden}.barrita span{display:block;height:6px;background:#067647}
.req{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}
.req .r{display:inline-flex;gap:6px;align-items:center;padding:4px 10px 4px 4px;border:1px solid #E3E6EB;border-radius:999px;font-size:13px;background:#fff}
.camino{display:flex;align-items:stretch;overflow-x:auto;padding-bottom:4px}
.etapa{flex:1 1 230px;min-width:220px;display:flex;flex-direction:column;gap:10px}
.etapa-nombre{font-size:12px;font-weight:600;color:#5B6472;text-transform:uppercase;letter-spacing:.04em}
.paso-flecha{flex:0 0 36px;display:flex;align-items:center;justify-content:center;color:#98A2B3;font-size:22px;padding-top:24px}
.nodo{display:flex;flex-direction:column;gap:4px;padding:10px 12px;border-radius:10px;border:1px solid #E3E6EB;background:#fff;color:#1B1F27;text-decoration:none}
.nodo:hover{background:#F6F7F9;color:#1B1F27}
.nodo.n-mal{border-color:#FDA29B;background:#FFFBFA}.nodo.n-ok{border-color:#75E0A7}.nodo.n-aviso{border-color:#FEC84B}.nodo.n-nose{border-style:dashed}
.nodo.sel{outline:2px solid #2F5BEA;outline-offset:1px}
.nodo-t{font-weight:600;overflow-wrap:anywhere}
.nodo-c{display:flex;gap:6px;align-items:center;font-size:13px}
.nodo-c .sello{width:20px;height:20px;font-size:11px}
.grupo-ctrl{display:flex;flex-direction:column;gap:8px}
.ep{border:1px solid #E3E6EB;border-radius:10px;background:#fff}
.ep>summary{list-style:none;display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:12px 14px;font-weight:400}
.ep>summary::-webkit-details-marker{display:none}
.ep[open]>summary{border-bottom:1px solid #E3E6EB}
.ep-ruta{font-family:ui-monospace,Menlo,monospace;font-size:14px;font-weight:600;overflow-wrap:anywhere}
.ep-resumen{margin-left:auto;display:flex;gap:6px;flex-wrap:wrap}
.ficha{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px;padding:14px}
.bloque{border:1px solid #E3E6EB;border-radius:8px;padding:12px;min-width:0}
.bloque h4{margin:0 0 8px;font-size:13px;font-weight:600;display:flex;align-items:center;gap:6px}
.bloque .campo{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:3px 0;font-size:13px}
.bloque .campo code{font-weight:600}
.tipo{color:#5B6472;font-size:12px}
.desconocido{color:#6B7280;font-style:italic;font-size:13px}
.origen-ep{font-size:12px;color:#5B6472;padding:0 14px 12px}
.ficha .hz{margin-top:6px}
.ficha .hz>summary{padding:8px 10px;gap:8px}
.secciones a.activo{background:#EAF0FF;color:#2F5BEA;font-weight:600}
"""


def _web():
    from . import web
    return web


def enlace(rel: str, **params) -> str:
    datos = {"i": rel, **{k: v for k, v in params.items() if v not in (None, "")}}
    return "/corrida/diagramas?" + urlencode(datos)


def sello(estado: str) -> str:
    simbolo, clase, texto = SIMBOLO.get(estado, ("—", "s-na", "no aplica"))
    return f'<span class="sello {clase}" title="{texto}" aria-label="{texto}">{simbolo}</span>'


def etq_p(p: str) -> str:
    return f'<span class="etiqueta e-{e(p or "P4")}">{e(p or "—")}</span>'


def etq_cat(cat: str | None, prefijo: str = "") -> str:
    if not cat:
        return ""
    return f'<span class="etiqueta {CLASE_CATEGORIA.get(cat, "")}">{e(prefijo + NOMBRE_CATEGORIA.get(cat, cat))}</span>'


def codigo(frag: dict | None, todo: bool = False) -> str:
    """El fragmento se vuelve a tapar al mostrarlo: los guardados por escaneos anteriores a 1.5.0 tapaban menos."""
    from .estructura import tapar_fragmento
    frag = tapar_fragmento(frag, todo)
    if not frag:
        return ""
    lineas = []
    for numero, texto in frag.get("lineas", []):
        clase = ' class="marcada"' if numero == frag.get("marcada") else ""
        lineas.append(f'<span{clase}><span class="ln">{numero:>5} </span>{e(texto)}</span>')
    return f'<pre class="codigo">{"".join(lineas)}</pre>'


def hallazgo(h: dict, abierto: bool = False) -> str:
    donde = f'{h["archivo"]}{":" + str(h["linea"]) if h.get("linea") else ""}' if h.get("archivo") else (h.get("paquete") or "")
    referencia = h.get("cve") or h.get("regla") or ""
    sca = ""
    if h.get("tipo") == "sca" and h.get("paquete"):
        sca = (f'<p class="dato-hz"><b>Paquete</b><span class="mono">{e(h["paquete"])} {e(h.get("version") or "")}</span>'
               + (f' → <span class="mono">{e(h["version_corregida"])}</span>' if h.get("version_corregida") else "") + '</p>')
    from .estructura import es_secreto
    fragmento = codigo(h.get("fragmento"), es_secreto(h.get("tipo") or "", h.get("regla") or "")) or (
        '<p class="nota">Sin fragmento de código: es una dependencia, o el escaneo es anterior a 1.3.0.</p>')
    return (f'<details class="hz"{" open" if abierto else ""}><summary>{etq_p(h.get("p", ""))}'
            f'<span><span class="hz-titulo">{e((h.get("titulo") or referencia)[:160])}</span>'
            f'<span class="sub mono">{e(donde)}</span></span><span class="etiqueta">{e(h.get("herramienta") or "")}</span></summary>'
            f'<div class="hz-cuerpo"><div>'
            + (f'<p class="dato-hz"><b>Qué es</b>{e(h["que"])}</p>' if h.get("que") else "")
            + (f'<p class="dato-hz"><b>Cómo arreglarlo</b>{e(h["arreglo"])}</p>' if h.get("arreglo") else "")
            + sca
            + f'<p class="dato-hz"><b>Qué dice la herramienta</b>{e(h.get("titulo") or "")}</p>'
            + f'<p class="dato-hz"><b>Regla</b><span class="mono">{e(referencia)}</span></p></div>'
            f'<div><p class="dato-hz"><b>Dónde está</b><span class="mono">{e(donde)}</span></p>{fragmento}</div></div></details>')


# ------------------------------------------------------------------------------------------------- modelo

_cache: dict[str, tuple[float, dict]] = {}


def cargar_modelo(carpeta: Path) -> dict:
    """analisis.json del escaneo; si no está (escaneos anteriores a 1.3.0), se arma en memoria."""
    archivo = carpeta / "analisis.json"
    base = archivo if archivo.is_file() else carpeta / "hallazgos.json"
    marca = base.stat().st_mtime
    guardado = _cache.get(str(carpeta))
    if guardado and guardado[0] == marca:
        return guardado[1]
    from .estructura import retapar_modelo
    from .procesamiento import _cargar_opcional, leer_hallazgos
    hallazgos = leer_hallazgos(carpeta / "hallazgos.json") if (carpeta / "hallazgos.json").is_file() else []
    fragmentos = _cargar_opcional(carpeta / "extra" / "fragmentos.json") or {}
    if archivo.is_file():
        modelo = json.loads(archivo.read_text(encoding="utf-8"))
    else:
        modelo = {}
    # El modelo v1 daba por protegidos controles sin hallar exposiciones. No se reutiliza.
    if not isinstance(modelo, dict) or modelo.get("version") != 2:
        from .analisis import construir
        from .carriles import SALIDAS
        from .endpoints import endpoint_desde_dict
        crudos = _cargar_opcional(carpeta / "extra" / "endpoints.json") or []
        modelo = construir(leer_hallazgos(carpeta / "hallazgos.json"),
                           [endpoint_desde_dict(x) for x in crudos if isinstance(x, dict)],
                           _cargar_opcional(carpeta / "extra" / "estructura.json"),
                           _cargar_opcional(carpeta / SALIDAS["bearer-dataflow"]),
                           _cargar_opcional(carpeta / SALIDAS["cdxgen-sbom"]),
                           _cargar_opcional(carpeta / "extra" / "fragmentos.json"))
    modelo = retapar_modelo(modelo, hallazgos, fragmentos if isinstance(fragmentos, dict) else {})
    _cache[str(carpeta)] = (marca, modelo)
    return modelo


# ------------------------------------------------------------------------------------------------- vista 1


def _relevante(p: dict) -> bool:
    return bool(p["total"] or p["endpoints"] or any(s["en_codigo"] for s in p["servicios"]))


def svg_partes(rel: str, partes: list[dict], seleccion: str, repo: str, destino=None) -> str:
    """destino(parte) → enlace de cada caja; por defecto, la misma página de la web con esa parte elegida."""
    destino = destino or (lambda p: enlace(rel, v="partes", parte=p["id"]) + "#hallazgos-parte")
    visibles = [p for p in partes if _relevante(p)][:10]
    servicios = []
    for p in visibles:
        for s in p["servicios"]:
            if s["en_codigo"] and s["nombre"] not in servicios:
                servicios.append(s["nombre"])
    servicios = servicios[:8]
    alto_caja, sep = 74, 18
    alto = max(len(visibles) * (alto_caja + sep), len(servicios) * 64, 200) + 50
    piezas = [f'<svg viewBox="0 0 980 {alto}" role="img" aria-label="Partes del repo {e(repo)} y servicios con los que hablan">',
              '<defs><marker id="pf" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
              '<path d="M0 0L10 5L0 10z" fill="#98A2B3"/></marker>'
              '<marker id="pr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
              '<path d="M0 0L10 5L0 10z" fill="#B42318"/></marker></defs>',
              '<text x="20" y="24" font-size="12" fill="#5B6472" font-weight="600">QUIÉN USA</text>',
              '<text x="290" y="24" font-size="12" fill="#5B6472" font-weight="600">PARTES DEL REPO</text>',
              '<text x="730" y="24" font-size="12" fill="#5B6472" font-weight="600">SERVICIOS EXTERNOS</text>']
    colores = {"P0": ("#FEE4E2", "#B42318"), "P1": ("#FEE4E2", "#B42318"), "P2": ("#FFEAD5", "#B93815"),
               "P3": ("#FEF0C7", "#B54708"), "P4": ("#F6F7F9", "#98A2B3"), "": ("#F6F7F9", "#98A2B3")}
    pos = {}
    for i, p in enumerate(visibles):
        y = 40 + i * (alto_caja + sep)
        pos[p["id"]] = y
        fondo, borde = colores.get(p["peor"], colores[""])
        punteado = ' stroke-dasharray="5 4"' if not p["produccion"] else ""
        sel = " sel" if p["id"] == seleccion else ""
        detalle = f'{p["lenguaje"]} · {p["carpeta"] or "raíz del repo"}' if not p["carpeta"].startswith("*") else p["lenguaje"]
        resumen = (f'{p["total"]} hallazgos · peor {p["peor"]} ›' if p["total"] else "sin hallazgos")
        extra = f' · {p["endpoints"]} endpoints' if p["endpoints"] else ""
        piezas.append(
            f'<a href="{e(destino(p))}">'
            f'<rect class="parte{sel}" x="290" y="{y}" width="300" height="{alto_caja}" rx="10" fill="{fondo}" stroke="{borde}"{punteado}/>'
            f'<text x="306" y="{y + 24}" font-size="14" font-weight="600" fill="#1B1F27">{e(p["nombre"][:36])}</text>'
            f'<text x="306" y="{y + 43}" font-size="11" fill="#5B6472">{e(detalle[:48])}{e(extra)}</text>'
            f'<text x="306" y="{y + 62}" font-size="11" fill="{borde if p["total"] else "#5B6472"}" text-decoration="underline">'
            f'{e(resumen)}{" · no va a producción" if not p["produccion"] else ""}</text></a>')
    entrada = next((p for p in visibles if p["tipo"] == "frontend"), None) or next(
        (p for p in visibles if p["endpoints"] and p["tipo"] == "app"), None)
    if entrada:
        y = pos[entrada["id"]] + alto_caja / 2
        piezas.append(f'<rect x="20" y="{y - 28}" width="150" height="56" rx="10" fill="#F6F7F9" stroke="#98A2B3"/>'
                      f'<text x="95" y="{y - 4}" text-anchor="middle" font-size="13" font-weight="600" fill="#1B1F27">Usuario</text>'
                      f'<text x="95" y="{y + 14}" text-anchor="middle" font-size="11" fill="#5B6472">navegador o cliente</text>'
                      f'<path d="M170 {y} L288 {y}" stroke="#98A2B3" stroke-width="1.5" marker-end="url(#pf)"/>')
    for j, nombre in enumerate(servicios):
        y = 40 + j * 64
        piezas.append(f'<rect x="730" y="{y}" width="230" height="46" rx="10" fill="#fff" stroke="#98A2B3"/>'
                      f'<text x="746" y="{y + 28}" font-size="13" font-weight="600" fill="#1B1F27">{e(nombre[:28])}</text>')
        for p in visibles:
            s = next((s for s in p["servicios"] if s["nombre"] == nombre and s["en_codigo"]), None)
            if not s:
                continue
            y1, y2 = pos[p["id"]] + alto_caja / 2, y + 23
            sensible = any(d in ("credencial", "token", "tarjeta", "secreto") for d in s["datos"])
            color, marca = ("#B42318", "pr") if sensible else ("#98A2B3", "pf")
            etiqueta_datos = ", ".join(NOMBRE_CATEGORIA.get(d, d) for d in s["datos"]) or "sin datos sensibles detectados"
            piezas.append(f'<path d="M590 {y1} C660 {y1} 660 {y2} 728 {y2}" fill="none" stroke="{color}" stroke-width="1.5" '
                          f'marker-end="url(#{marca})"/><text x="600" y="{(y1 + y2) / 2 - 6}" font-size="10" fill="{color}">'
                          f'{e(etiqueta_datos[:30])}</text>')
    if not servicios:
        piezas.append('<text x="730" y="60" font-size="12" fill="#5B6472">No se detectó uso directo</text>'
                      '<text x="730" y="78" font-size="12" fill="#5B6472">de servicios externos.</text>')
    piezas.append("</svg>")
    return "".join(piezas)


def vista_partes(rel: str, modelo: dict, repo: str, parte: str, fp: str, todos: bool) -> str:
    w = vistas
    m = modelo["partes"]
    partes = m["partes"]
    ocultas = [p for p in partes if not _relevante(p)]
    leer = ('<div class="leer">' + w.icono("escudo") + '<div><b>Cómo leerlo.</b> En el medio están las partes del repo; a la '
            'derecha, los servicios externos que el código usa. Cada flecha dice <b>qué datos</b> viajan (rojo: datos delicados). '
            'Las partes con borde punteado no llegan a producción. <b>Tocá una parte</b> para ver sus hallazgos.</div></div>')
    leyenda = ('<div class="leyenda"><span><span class="cuadro cu-P1"></span>tiene P0 o P1</span><span><span class="cuadro cu-P2">'
               '</span>peor P2</span><span><span class="cuadro cu-P3"></span>peor P3</span><span><span class="cuadro cu-ok">'
               '</span>sin hallazgos graves</span></div>')
    nota_ocultas = (f'<p class="nota">Y {len(ocultas)} parte(s) sin hallazgos ni servicios: '
                    f'{e(", ".join(p["nombre"] for p in ocultas[:8]))}.</p>') if ocultas else ""
    urgentes = "".join(f"<li>{e(u)}</li>" for u in m["urgentes"])
    libs = sorted({s["nombre"] for s in m["servicios"] if not s["en_codigo"]})
    tarjetas = ('<div class="grilla">'
                + (f'<div class="tarjeta compacta"><div class="metrica-etiqueta">Lo más urgente fuera de dependencias</div>'
                   f'<ul class="cves">{urgentes}</ul></div>' if urgentes else "")
                + (f'<div class="tarjeta compacta"><div class="metrica-etiqueta">Librerías de servicios incluidas (sin uso directo visto)</div>'
                   f'<p class="nota">{e(", ".join(libs))}</p></div>' if libs else "") + '</div>')
    detalle = ""
    elegida = next((p for p in partes if p["id"] == parte), None)
    if elegida:
        hs = elegida["hallazgos"]
        if fp:
            hs = [h for h in hs if h["p"] == fp]
        conteo = elegida["conteo"]
        filtros = (f'<a class="filtro{" activo" if not fp else ""}" href="{e(enlace(rel, v="partes", parte=parte))}#hallazgos-parte">'
                   f'Todos ({elegida["total"]})</a>'
                   + "".join(f'<a class="filtro{" activo" if fp == p else ""}" href="{e(enlace(rel, v="partes", parte=parte, fp=p))}'
                             f'#hallazgos-parte">{p} ({conteo[p]})</a>' for p in ("P0", "P1", "P2", "P3", "P4") if conteo[p]))
        visibles = hs if todos else hs[:MAX_HALLAZGOS_PAGINA]
        mas = ""
        if len(hs) > len(visibles):
            mas = (f'<p><a class="boton chico" href="{e(enlace(rel, v="partes", parte=parte, fp=fp, todos="1"))}#hallazgos-parte">'
                   f'Ver los {len(hs)}</a></p>')
        if elegida.get("hallazgos_ocultos"):
            mas += f'<p class="nota">Hay {elegida["hallazgos_ocultos"]} más de baja prioridad; están en el informe completo.</p>'
        detalle = (f'<div class="tarjeta" id="hallazgos-parte"><div class="titulo-tarjeta"><div><h2>Hallazgos de {e(elegida["nombre"])}</h2>'
                   f'<span class="nota">{e(elegida["carpeta"] or "raíz del repo")}</span></div>'
                   f'<a class="boton chico" href="{e(enlace(rel, v="partes"))}">Cerrar</a></div>'
                   f'<div class="filtros">{filtros}</div>'
                   + ("".join(hallazgo(h, abierto=(i == 0)) for i, h in enumerate(visibles)) or '<p class="vacio">Sin hallazgos.</p>')
                   + mas + '</div>')
    return (leer + f'<div class="lienzo">{svg_partes(rel, partes, parte, repo)}</div>' + leyenda + nota_ocultas + detalle + tarjetas)


# ------------------------------------------------------------------------------------------------- vista 2


SIN_ARCHIVO = {"Node.js", "Java", "Python", "Go", "Ruby", "PHP", "Rust", ".NET", "npm", "Maven", "PyPI"}


def _como_llega(a: dict) -> str:
    archivo = next((x for x in a["archivos"] if x not in SIN_ARCHIVO), "")
    if a["paquete"] == "stdlib":
        return f'Cómo llega: versión de Go con la que se compiló <code>{e(archivo)}</code>'
    if a["directa"]:
        return f'Cómo llega: <b>directa</b>{" en <code>" + e(archivo) + "</code>" if archivo else ""}'
    if len(a["camino"]) > 1:
        return "Cómo llega: " + " → ".join(f"<code>{e(x)}</code>" for x in a["camino"][-4:])
    return f'Cómo llega: aparece en <code>{e(archivo)}</code>' if archivo else "Cómo llega: no se pudo determinar"


def _accion(n: int, a: dict) -> str:
    etiquetas = "".join(f'<span class="etiqueta e-{p}">{a["conteo"][p]} {p}</span>' for p in ("P0", "P1", "P2", "P3", "P4") if a["conteo"][p])
    destino = (f'<del>{e(a["version"])}</del> → <ins>{e(a["corregida"])}</ins>' if a["corregida"]
               else f'{e(a["version"])} · <span class="st-falla">todavía sin versión que lo corrija</span>')
    lista = "".join(f'<li>{e(h["p"])} · <span class="mono">{e(h["id"])}</span> — {e(h["titulo"][:140])}</li>' for h in a["hallazgos"])
    return (f'<div class="accion"><div class="orden">{n}</div><div><div><b>{e(a["paquete"])}</b> &nbsp;<span class="version">{destino}</span></div>'
            f'<div class="ruta-dep">{_como_llega(a)} · corrige <b>{a["total"]}</b> vulnerabilidad{"es" if a["total"] != 1 else ""}</div></div>'
            f'<div class="chips">{etiquetas}</div><details><summary>Ver cuáles</summary><ul class="cves">{lista}</ul></details></div>')


def vista_actualizar(modelo: dict) -> str:
    w = vistas
    a = modelo["actualizar"]
    if not a["produccion"] and not a["desarrollo"]:
        return '<div class="tarjeta"><p class="vacio">No hay dependencias con vulnerabilidades conocidas.</p></div>'
    leer = ('<div class="leer">' + w.icono("escudo") + '<div><b>Cómo leerlo.</b> Cada fila es <b>una tarea</b>: subir ese paquete '
            'a esa versión. Están ordenadas por cuánto riesgo sacan de una vez. "Cómo llega" dice si lo agregó el proyecto '
            '(<i>directa</i>) o lo trae otro paquete.</div></div>')
    metricas = ('<div class="grilla angosta">'
                + w.metrica("Con las 3 primeras", f'−{a["p1_top3"]} P1', f'de {a["p1_total"]} P0/P1 de dependencias')
                + w.metrica("En producción", str(a["total_produccion"]), "vulnerabilidades")
                + w.metrica("Solo desarrollo y pruebas", str(a["total_desarrollo"]), "no llegan al usuario") + '</div>')
    prod = "".join(_accion(i, x) for i, x in enumerate(a["produccion"], 1))
    dev = "".join(_accion(i, x) for i, x in enumerate(a["desarrollo"], len(a["produccion"]) + 1))
    resto = f'<p class="nota">Y {a["resto"]} paquetes más con menos impacto: están en el informe completo.</p>' if a["resto"] else ""
    sin_camino = '<p class="nota">No hay SBOM en este escaneo: no se puede mostrar cómo llega cada paquete.</p>' if a["sin_camino"] else ""
    return (leer + metricas
            + (f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>Producción</h2><span class="nota">lo que corre para el usuario</span></div>{prod}</div>' if prod else "")
            + (f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>Solo desarrollo y pruebas</h2><span class="nota">menos urgente</span></div>{dev}</div>' if dev else "")
            + resto + sin_camino)


# ------------------------------------------------------------------------------------------------- vista 3


def vista_datos(rel: str, modelo: dict, dato: str, paso: str, todos: bool = False) -> str:
    w = vistas
    d = modelo["datos"]
    filas_modelo = d["filas"]
    identificadas = [f for f in filas_modelo if f.get("detectada", True)]
    filas_visibles = filas_modelo if todos else identificadas
    if not filas_modelo:
        return '<div class="tarjeta"><p class="vacio">Sin categorías de datos configuradas.</p></div>'
    controles = d["controles"]
    identificados_url = e(enlace(rel, v="datos"))
    todos_url = e(enlace(rel, v="datos", todos="1"))
    selector = ('<div class="leyenda"><span>Vista:</span>'
                f'<a href="{identificados_url}" aria-current="{"false" if todos else "page"}">Solo identificados ({len(identificadas)})</a>'
                f'<a href="{todos_url}" aria-current="{"page" if todos else "false"}">Todas las categorías ({len(filas_modelo)})</a></div>')
    if not filas_visibles:
        return ('<div class="tarjeta"><p>Este escaneo no identificó categorías con la cobertura disponible. '
                'Eso no prueba que no existan datos sensibles.</p>' + selector + '</div>')
    elegida = next((f for f in filas_visibles if f["id"] == dato), None) or min(
        filas_visibles, key=lambda f: (f["cumple"] / max(f["total"], 1),
                                    -{"Crítico": 3, "Alto": 2, "Medio": 1}.get(f["nivel"], 0)))
    leyenda = "".join(f'<span>{sello(k)} {SIMBOLO[k][2]}</span>' for k in SIMBOLO)
    filas = []
    for f in filas_visibles:
        url = e(enlace(rel, v="datos", dato=f["id"], todos="1" if todos else "")) + "#recorrido"
        celdas = "".join(f'<td class="centro"><a href="{url}">{sello(f["estados"][c]) if c in f["estados"] else sello("na")}</a></td>'
                         for c, _ in controles)
        ancho = round(f["cumple"] / max(f["total"], 1) * 20) * 5
        fuentes = ", ".join(f.get("fuentes") or [])
        deteccion = "Identificado" if f.get("detectada", True) else "Sin evidencia de presencia"
        sub = deteccion + (f" · {fuentes}" if fuentes else "")
        verificados = f'{f["cumple"]} de {f["total"]} verificados' if f["total"] else "Por clasificar"
        filas.append(f'<tr class="fila-dato{" sel" if f is elegida else ""}"><td><a href="{url}"><b>{e(f["nombre"])}</b>'
                     f'<span class="sub">{e(f["ejemplo"])}</span><span class="sub">{e(sub)}</span></a></td>'
                     f'<td><a href="{url}"><span class="etiqueta {CLASE_NIVEL.get(f["nivel"], "")}">{e(f["nivel"])}</span></a></td>{celdas}'
                     f'<td><a href="{url}"><b>{verificados}</b><div class="barrita"><span class="w-{ancho}"></span></div></a></td></tr>')
    matriz = (f'<div class="tarjeta"><div class="titulo-tarjeta"><h2>Nivel de protección por dato</h2><div class="leyenda">{leyenda}</div></div>'
              '<div class="tabla"><table><thead><tr><th>Dato</th><th>Qué tan delicado</th>'
              + selector
              + "".join(f'<th class="centro">{e(n)}</th>' for _, n in controles) + '<th>Verificados</th></tr></thead><tbody>'
              + "".join(filas) + '</tbody></table></div></div>')

    requisitos = "".join(f'<span class="r" title="{e(r["nota"])}">{sello(r["estado"])}{e(r["texto"])}</span>' for r in elegida["requisitos"])
    columnas, seleccion = [], None
    for i, (etapa, nodos) in enumerate(elegida["recorrido"]):
        tarjetas = []
        for j, n in enumerate(nodos):
            clave = f"{i}-{j}"
            if clave == paso:
                seleccion = n
            etiqueta_p = f' <span class="etiqueta e-{e(n["p"])}">{e(n["p"])}</span>' if n.get("p") else ""
            tarjetas.append(f'<a class="nodo n-{n["e"]}{" sel" if clave == paso else ""}" '
                            f'href="{e(enlace(rel, v="datos", dato=elegida["id"], paso=clave))}#detalle-paso">'
                            f'<span class="nodo-t">{e(n["n"])}</span>' + (f'<span class="sub mono">{e(n["d"])}</span>' if n["d"] else "")
                            + f'<span class="nodo-c">{sello(n["e"])}{e(n["c"])}{etiqueta_p}</span></a>')
        columnas.append(f'<div class="etapa"><div class="etapa-nombre">{e(etapa)}</div>{"".join(tarjetas)}</div>')
    camino = '<div class="paso-flecha" aria-hidden="true">→</div>'.join(columnas)
    if seleccion:
        detalle = (f'<div class="hz-cuerpo"><div><p class="dato-hz"><b>Control esperado</b>{sello(seleccion["e"])} {e(seleccion["c"])} — '
                   f'{SIMBOLO.get(seleccion["e"], ("", "", ""))[2]}</p>'
                   + (f'<p class="dato-hz"><b>Qué pasa hoy</b>{e(seleccion["x"])}</p>' if seleccion["x"] else "")
                   + (f'<p class="dato-hz"><b>Cómo arreglarlo</b>{e(seleccion["f"])}</p>' if seleccion["f"] else "")
                   + f'</div><div><p class="dato-hz"><b>Dónde está</b><span class="mono">{e(seleccion["d"] or "—")}</span></p>'
                   + (codigo(seleccion.get("frag"), True) or '<p class="nota">Sin fragmento de código para este paso.</p>') + '</div></div>')
    else:
        detalle = '<p class="nota">Tocá un paso del recorrido para ver la evidencia y cómo arreglarlo.</p>'
    sin_estructura = ("" if d.get("hay_estructura") else
                      '<p class="aviso">Este escaneo es anterior a 1.3.0: no tiene los datos de cada endpoint ni los controles '
                      'leídos del código. Volvé a escanear el repo para ver el recorrido completo.</p>')
    recorrido = (f'<div class="tarjeta" id="recorrido"><div class="titulo-tarjeta"><div><h2>Recorrido: {e(elegida["nombre"])}</h2>'
                 f'<span class="nota">{e(elegida["ejemplo"])} · nivel {e(elegida["nivel"].lower())}</span></div></div>'
                 f'<p class="nota">Protección que necesita (pasá el mouse para ver por qué):</p><div class="req">{requisitos}</div>'
                 f'<div class="camino">{camino}</div><div class="formulario" id="detalle-paso">{detalle}</div></div>')
    leer = ('<div class="leer">' + w.icono("escudo") + '<div><b>Cómo leerlo.</b> Identificado no significa expuesto '
            'y sin hallazgos no significa protegido. El <b>?</b> significa no verificado, '
            'el <b>!</b> evidencia indicativa o revisión necesaria. Seleccioná una categoría para ver su evidencia.</div></div>')
    return leer + sin_estructura + matriz + recorrido


# ------------------------------------------------------------------------------------------------- vista 4


def _campos(lista: list[dict]) -> str:
    return "".join(f'<div class="campo"><code>{e(c["nombre"])}</code><span class="tipo">{e(c.get("tipo") or "")}</span>'
                   f'{etq_cat(c.get("categoria"))}</div>' for c in lista)


def _entra(f: dict) -> str:
    if not f["leido"]:
        return '<span class="desconocido">no se pudo leer</span>'
    partes = []
    for clave, nombre in (("ruta", "ruta"), ("consulta", "consulta"), ("encabezados", "encabezados")):
        if f["entra"][clave]:
            partes.append(f'<div class="nota">{nombre}</div>{_campos(f["entra"][clave])}')
    cuerpo = f["entra"]["cuerpo"]
    if cuerpo:
        partes.append(f'<div class="nota">cuerpo · <code>{e(cuerpo.get("tipo") or "")}</code></div>'
                      + (_campos(cuerpo["campos"]) if cuerpo["campos"] else
                         ('<span class="desconocido">no se pudo determinar (se recibe un objeto genérico)</span>' if not cuerpo.get("conocido") else "")))
    return "".join(partes) or '<span class="desconocido">nada</span>'


def _sale(f: dict) -> str:
    s = f["sale"]
    if not f["leido"] or not s:
        return '<span class="desconocido">no se pudo leer</span>'
    if s.get("vacio"):
        return '<span class="desconocido">nada (sin cuerpo)</span>'
    if s.get("pagina"):
        return '<div class="campo">Página HTML</div><span class="nota">La respuesta es una página, no datos sueltos.</span>'
    if s["campos"]:
        return f'<div class="nota"><code>{e(s.get("tipo") or "")}</code></div>{_campos(s["campos"])}'
    if s.get("conocido"):
        return f'<div class="campo"><code>{e(s.get("tipo") or "")}</code></div>'
    return '<span class="desconocido">no se pudo determinar</span>' + (f' <span class="nota">(<code>{e(s["tipo"])}</code>)</span>' if s.get("tipo") else "")


def vista_endpoints(rel: str, modelo: dict, filtro: str, con_filtros: bool = True) -> str:
    w = vistas
    m = modelo["endpoints"]
    r = m["resumen"]
    if not r["total"]:
        return '<div class="tarjeta"><p class="vacio">No se encontraron endpoints en el código.</p></div>'
    leer = ('<div class="leer">' + w.icono("escudo") + '<div><b>Cómo leerlo.</b> Agrupados por controlador. Abrí un endpoint para '
            'ver su ficha: <b>qué datos entran</b>, <b>qué datos salen</b>, si algo <b>va a un tercero</b> y <b>qué riesgos</b> '
            'hay. Lo que no se puede saber leyendo el código dice "no se pudo determinar".</div></div>')
    metricas = ('<div class="grilla angosta">'
                + w.metrica("Endpoints", str(r["total"]), f'{r["documentados"]} documentados · {r["total"] - r["documentados"]} sin documentar')
                + w.metrica("Manejan datos sensibles", str(r["sensibles"]))
                + w.metrica("Con hallazgos", str(r["con_hallazgos"]), f'{r["con_graves"]} con P0/P1') + '</div>')
    opciones = [("", "Todos"), ("sensible", "Con datos sensibles"), ("hallazgo", "Con hallazgos"), ("sindoc", "Sin documentar"),
                ("terceros", "Envían a terceros")]
    filtros = '<div class="filtros">' + "".join(
        f'<a class="filtro{" activo" if filtro == k else ""}" href="{e(enlace(rel, v="endpoints", f=k))}">{t}</a>' for k, t in opciones) + '</div>'
    if not con_filtros:
        filtros = ""

    def pasa(f: dict) -> bool:
        return {"": True, "sensible": bool(f["categorias_entra"] or f["categorias_sale"]), "hallazgo": bool(f["riesgos"]),
                "sindoc": not f["documentado"], "terceros": bool(f["terceros"])}.get(filtro, True)

    grupos = []
    for g in m["grupos"]:
        items = [f for f in g["items"] if pasa(f)]
        if not items:
            continue
        fichas = []
        for f in items:
            resumen = "".join(etq_cat(c, "recibe ") for c in f["categorias_entra"][:2])
            resumen += "".join(etq_cat(c, "devuelve ") for c in f["categorias_sale"][:2])
            if f["terceros"]:
                resumen += '<span class="etiqueta e-alto">envía a terceros</span>'
            if not f["documentado"]:
                resumen += '<span class="etiqueta e-P3">sin documentar</span>'
            if f["riesgos"]:
                resumen += etq_p(f["riesgos"][0]["p"]) + (f'<span class="etiqueta">{len(f["riesgos"])} hallazgos</span>' if len(f["riesgos"]) > 1 else "")
            if not resumen:
                resumen = '<span class="etiqueta e-ok">sin datos sensibles</span>'
            riesgos = "".join(hallazgo(h) for h in f["riesgos"]) or '<span class="nota">Sin hallazgos en este método.</span>'
            terceros = "".join(f'<div class="campo"><b>{e(t)}</b></div>' for t in f["terceros"]) or '<span class="desconocido">nada visto</span>'
            origen = {"OpenAPI": "Sacado de la especificación OpenAPI del repo."}.get(
                f["origen"], f'Leído del código ({e(f["origen"])})' + (" y figura en la especificación." if f["documentado"] else
                                                                     ". No figura en ninguna especificación OpenAPI del repo."))
            metodo = e(f["metodo"])
            fichas.append(f'<details class="ep"><summary><span class="metodo m-{metodo}">{metodo}</span>'
                          f'<span class="ep-ruta">{e(f["ruta"])}</span><span class="ep-resumen">{resumen}</span></summary>'
                          f'<div class="ficha"><div class="bloque"><h4>{w.icono("bajar")} Entra</h4>{_entra(f)}</div>'
                          f'<div class="bloque"><h4>{w.icono("abrir")} Sale</h4>{_sale(f)}</div>'
                          f'<div class="bloque"><h4>{w.icono("rayo")} Va a terceros</h4>{terceros}</div>'
                          f'<div class="bloque"><h4>{w.icono("escudo")} Riesgos</h4>{riesgos}</div></div>'
                          f'<div class="origen-ep">{origen} <span class="mono">{e(f["archivo"])}{":" + str(f["linea"]) if f["linea"] else ""}</span></div></details>')
        grupos.append(f'<div class="grupo-ctrl"><div class="titulo-tarjeta"><h3>{e(g["controlador"])} '
                      f'<span class="nota">· {len(items)} endpoint{"s" if len(items) != 1 else ""}</span></h3>'
                      f'<span class="nota mono">{e(g["archivo"])}</span></div>{"".join(fichas)}</div>')
    pie = '<p class="nota">Estos campos también van al contrato OpenAPI que usa ARGUS para las pruebas DAST.</p>'
    return leer + metricas + filtros + ("".join(grupos) or '<p class="vacio">Ningún endpoint cumple el filtro.</p>') + pie


# ------------------------------------------------------------------------------------------------- página


def pagina_diagramas(relativo: str, consulta: dict) -> str:
    w = _web()
    resumen = w.resumen_informe(relativo)
    if resumen is None:
        raise w.prog.ErrorProgramacion("Ese escaneo no existe o todavía no terminó")
    modelo = cargar_modelo(resumen["carpeta"])
    repo = resumen["meta"].get("repo") or relativo
    vista = consulta.get("v", "partes")
    if vista not in {k for k, *_ in VISTAS}:
        vista = "partes"
    pestanas = '<div class="vistas">' + "".join(
        f'<a class="vista{" activo" if k == vista else ""}" href="{e(enlace(relativo, v=k))}"><b>{t}</b><span>{s}</span></a>'
        for k, t, s in VISTAS) + '</div>'
    if vista == "partes":
        contenido = vista_partes(relativo, modelo, repo, consulta.get("parte", ""), consulta.get("fp", ""), bool(consulta.get("todos")))
    elif vista == "actualizar":
        contenido = vista_actualizar(modelo)
    elif vista == "datos":
        contenido = vista_datos(relativo, modelo, consulta.get("dato", ""), consulta.get("paso", ""), bool(consulta.get("todos")))
    else:
        contenido = vista_endpoints(relativo, modelo, consulta.get("f", ""))
    rel = quote(relativo)
    secciones = ('<nav class="secciones" aria-label="En este escaneo">'
                 f'<a href="/corrida?i={rel}">Resumen</a><a class="activo" href="{e(enlace(relativo))}">Diagramas</a>'
                 f'<a href="/corrida/datos?i={rel}">Datos sensibles</a><a href="/corrida/cripto?i={rel}">Criptografía</a>'
                 f'<a href="/corrida/practicas?i={rel}">Buenas prácticas</a>'
                 f'<a href="/corrida/contrato?i={rel}">Contrato OpenAPI</a></nav>')
    meta = resumen["meta"]
    bajada = " · ".join(x for x in [f'commit <span class="mono">{e(str(meta.get("commit", ""))[:7])}</span>' if meta.get("commit") else "",
                                    f'{len(resumen["hallazgos"])} hallazgos'] if x)
    cuerpo = (w.cabecera(repo, bajada, w.boton("Abrir informe completo", f"/ver/informes/{rel}/informe.html", ico="abrir"),
                         w.migas_corrida(resumen, "Diagramas"))
              + secciones + pestanas + contenido)
    return w.pagina(f"Diagramas · {repo}", cuerpo, "Historial")
