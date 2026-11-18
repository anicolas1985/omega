"""Informe completo de un escaneo: un solo archivo HTML que se abre sin la web y sin conexión.

Tiene todo lo que muestra la web para ese escaneo, con el mismo diseño: resumen, cada hallazgo con su explicación y su
código, los cuatro diagramas, datos sensibles, criptografía, buenas prácticas, contrato OpenAPI, herramientas y fuentes.

Se arma solo con los archivos de la carpeta del escaneo, así sirve igual para un escaneo nuevo que para uno viejo
(la web lo vuelve a armar cuando el que hay es de un formato anterior). Lo interactivo de la web (elegir una parte, un
dato o un paso) acá son secciones desplegables y enlaces dentro del mismo archivo. El único script filtra la lista de
hallazgos y abre todo al imprimir; sin él, el informe se lee igual.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from . import __version__, vistas
from . import progreso as prg
from . import web_diagramas as dg
from .analisis import ficha_hallazgo
from .estructura import retapar_fragmentos
from .html_comun import CSP
from .modelo import ETIQUETA_SEVERIDAD, ETIQUETA_TIPO, PRIORIDADES, SEVERIDADES, Hallazgo
from .priorizacion import REGLAS_NIVEL, REGLAS_PRIORIDAD, contar_tipo_por_columna, explicar_nivel, nivel_riesgo
from .vistas import e, etiqueta, etiqueta_riesgo, fila, metrica, tabla

# Sube cuando cambia lo que trae el informe: la web rearma los que tengan un número menor.
FORMATO = 3
MARCA = f'<meta name="omega-informe" content="{FORMATO}">'
LIMITE_HALLAZGOS = 5000
PRIMEROS = 25
NOMBRE_P = {"P0": "explotada", "P1": "urgente", "P2": "alta", "P3": "media", "P4": "baja"}
HERRAMIENTA_DE = {"osv": "osv-scanner", "trivy": "trivy", "grype": "grype", "semgrep": "semgrep", "checkov": "checkov",
                  "bearer": "bearer", "cdxgen": "cdxgen", "scorecard": "scorecard", "zizmor": "zizmor",
                  "guarddog": "guarddog"}

ESTILO_INFORME = """
body{background:#F6F7F9}
.informe{max-width:1240px;margin:0 auto;padding:28px 32px 60px}
.portada{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;flex-wrap:wrap;margin-bottom:6px}
.portada h1{margin:0 0 4px;font-size:24px}
.marca-informe{display:flex;gap:10px;align-items:center;color:#5B6472;font-size:12px;margin-bottom:14px}
.marca-informe .marca-logo{width:26px;height:26px;font-size:15px}
.indice{position:sticky;top:0;z-index:2;background:#F6F7F9;padding:8px 0;margin-bottom:8px}
.seccion{scroll-margin-top:64px;margin-top:34px}
.seccion>h2.titulo-seccion{font-size:20px;margin:0 0 4px}
.seccion>.bajada-seccion{color:#5B6472;margin:0 0 14px}
.sub-seccion{scroll-margin-top:64px;margin-top:22px}
.sub-seccion>h3{font-size:16px;margin:0 0 10px}
.fila-hz[hidden]{display:none}
.contador{color:#5B6472;font-size:12px;margin:6px 0}
.informe .filtros{display:flex;gap:8px;flex-wrap:wrap;margin:4px 0}.informe .filtros select,.informe .filtros input{width:auto;padding:6px 8px;border:1px solid #D0D5DD;border-radius:8px;font:inherit;background:#fff}.informe .filtros input{flex:1 1 260px}
.parte-detalle{border:1px solid #E3E6EB;border-radius:10px;background:#fff;margin-top:8px;scroll-margin-top:64px}
.parte-detalle>summary{padding:12px 14px;font-weight:600;cursor:pointer}
.parte-detalle>div{padding:0 14px 14px}
details.nodo{padding:0}
details.nodo>summary{list-style:none;display:flex;flex-direction:column;gap:4px;padding:10px 12px;cursor:pointer}
details.nodo>summary::-webkit-details-marker{display:none}
details.nodo[open]{outline:2px solid #2F5BEA;outline-offset:1px}
details.nodo .hz-cuerpo{grid-template-columns:1fr;padding:0 12px 12px}
.informe .tarjeta,.informe .grilla{margin-bottom:12px}.informe .grilla .tarjeta{margin-bottom:0}
.pie-informe{margin-top:40px;color:#5B6472;font-size:12px;border-top:1px solid #E3E6EB;padding-top:12px}
@media print{@page{size:A4 landscape;margin:12mm}.informe{padding:0;max-width:none}.indice,.filtros,.contador{display:none}
.seccion{break-before:page}.seccion:first-of-type{break-before:auto}.tarjeta,.hz,.ep,.accion{break-inside:avoid}}
"""

SCRIPT = """
function filtrarHallazgos(){
  const p=document.getElementById('f-prioridad').value, t=document.getElementById('f-tipo').value,
        x=document.getElementById('f-texto').value.trim().toLowerCase();
  let n=0;
  document.querySelectorAll('#lista-hallazgos .fila-hz').forEach(function(f){
    const ve=(!p||f.dataset.p===p)&&(!t||f.dataset.t===t)&&(!x||f.dataset.x.indexOf(x)>=0);
    f.hidden=!ve; if(ve)n++;
  });
  document.getElementById('cuantos').textContent=n+' de '+document.querySelectorAll('#lista-hallazgos .fila-hz').length;
}
['f-prioridad','f-tipo','f-texto'].forEach(function(i){const c=document.getElementById(i);if(c)c.addEventListener('input',filtrarHallazgos);});
function abrirDestino(){const d=location.hash&&document.getElementById(decodeURIComponent(location.hash.slice(1)));if(d&&d.tagName==='DETAILS')d.open=true;}
window.addEventListener('hashchange',abrirDestino);abrirDestino();
window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true;});});
"""


def _leer(ruta: Path, defecto=None):
    try:
        return json.loads(ruta.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return defecto


def es_actual(informe: Path) -> bool:
    """Si el informe guardado ya es del formato de esta versión (si no, la web lo rearma)."""
    try:
        with informe.open("r", encoding="utf-8", errors="replace") as archivo:
            cabeza = archivo.read(4096)
    except OSError:
        return False
    marca = cabeza.find('name="omega-informe" content="')
    if marca < 0:
        return False
    numero = cabeza[marca + len('name="omega-informe" content="'):].split('"', 1)[0]
    return numero.isdigit() and int(numero) >= FORMATO


def _seccion(ident: str, titulo: str, bajada: str, contenido: str) -> str:
    return (f'<section class="seccion" id="{ident}"><h2 class="titulo-seccion">{e(titulo)}</h2>'
            f'<p class="bajada-seccion">{bajada}</p>{contenido}</section>')


def _sub(ident: str, titulo: str, contenido: str) -> str:
    return f'<div class="sub-seccion" id="{ident}"><h3>{e(titulo)}</h3>{contenido}</div>'


# ------------------------------------------------------------------------------------------------- resumen


def _matriz(hallazgos: list[Hallazgo], columna: str, valores: tuple[str, ...], rotulos: dict[str, str] | None = None) -> str:
    matriz = contar_tipo_por_columna(hallazgos, columna, valores)
    filas = []
    for tipo, nombre in ETIQUETA_TIPO.items():
        if tipo in matriz:
            conteo = matriz[tipo]
            filas.append(fila(e(nombre), *(str(conteo[v] or "") for v in valores), f"<b>{sum(conteo.values())}</b>"))
    totales = [sum(matriz[t][v] for t in matriz) for v in valores]
    filas.append(fila("<b>Total</b>", *(f"<b>{t}</b>" for t in totales), f"<b>{sum(totales)}</b>"))
    return tabla(["Tipo", *((rotulos or {}).get(v, v) for v in valores), "Total"], filas, "Sin hallazgos.")


def _resumen(hallazgos: list[Hallazgo], incompleta: bool) -> str:
    conteo = Counter(h.prioridad for h in hallazgos)
    nuevos = sum(h.nuevo for h in hallazgos)
    metricas = ('<div class="grilla angosta">' + "".join(
        metrica(f"{p} · {NOMBRE_P[p]}", str(conteo[p]), "", "st-falla" if p in ("P0", "P1") and conteo[p] else "")
        for p in PRIORIDADES) + '</div>')
    nivel = nivel_riesgo(hallazgos)
    texto = (f'<div class="tarjeta"><p>{etiqueta_riesgo(nivel)} {e(explicar_nivel(hallazgos))}'
             + (" · cobertura <b>incompleta</b>" if incompleta else "") + '</p>'
             f'<p class="nota">{len(hallazgos)} hallazgos únicos, después de unir lo que encontraron las herramientas'
             + (f' · <strong class="st-falla">{nuevos} nuevos</strong> desde el escaneo anterior' if nuevos else "") + '.</p></div>')
    matrices = ('<div class="tarjeta"><h3>Tipo de hallazgo por prioridad</h3>' + _matriz(hallazgos, "prioridad", PRIORIDADES)
                + '</div><div class="tarjeta"><h3>Tipo de hallazgo por criticidad</h3>'
                + _matriz(hallazgos, "severidad", SEVERIDADES, ETIQUETA_SEVERIDAD) + '</div>')
    return metricas + texto + matrices


# ------------------------------------------------------------------------------------------------- hallazgos


def _lista_hallazgos(hallazgos: list[Hallazgo], fichas: list[dict]) -> str:
    tipos = [ETIQUETA_TIPO[t] for t in ETIQUETA_TIPO if any(h.tipo == t for h in hallazgos)]
    filtros = ('<div class="filtros"><select id="f-prioridad" aria-label="Prioridad"><option value="">Todas las prioridades</option>'
               + "".join(f'<option value="{p}">{p} · {NOMBRE_P[p]}</option>' for p in PRIORIDADES) + '</select>'
               '<select id="f-tipo" aria-label="Tipo"><option value="">Todos los tipos</option>'
               + "".join(f'<option value="{e(t)}">{e(t)}</option>' for t in tipos) + '</select>'
               '<input id="f-texto" type="search" placeholder="Buscar archivo, paquete, CVE…" aria-label="Buscar"></div>')
    visibles = list(zip(hallazgos, fichas))[:LIMITE_HALLAZGOS]
    filas = []
    for h, ficha in visibles:
        busqueda = " ".join(x for x in (h.titulo, h.regla, h.cve, h.archivo, h.paquete, h.version, ", ".join(h.herramientas)) if x).lower()
        filas.append(f'<div class="fila-hz" data-p="{e(h.prioridad)}" data-t="{e(ETIQUETA_TIPO[h.tipo])}" data-x="{e(busqueda)}">'
                     f'{dg.hallazgo(ficha)}</div>')
    nota = (f'<p class="nota">Se muestran {LIMITE_HALLAZGOS} de {len(hallazgos)}. El detalle completo está en hallazgos.json.</p>'
            if len(hallazgos) > LIMITE_HALLAZGOS else "")
    return (filtros + f'<p class="contador">Mostrando <span id="cuantos">{len(visibles)} de {len(visibles)}</span>. '
            'Abrí cada hallazgo para ver qué es, cómo arreglarlo y el código.</p>'
            + f'<div id="lista-hallazgos">{"".join(filas) or "<p class=vacio>Sin hallazgos.</p>"}</div>' + nota)


# ------------------------------------------------------------------------------------------------- diagramas


def _partes(modelo: dict, repo: str) -> str:
    m = modelo["partes"]
    partes = m["partes"]
    relevantes = [p for p in partes if dg._relevante(p)]
    ocultas = [p for p in partes if not dg._relevante(p)]
    svg = dg.svg_partes("", partes, "", repo, destino=lambda p: f'#parte-{p["id"]}')
    leer = ('<div class="leer">' + vistas.icono("escudo") + '<div><b>Cómo leerlo.</b> En el medio están las partes del repo; a la '
            'derecha, los servicios externos que el código usa. Cada flecha dice <b>qué datos</b> viajan (rojo: datos delicados). '
            'Las partes con borde punteado no llegan a producción. Hacé clic en una parte para ir a sus hallazgos.</div></div>')
    leyenda = ('<div class="leyenda"><span><span class="cuadro cu-P1"></span>tiene P0 o P1</span><span><span class="cuadro cu-P2">'
               '</span>peor P2</span><span><span class="cuadro cu-P3"></span>peor P3</span><span><span class="cuadro cu-ok">'
               '</span>sin hallazgos graves</span></div>')
    detalles = []
    for p in relevantes:
        etiquetas = "".join(etiqueta(f'{p["conteo"][x]} {x}', f"e-{x}") for x in PRIORIDADES if p["conteo"].get(x))
        cuerpo = "".join(dg.hallazgo(h) for h in p["hallazgos"]) or '<p class="vacio">Sin hallazgos.</p>'
        if p.get("hallazgos_ocultos"):
            cuerpo += (f'<p class="nota">Y {p["hallazgos_ocultos"]} más de baja prioridad: están en '
                       '<a href="#hallazgos">Todos los hallazgos</a>.</p>')
        detalles.append(f'<details class="parte-detalle" id="parte-{e(p["id"])}"><summary>{e(p["nombre"])} '
                        f'<span class="nota">· {e(p["carpeta"] or "raíz del repo")} · {p["total"]} hallazgos</span> {etiquetas}</summary>'
                        f'<div>{cuerpo}</div></details>')
    nota_ocultas = (f'<p class="nota">Y {len(ocultas)} parte(s) sin hallazgos ni servicios: '
                    f'{e(", ".join(p["nombre"] for p in ocultas[:8]))}.</p>') if ocultas else ""
    urgentes = "".join(f"<li>{e(u)}</li>" for u in m.get("urgentes", []))
    libs = sorted({s["nombre"] for s in m.get("servicios", []) if not s["en_codigo"]})
    tarjetas = ('<div class="grilla">'
                + (f'<div class="tarjeta compacta"><div class="metrica-etiqueta">Lo más urgente fuera de dependencias</div>'
                   f'<ul class="cves">{urgentes}</ul></div>' if urgentes else "")
                + (f'<div class="tarjeta compacta"><div class="metrica-etiqueta">Librerías de servicios incluidas (sin uso directo visto)</div>'
                   f'<p class="nota">{e(", ".join(libs))}</p></div>' if libs else "") + '</div>')
    return leer + f'<div class="lienzo">{svg}</div>' + leyenda + nota_ocultas + "".join(detalles) + tarjetas


def _nodo(n: dict) -> str:
    etiqueta_p = f' <span class="etiqueta e-{e(n["p"])}">{e(n["p"])}</span>' if n.get("p") else ""
    resumen = (f'<span class="nodo-t">{e(n["n"])}</span>' + (f'<span class="sub mono">{e(n["d"])}</span>' if n["d"] else "")
               + f'<span class="nodo-c">{dg.sello(n["e"])}{e(n["c"])}{etiqueta_p}</span>')
    detalle = (f'<p class="dato-hz"><b>Control esperado</b>{dg.sello(n["e"])} {e(n["c"])} — {dg.SIMBOLO.get(n["e"], ("", "", ""))[2]}</p>'
               + (f'<p class="dato-hz"><b>Qué pasa hoy</b>{e(n["x"])}</p>' if n.get("x") else "")
               + (f'<p class="dato-hz"><b>Cómo arreglarlo</b>{e(n["f"])}</p>' if n.get("f") else "")
               + f'<p class="dato-hz"><b>Dónde está</b><span class="mono">{e(n["d"] or "—")}</span></p>'
               + (dg.codigo(n.get("frag"), True) or '<p class="nota">Sin fragmento de código para este paso.</p>'))
    return f'<details class="nodo n-{e(n["e"])}"><summary>{resumen}</summary><div class="hz-cuerpo"><div>{detalle}</div></div></details>'


def _datos(modelo: dict) -> str:
    d = modelo["datos"]
    if not d["filas"]:
        return '<div class="tarjeta"><p class="vacio">No se encontraron datos sensibles en el código.</p></div>'
    controles = d["controles"]
    leyenda = "".join(f'<span>{dg.sello(k)} {dg.SIMBOLO[k][2]}</span>' for k in dg.SIMBOLO)
    filas = []
    for f in d["filas"]:
        ancla = f'#dato-{e(f["id"])}'
        celdas = "".join(f'<td class="centro"><a href="{ancla}">{dg.sello(f["estados"][c]) if c in f["estados"] else dg.sello("na")}</a></td>'
                         for c, _ in controles)
        ancho = round(f["cumple"] / max(f["total"], 1) * 20) * 5
        fuentes = ", ".join(f.get("fuentes") or [])
        deteccion = "Identificado" if f.get("detectada", True) else "Sin evidencia de presencia"
        sub = deteccion + (f" · {fuentes}" if fuentes else "")
        verificados = f'{f["cumple"]} de {f["total"]} verificados' if f["total"] else "Por clasificar"
        filas.append(f'<tr class="fila-dato"><td><a href="{ancla}"><b>{e(f["nombre"])}</b><span class="sub">{e(f["ejemplo"])}</span>'
                     f'<span class="sub">{e(sub)}</span></a></td>'
                     f'<td><a href="{ancla}"><span class="etiqueta {dg.CLASE_NIVEL.get(f["nivel"], "")}">{e(f["nivel"])}</span></a></td>{celdas}'
                     f'<td><a href="{ancla}"><b>{verificados}</b><div class="barrita"><span class="w-{ancho}"></span></div></a></td></tr>')
    matriz = (f'<div class="tarjeta"><div class="titulo-tarjeta"><h3>Nivel de protección por dato</h3><div class="leyenda">{leyenda}</div></div>'
              + '<p class="nota">Vista completa: incluye todas las categorías, incluso las que no fueron identificadas. '
                'No identificado no equivale a ausente.</p>'
              + '<div class="tabla"><table><thead><tr><th>Dato</th><th>Qué tan delicado</th>'
              + "".join(f'<th class="centro">{e(n)}</th>' for _, n in controles) + '<th>Verificados</th></tr></thead><tbody>'
              + "".join(filas) + '</tbody></table></div></div>')
    recorridos = []
    for f in d["filas"]:
        requisitos = "".join(f'<span class="r" title="{e(r["nota"])}">{dg.sello(r["estado"])}{e(r["texto"])}</span>' for r in f["requisitos"])
        columnas = [f'<div class="etapa"><div class="etapa-nombre">{e(etapa)}</div>{"".join(_nodo(n) for n in nodos)}</div>'
                    for etapa, nodos in f["recorrido"]]
        camino = '<div class="paso-flecha" aria-hidden="true">→</div>'.join(columnas)
        recorridos.append(f'<div class="tarjeta sub-seccion" id="dato-{e(f["id"])}"><div class="titulo-tarjeta"><div><h3>Recorrido: {e(f["nombre"])}</h3>'
                          f'<span class="nota">{e(f["ejemplo"])} · nivel {e(f["nivel"].lower())} · {f["cumple"]} de {f["total"]} verificados</span></div></div>'
                          f'<p class="nota">Protección que necesita:</p><div class="req">{requisitos}</div>'
                          f'<div class="camino">{camino}</div><p class="nota">Abrí cada paso para ver la evidencia y cómo arreglarlo.</p></div>')
    sin_estructura = ("" if d.get("hay_estructura") else
                      '<p class="aviso">Este escaneo es anterior a 1.3.0: no tiene los datos de cada endpoint ni los controles '
                      'leídos del código. Volvé a escanear el repo para ver el recorrido completo.</p>')
    leer = ('<div class="leer">' + vistas.icono("escudo") + '<div><b>Cómo leerlo.</b> La tabla muestra las categorías definidas '
            'y qué fuentes identificaron cada una. Sin hallazgos no demuestra protección; '
            'el <b>?</b> significa no verificado, y el <b>!</b> evidencia indicativa o revisión pendiente.</div></div>')
    return leer + sin_estructura + matriz + "".join(recorridos)


# ------------------------------------------------------------------------------------------------- herramientas y fuentes


def _herramientas(carriles: list[dict], versiones: dict) -> str:
    filas = []
    for x in sorted(carriles, key=lambda c: c.get("nombre", "")):
        nombre = x.get("nombre", "")
        herramienta, que = prg.describir(nombre)
        version = versiones.get(HERRAMIENTA_DE.get(nombre.split("-")[0], nombre), "")
        clase = {"ok": "st-ok", "omitido": "st-no", "parcial": "st-falla"}.get(x.get("estado"), "st-falla")
        texto = {"ok": "Terminada", "omitido": "No corrió", "parcial": "Parcial", "fallo": "Falló",
                 "timeout": "Se pasó de tiempo"}.get(x.get("estado"), x.get("estado", ""))
        duracion = x.get("duracion_s")
        filas.append(fila(f'<strong>{e(herramienta)}</strong><span class="sub">{e(nombre)}{" · " + e(version) if version else ""}</span>',
                          f'<span class="sub">{e(que)}</span>', f'<span class="{clase}">{e(texto)}</span>',
                          e(f"{duracion:.0f} s" if isinstance(duracion, (int, float)) and x.get("estado") != "omitido" else "—"),
                          f'<span class="sub">{e(x.get("motivo", ""))}</span>'))
    return tabla(["Herramienta", "Qué revisa", "Estado", "Tiempo", "Detalle"], filas, "No hay datos de las herramientas.")


def _fuentes(meta: dict) -> str:
    bases = meta.get("bases") or {}
    osv = (bases.get("osv") or {}) if isinstance(bases.get("osv"), dict) else {}
    filas = [fila("Base de Trivy", e(str(bases.get("trivy") or "sin dato"))),
             fila("Base de Grype", e(str(bases.get("grype") or "sin dato"))),
             fila("Bases offline de OSV", e(str(osv.get("revisada") or "sin dato"))),
             fila("KEV (CISA): vulnerabilidades explotadas", e(str(meta.get("fuente_kev") or "sin dato"))),
             fila("EPSS (FIRST): probabilidad de explotación", e(str(meta.get("fuente_epss") or "sin dato"))),
             fila("Paquetes de reglas de Semgrep", e(", ".join(meta.get("paquetes_semgrep") or []) or "sin dato"))]
    prioridad = [fila(etiqueta(p, f"e-{p}"), e(c)) for p, c in REGLAS_PRIORIDAD]
    nivel = [fila(etiqueta_riesgo(n), e(c)) for n, c in REGLAS_NIVEL]
    return ('<div class="grilla ancha"><div class="tarjeta"><h3>Bases y fuentes</h3>' + tabla(["Fuente", "Estado"], filas) + '</div>'
            '<div class="tarjeta"><h3>Cómo se prioriza</h3>' + tabla(["Prioridad", "Criterio"], prioridad)
            + '<h3>Cómo se calcula el nivel de riesgo</h3>' + tabla(["Nivel", "Criterio"], nivel) + '</div></div>')


# ------------------------------------------------------------------------------------------------- armado


def armar(carpeta: Path, producto: str = "") -> str:
    from .procesamiento import leer_hallazgos
    meta = _leer(carpeta / "metadata.json", {}) or {}
    repo = str(meta.get("repo") or carpeta.parent.name)
    hallazgos = leer_hallazgos(carpeta / "hallazgos.json") if (carpeta / "hallazgos.json").is_file() else []
    fragmentos = retapar_fragmentos(_leer(carpeta / "extra" / "fragmentos.json", {}) or {}, hallazgos)
    fichas = [ficha_hallazgo(h, fragmentos) for h in hallazgos]
    carriles = (_leer(carpeta / "resumen.json", {}) or {}).get("carriles", [])
    modelo = dg.cargar_modelo(carpeta)
    versiones = _leer(carpeta / "tools.lock.json", {}) or {}
    grupos = meta.get("grupos")
    no_ok = [c for c in carriles if c.get("estado") not in ("ok", "omitido")]
    incompleta = bool(no_ok)
    producto = producto or str(meta.get("producto") or "")

    avisos = list(meta.get("avisos") or [])
    if incompleta:
        motivos = "; ".join(f'{c.get("nombre")}: {c.get("motivo") or c.get("estado")}' for c in no_ok)
        avisos.insert(0, f"Cobertura incompleta ({motivos}). Que algo no aparezca no significa que no exista: "
                         "el detalle está en Herramientas.")
    avisos_html = (f'<div class="tarjeta alerta"><h2>Antes de leer</h2><ul>{"".join(f"<li>{e(a)}</li>" for a in avisos)}</ul></div>'
                   if avisos else "")

    indice = [("resumen", "Resumen"), ("primeros", "Lo primero"), ("hallazgos", "Hallazgos"), ("diagramas", "Diagramas"),
              ("datos-sensibles", "Datos sensibles"), ("cripto", "Criptografía"), ("practicas", "Buenas prácticas"),
              ("contrato", "Contrato OpenAPI"), ("herramientas", "Herramientas"), ("fuentes", "Fuentes")]
    nav = ('<nav class="secciones indice" aria-label="En este informe">'
           + "".join(f'<a href="#{i}">{t}</a>' for i, t in indice) + '</nav>')
    bajada = " · ".join(x for x in [f"Producto <b>{e(producto)}</b>" if producto else "",
                                    f'commit <span class="mono">{e(str(meta.get("commit") or "")[:12])}</span>' if meta.get("commit") else "",
                                    (f'subido de {e(str(meta["origen"].get("archivo") or "un .zip"))} · sha256 '
                                     f'<span class="mono">{e(str(meta["origen"].get("sha256") or "")[:16])}…</span>')
                                    if isinstance(meta.get("origen"), dict) else "",
                                    f'rama {e(meta["rama"])}' if meta.get("rama") else "",
                                    e(str(meta.get("fin") or meta.get("inicio") or "")[:16].replace("T", " ")) + " UTC" if meta.get("fin") or meta.get("inicio") else "",
                                    f'Omega {e(str(meta.get("version_escaner") or __version__))}'] if x)
    portada = (f'<div class="marca-informe"><span class="marca-logo" aria-hidden="true">Ω</span>OMEGA · informe de seguridad del repositorio</div>'
               f'<div class="portada"><div><h1>{e(repo)}</h1><p class="nota">{bajada}</p></div>'
               f'<div>{etiqueta_riesgo(nivel_riesgo(hallazgos))}</div></div>')

    primeros = [f for h, f in zip(hallazgos, fichas) if h.prioridad in ("P0", "P1", "P2")][:PRIMEROS]
    primeros_html = ("".join(dg.hallazgo(f, abierto=(i == 0)) for i, f in enumerate(primeros))
                     or '<div class="tarjeta"><p>No hay hallazgos P0, P1 ni P2.</p></div>')
    diagramas = (_sub("dg-partes", "1. Partes y servicios", _partes(modelo, repo))
                 + _sub("dg-actualizar", "2. Qué actualizo primero",
                        dg.vista_actualizar(modelo).replace("están en el informe completo", "están en Todos los hallazgos"))
                 + _sub("dg-datos", "3. Cómo viajan los datos", _datos(modelo))
                 + _sub("dg-endpoints", "4. Endpoints y sus datos", dg.vista_endpoints("", modelo, "", con_filtros=False)))
    cbom = _leer(carpeta / "cbom.cdx.json") if (carpeta / "cbom.cdx.json").is_file() else None
    lenguajes = (_leer(carpeta / "detected.json", {}) or {}).get("lenguajes", [])
    contrato = _leer(carpeta / "contrato.json", {}) or {}
    contrato_html = vistas.cuerpo_contrato(contrato) + ('<p class="nota">El contrato completo está en <code>openapi.json</code>, '
                                                        'junto a este informe en el .zip del escaneo.</p>' if (carpeta / "openapi.json").is_file() else "")

    secciones = [
        _seccion("resumen", "Resumen", "Cuánto riesgo hay y de qué tipo.", avisos_html + _resumen(hallazgos, incompleta)),
        _seccion("primeros", "Lo primero a atender", f"Los {PRIMEROS} hallazgos P0, P1 y P2 más importantes, con su explicación.",
                 primeros_html),
        _seccion("hallazgos", "Todos los hallazgos", "Ordenados por prioridad. Se pueden filtrar por prioridad, tipo o texto.",
                 _lista_hallazgos(hallazgos, fichas)),
        _seccion("diagramas", "Diagramas", "Las cuatro vistas de la web: partes, actualizaciones, datos y endpoints.", diagramas),
        _seccion("datos-sensibles", "Datos sensibles", "Qué datos personales o secretos aparecen en el código, dónde y hacia quién viajan.",
                 vistas.cuerpo_datos_sensibles(_leer(carpeta / "datos_sensibles.json", {}) or {}, repo)),
        _seccion("cripto", "Criptografía (CBOM)", "Qué algoritmos, claves y certificados aparecen en el código, y cuáles son un riesgo.",
                 vistas.cuerpo_cripto(cbom, grupos, lenguajes)),
        _seccion("practicas", "Buenas prácticas del repo", "Cómo está armado el repo y su CI, más allá de las vulnerabilidades.",
                 vistas.cuerpo_practicas(_leer(carpeta / "scorecard.json"), _leer(carpeta / "extra" / "higiene.json"), grupos)),
        _seccion("contrato", "Contrato OpenAPI", "Mapa de la API, para que ARGUS la recorra con pruebas DAST.", contrato_html),
        _seccion("herramientas", "Herramientas", "Qué corrió, con qué versión, y qué quedó sin revisar.",
                 '<div class="tarjeta">' + _herramientas(carriles, versiones) + '</div>'),
        _seccion("fuentes", "Fuentes y criterios", "De dónde sale cada dato y cómo se ordena.", _fuentes(meta)),
    ]
    pie = (f'<p class="pie-informe">Armado por Omega {e(__version__)} con los archivos del escaneo. '
           'Este archivo no carga nada de internet: se puede abrir sin conexión y guardar como PDF desde el navegador.</p>')
    estilo = vistas.ESTILO_BASE + dg.ESTILO_DG + ESTILO_INFORME
    return ('<!doctype html><html lang="es"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}">{MARCA}'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>Informe de seguridad · {e(repo)}</title><style>{estilo}</style></head><body>'
            f'<main class="informe">{portada}{nav}{"".join(secciones)}{pie}</main>'
            f'<script>{SCRIPT}</script></body></html>')
