"""Informe completo de un escaneo: un solo archivo HTML que se abre sin la web y sin conexión.

Abre con una recomendación, distingue brechas de cobertura y concentra los hallazgos en un inventario.
Los diagramas, datos, criptografía, prácticas, contrato, herramientas y fuentes quedan como anexos.

Se arma solo con los archivos de la carpeta del escaneo, así sirve igual para un escaneo nuevo que para uno viejo
(la web lo vuelve a armar cuando el que hay es de un formato anterior). Lo interactivo de la web (elegir una parte, un
dato o un paso) acá son secciones desplegables y enlaces dentro del mismo archivo. El único script filtra la lista de
hallazgos y abre todo al imprimir; sin él, el informe se lee igual.
"""
from __future__ import annotations


from . import __version__, vistas
from . import web_diagramas as dg
from .modelo import ETIQUETA_SEVERIDAD, ETIQUETA_TIPO, PRIORIDADES, Hallazgo
from .priorizacion import nivel_riesgo
from ... import reporting
from .vistas import e, etiqueta, etiqueta_riesgo, fila, metrica, tabla

# Sube cuando cambia lo que trae el informe: la web rearma los que tengan un número menor.
FORMATO = 6
MARCA = f'<meta name="omega-informe" content="{FORMATO}">'
CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:"
NOMBRE_P = {"P0": "explotada", "P1": "urgente", "P2": "alta", "P3": "media", "P4": "baja"}

ESTILO_INFORME = """
body{background:#F6F7F9}
.informe{max-width:1240px;margin:0 auto;padding:28px 32px 60px}
.portada{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;flex-wrap:wrap;margin-bottom:6px}
.portada h1{margin:0 0 4px;font-size:clamp(24px,4vw,40px);overflow-wrap:anywhere}
.decision-informe{padding:18px 24px;margin-top:12px}
.decision-informe h3{font-size:clamp(20px,3vw,30px);line-height:1.2}
.decision-informe p{margin:7px 0 0}
.foco-informe{padding-inline-start:22px}.foco-informe li{padding:6px 0}
.anexo-informe{margin:9px 0}.anexo-informe>summary{padding:4px 0;font-weight:600}
.hallazgo-evidencia{margin:0;padding-inline-start:20px;overflow-wrap:anywhere}
.hallazgo-evidencia li{margin:8px 0}.hallazgo-evidencia .sub{margin-top:2px}
@media(max-width:560px){.informe{padding:14px 14px 36px}.decision-informe{padding:14px}}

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
details.nodo[open]{outline:2px solid #8C0A26;outline-offset:1px}
details.nodo .hz-cuerpo{grid-template-columns:1fr;padding:0 12px 12px}
.informe .tarjeta,.informe .grilla{margin-bottom:12px}.informe .grilla .tarjeta{margin-bottom:0}
.arbol-dep,.arbol-dep ul{list-style:none;margin:0;padding-left:18px}
.arbol-dep{padding-left:0}
.arbol-dep li{margin:3px 0;border-left:1px solid #E3E6EB;padding-left:10px}
.arbol-dep>li{border-left:0;padding-left:0}
.arbol-dep summary{cursor:pointer}
.arbol-dep .nota{margin-left:6px}
.pie-informe{margin-top:40px;color:#5B6472;font-size:12px;border-top:1px solid #E3E6EB;padding-top:12px}
@media print{@page{size:A4 landscape;margin:12mm}.informe{padding:0;max-width:none}.indice,.filtros,.contador,.solo-pantalla{display:none}
.seccion{break-before:page}.seccion:first-of-type{break-before:auto}.tarjeta,.hz,.ep,.accion{break-inside:avoid}}
.dast-veredicto{margin:.4rem 0;padding:.35rem .6rem;border-left:4px solid #888;border-radius:4px;font-size:.9rem}
.dast-validado{border-color:#b42318;background:#fff1ef}
.dast-descartado{border-color:#8a6d00;background:#fdf6dc}
.dast-no_probado{border-color:#6b6b6b;background:#f2f2f2}
.consolidado{margin:.3rem 0;font-size:.85rem;color:#444}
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
function abrirDestino(){
  let d;
  try{d=location.hash&&document.getElementById(decodeURIComponent(location.hash.slice(1)));}catch{return;}
  if(!d)return;
  for(let x=d;x;x=x.parentElement){if(x.tagName==='DETAILS')x.open=true;}
  d.scrollIntoView();
}
window.addEventListener('hashchange',abrirDestino);abrirDestino();
window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true;});});
"""


def _seccion(ident: str, titulo: str, bajada: str, contenido: str) -> str:
    return (f'<section class="seccion" id="{ident}"><h2 class="titulo-seccion">{e(titulo)}</h2>'
            f'<p class="bajada-seccion">{bajada}</p>{contenido}</section>')


def _sub(ident: str, titulo: str, contenido: str) -> str:
    return f'<div class="sub-seccion" id="{ident}"><h3>{e(titulo)}</h3>{contenido}</div>'


# ------------------------------------------------------------------------------------------------- resumen


def _resumen(item: dict, hallazgos: list[Hallazgo], incompleta: bool, validaciones) -> str:
    from ...reporting import veredicto

    normalizados = [{"priority": h.prioridad, "severity": h.severidad} for h in hallazgos]
    if incompleta:
        titulo = "No concluyente para el pase"
        decision = "Completar la evidencia pendiente antes de recomendar el pase."
    else:
        titulo, decision = veredicto(normalizados, item["status"], item.get("state"))
    nivel = None if incompleta and not hallazgos else nivel_riesgo(hallazgos)
    decision_html = (f'<div class="tarjeta {"alerta" if incompleta else "info"} decision-informe">'
                     f'<p class="nota">Recomendación técnica · no es una aprobación formal</p>'
                     f'<h3>{e(titulo)}</h3><p>{e(decision)}</p>'
                     f'<p>{etiqueta_riesgo(nivel)} <span class="nota">Sobre lo observado.</span></p></div>')
    n_secretos = sum(h.tipo == "secreto" for h in hallazgos)
    cobertura = (validaciones or {}).get("cobertura") or {}
    n_dast = (f'{cobertura["con_veredicto"]} de {cobertura["aplicables"]}'
              if cobertura.get("aplicables") else "Sin veredictos")
    return (decision_html + '<div class="grilla angosta">'
            + metrica("Observaciones técnicas", str(len(hallazgos)), "Sin contar fallas de ejecución")
            + metrica("Señales de credenciales", str(n_secretos), "No implica credenciales vigentes o expuestas")
            + metrica("Casos DAST con veredicto", n_dast, "Última carga disponible")
            + (metrica("Pruebas HTTP sin ejecutar", str(item["curls_no_ejecutadas"]),
                       "Cobertura incompleta: no cuentan como cumplidas ni entran en el riesgo")
               if item.get("curls_no_ejecutadas") else "")
            + '</div>')


def _acciones(hallazgos, incompleta: bool, tiene_contrato: bool) -> str:
    acciones = []
    if any(h.tipo == "secreto" for h in hallazgos):
        acciones.append(('Revisar las señales de credenciales',
                         'Confirmar con el dueño su alcance y vigencia; si se verifica exposición, revocar o rotar por el canal interno.',
                         'hallazgos'))
    if incompleta:
        acciones.append(('Cerrar brechas de cobertura',
                         'Comprobar los controles sin evidencia antes de recomendar el pase.', 'cobertura'))
    if tiene_contrato:
        acciones.append(('Revisar contrato y datos',
                         'Contrastar el inventario inferido con la especificación y registrar lo que no pueda determinarse.', 'contrato'))
    if any(h.tipo != "secreto" for h in hallazgos):
        acciones.append(('Priorizar la remediación técnica',
                         'Tomar el inventario por causa y ubicación y verificar su aplicabilidad.', 'hallazgos'))
    if not acciones:
        return '<p class="nota">No hay acciones sugeridas con la evidencia disponible.</p>'
    return ('<ol class="foco-informe">' + "".join(f'<li><b>{e(t)}</b> · {e(d)} <a href="#{i}">Ver evidencia</a></li>'
                                                  for t, d, i in acciones) + '</ol>')


def _anexo(ident: str, titulo: str, contenido: str) -> str:
    return (f'<details class="tarjeta anexo-informe" id="{ident}"><summary>{e(titulo)}</summary>'
            f'<div>{contenido}</div></details>')


# ------------------------------------------------------------------------------------------------- pruebas curl

_VEREDICTO_CURL = {"cumple": "Cumple", "no_cumple": "No cumple", "error": "Error: no se pudo ejecutar"}
_SEVERIDAD_CURL = {"critica": "Crítica", "alta": "Alta", "media": "Media", "baja": "Baja", "informativa": "Informativa"}


def _severidad_curl(prueba: dict) -> str:
    """Severidad declarada de la prueba y la marca BLOQUEANTE si el gate rechaza la evaluación cuando no cumple."""
    return (_SEVERIDAD_CURL.get(prueba.get("severidad"), str(prueba.get("severidad") or "Media"))
            + (" · BLOQUEANTE" if prueba.get("bloqueante") else ""))


def _curls_html(curls) -> str:
    """Pruebas HTTP ad-hoc: tabla por prueba y paso, y la captura SVG en línea (ya tapada y verificada).

    El SVG va dentro del documento, no como imagen: así no hace falta `img-src` ni cambian los hashes de la CSP.
    Solo llega acá un SVG que pasó la lista blanca de curls.captura.es_confiable."""
    filas, capturas = [], []
    for prueba in curls:
        veredicto = _VEREDICTO_CURL.get(prueba["veredicto"], "Error")
        for paso in (prueba.get("pasos") or [{"paso": "—", **prueba}]):
            criterio = paso.get("asercion") or paso.get("motivo") or "Todas las aserciones se cumplen"
            if paso.get("esperado") or paso.get("obtenido"):
                criterio += f" · esperado: {paso.get('esperado') or '—'} · obtenido: {paso.get('obtenido') or '—'}"
            filas.append(fila(e(prueba["nombre"]), e(paso["paso"]), e(criterio), e(_severidad_curl(prueba)),
                              e(_VEREDICTO_CURL.get(paso["veredicto"], "Error"))))
        if prueba.get("svg"):
            capturas.append(f'<details class="tarjeta"><summary>Captura de «{e(prueba["nombre"])}» · {e(veredicto)}'
                            f'</summary><div class="tabla">{prueba["svg"]}</div></details>')
    omitidas = [p for p in curls if p.get("svg_omitido")]
    aviso = (f'<p class="nota"><strong>Capturas omitidas:</strong> {len(omitidas)} de {len(curls)} no se incluyen en este '
             'informe porque se alcanzó el tope de tamaño de las capturas. Se bajan una por una de '
             '<code>/api/evaluations/{evaluación}/curls/{prueba}/captura.svg</code>: '
             + ", ".join(e(p["nombre"]) for p in omitidas) + '.</p>') if omitidas else ""
    return ('<p class="nota">Pruebas HTTP que definió el equipo para este repositorio y que OMEGA ejecutó contra los '
            'hosts declarados. Los secretos, cookies y tokens salen tapados.</p>'
            + aviso + tabla(["Prueba", "Paso", "Criterio", "Severidad", "Veredicto"], filas) + "".join(capturas))


# ------------------------------------------------------------------------------------------------- hallazgos


_ETIQUETA_DAST = {"validado": "Confirmado por DAST", "descartado": "Descartado por DAST",
                  "no_probado": "No probado por DAST", "inconcluso": "Inconcluso",
                  "no_aplicable": "No aplicable", "error_tecnico": "Error técnico"}


def _origen_dast(validaciones):
    historial = validaciones.get("historial")
    if not historial:
        return "Origen sin registrar"
    ultimo = historial[0]
    if ultimo["origen"] == "motor":
        return "Motor experimental"
    return "Importación por API · " + (ultimo.get("actor") or "autor sin registrar")


def _veredictos(validaciones: dict | None) -> dict:
    """Solo asociar resultados con ubicación completa y sin ambigüedades."""
    marcas = {}
    if validaciones:
        origen = _origen_dast(validaciones)
        for r in validaciones.get("resultados", []):
            clave = (r.get("archivo"), r.get("linea"), r.get("regla"))
            if all(clave):
                marcas[clave] = None if clave in marcas else dict(r, origen=origen)
    return marcas


def _marca_dast(h: Hallazgo, veredictos: dict) -> str:
    """Marca del hallazgo: veredicto DAST y, si corresponde, que está consolidado de varias herramientas."""
    partes = []
    r = veredictos.get((h.archivo or "", h.linea or 0, h.regla or ""))
    if r:
        partes.append(f'<div class="dast-veredicto dast-{e(r["estado"])}"><b>{e(_ETIQUETA_DAST[r["estado"]])}</b>'
                      f' · {e(r["origen"])}'
                      + (f' <span>{e(r["motivo"])}</span>' if r.get("motivo") else "") + "</div>")
    if len(h.herramientas) > 1:
        partes.append(f'<div class="consolidado">Consolidado: {len(h.herramientas)} herramientas reportan este mismo hallazgo '
                      f'({e(", ".join(h.herramientas))}). Se cuenta una sola vez.</div>')
    return "".join(partes)


def _dast_html(validaciones: dict) -> str:
    resultados = validaciones.get("resultados", [])
    resumen = validaciones.get("resumen", {})
    cifras = "".join(f'<div class="metrica"><b>{resumen.get(k, 0)}</b><span>{e(_ETIQUETA_DAST[k])}</span></div>'
                     for k in _ETIQUETA_DAST)
    filas = "".join(
        f'<tr><td>{e(r.get("archivo") or "—")}{(":" + str(r["linea"])) if r.get("linea") else ""}</td>'
        f'<td>{e(_ETIQUETA_DAST[r["estado"]])}</td><td>{e(r.get("ruta") or "—")}</td>'
        f'<td>{e(r.get("motivo") or "")}</td></tr>' for r in resultados)
    cobertura = validaciones.get("cobertura")
    detalle = ""
    if cobertura:
        detalle = (f'{cobertura["con_veredicto"]} de {cobertura["aplicables"]} resultados aplicables '
                   f'con veredicto. Pendientes {cobertura["pendientes"]}. ' if cobertura["aplicables"]
                   else "Sin resultados aplicables. ")
    return (f'<p><b>{e(_origen_dast(validaciones))}</b></p><div class="metricas">{cifras}</div>'
            f'<p class="nota">{detalle}El resumen solo incluye los registros de la última carga. '
            'Las importaciones no modifican la decisión de CI.</p>'
            '<div class="tabla-scroll"><table><thead><tr><th>Ubicación</th><th>Veredicto</th>'
            f'<th>Ruta declarada</th><th>Motivo</th></tr></thead><tbody>{filas}</tbody></table></div>')


def _lista_hallazgos(hallazgos: list[Hallazgo], fichas: list[dict], validaciones: dict | None = None) -> str:
    veredictos = _veredictos(validaciones)
    tipos = [ETIQUETA_TIPO[t] for t in ETIQUETA_TIPO if any(h.tipo == t for h in hallazgos)]
    filtros = ('<div class="filtros"><select id="f-prioridad" aria-label="Prioridad (P0–P4)"><option value="">Todas las prioridades</option>'
               + "".join(f'<option value="{p}">{p} · {NOMBRE_P[p]}</option>' for p in PRIORIDADES) + '</select>'
               '<select id="f-tipo" aria-label="Tipo"><option value="">Todos los tipos</option>'
               + "".join(f'<option value="{e(t)}">{e(t)}</option>' for t in tipos) + '</select>'
               '<input id="f-texto" type="search" placeholder="Buscar archivo, paquete, CVE…" aria-label="Buscar"></div>')
    grupos = {}
    for h, ficha in zip(hallazgos, fichas, strict=True):
        clave = (h.tipo, h.prioridad, h.severidad, h.regla, h.titulo, h.cve, h.paquete,
                 h.version, h.version_corregida, ficha.get("que"), ficha.get("arreglo"))
        grupos.setdefault(clave, []).append(h)

    filas = []
    for clave, miembros in grupos.items():
        tipo, prioridad, severidad, regla, titulo, cve, paquete, version, fija, que, arreglo = clave
        evidencias = []
        ubicaciones = set()
        piezas = []
        for h in miembros:
            ubicacion = (h.archivo, h.linea, h.herramientas)
            if ubicacion not in ubicaciones:
                ubicaciones.add(ubicacion)
                donde = h.archivo + (f":{h.linea}" if h.linea else "") if h.archivo else (paquete or "Sin ubicación")
                evidencias.append(f'<li><code>{e(donde)}</code><span class="sub">{e(" · ".join(h.herramientas))}</span>'
                                  f'{_marca_dast(h, veredictos)}</li>')
            piezas.extend((h.archivo, " ".join(h.herramientas)))
        busqueda = " ".join((titulo, regla, cve, paquete, version, *piezas)).lower()
        contenido = "".join(f'<p class="dato-hz"><b>{e(k)}</b>{e(v)}</p>'
                            for k, v in (("Regla", regla), ("CVE", cve), ("Paquete", paquete),
                                         ("Versión observada", version), ("Versión corregida", fija), ("Qué es", que),
                                         ("Cómo arreglarlo", arreglo)) if v)
        filas.append(f'<div class="fila-hz" data-p="{e(prioridad)}" data-t="{e(ETIQUETA_TIPO[tipo])}" data-x="{e(busqueda)}">'
                     f'<details class="hz"><summary>{dg.etq_p(prioridad)}<span class="hz-titulo">{e(titulo or regla)}</span>'
                     f'<span class="etiqueta">{e(ETIQUETA_SEVERIDAD[severidad])} · {len(miembros)} reg.</span></summary>'
                     f'<div class="hz-cuerpo"><div>{contenido}</div>'
                     f'<ul class="hallazgo-evidencia">{"".join(evidencias)}</ul></div></details></div>')
    n = len(grupos)
    return (filtros + f'<p class="contador">Mostrando <span id="cuantos">{n} de {n}</span> grupos. '
            f'{len(hallazgos)} registros de origen. Los fragmentos se consultan en OMEGA.</p>'
            + f'<div id="lista-hallazgos">{"".join(filas) or "<p class=vacio>Sin observaciones.</p>"}</div>')


# ------------------------------------------------------------------------------------------------- diagramas


def _partes(modelo: dict, repo: str, compacto: bool = False) -> str:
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
        cuerpo = ('<p class="nota">Ver ubicaciones y remedios en el <a href="#hallazgos">inventario consolidado</a>.</p>'
                  if compacto else "".join(dg.hallazgo(h) for h in p["hallazgos"]) or '<p class="vacio">Sin hallazgos.</p>')
        if not compacto and p.get("hallazgos_ocultos"):
            cuerpo += (f'<p class="nota">Y {p["hallazgos_ocultos"]} más de baja prioridad: están en '
                       '<a href="#hallazgos">Todos los hallazgos</a>.</p>')
        detalles.append(f'<details class="parte-detalle" id="parte-{e(p["id"])}"><summary>{e(p["nombre"])} '
                        f'<span class="nota">· {e(p["carpeta"] or "raíz del repo")} · {p["total"]} hallazgos</span> {etiquetas}</summary>'
                        f'<div>{cuerpo}</div></details>')
    nota_ocultas = (f'<p class="nota">Y {len(ocultas)} parte(s) sin hallazgos ni servicios: '
                    f'{e(", ".join(p["nombre"] for p in ocultas[:8]))}.</p>') if ocultas else ""
    urgentes = "" if compacto else "".join(f"<li>{e(u)}</li>" for u in m.get("urgentes", []))
    libs = sorted({s["nombre"] for s in m.get("servicios", []) if not s["en_codigo"]})
    tarjetas = ('<div class="grilla">'
                + (f'<div class="tarjeta compacta"><div class="metrica-etiqueta">Lo más urgente fuera de dependencias</div>'
                   f'<ul class="cves">{urgentes}</ul></div>' if urgentes else "")
                + (f'<div class="tarjeta compacta"><div class="metrica-etiqueta">Librerías de servicios incluidas (sin uso directo visto)</div>'
                   f'<p class="nota">{e(", ".join(libs))}</p></div>' if libs else "") + '</div>')
    return leer + f'<div class="lienzo">{svg}</div>' + leyenda + nota_ocultas + "".join(detalles) + tarjetas


def _nodo(n: dict, compacto: bool = False) -> str:
    etiqueta_p = f' <span class="etiqueta e-{e(n["p"])}">{e(n["p"])}</span>' if n.get("p") else ""
    resumen = (f'<span class="nodo-t">{e(n["n"])}</span>' + (f'<span class="sub mono">{e(n["d"])}</span>' if n["d"] else "")
               + f'<span class="nodo-c">{dg.sello(n["e"])}{e(n["c"])}{etiqueta_p}</span>')
    detalle = (f'<p class="dato-hz"><b>Control esperado</b>{dg.sello(n["e"])} {e(n["c"])} — {dg.SIMBOLO.get(n["e"], ("", "", ""))[2]}</p>'
               + (f'<p class="dato-hz"><b>Qué pasa hoy</b>{e(n["x"])}</p>' if n.get("x") else "")
               + (f'<p class="dato-hz"><b>Cómo arreglarlo</b>{e(n["f"])}</p>' if n.get("f") else "")
               + f'<p class="dato-hz"><b>Dónde está</b><span class="mono">{e(n["d"] or "—")}</span></p>'
               + (dg.codigo(n.get("frag"), True) or '<p class="nota">Sin fragmento de código para este paso.</p>'))
    if compacto:
        detalle = (f'<p class="dato-hz"><b>Ubicación</b><span class="mono">{e(n["d"] or "—")}</span></p>'
                   '<p class="nota">Ver detalle en el <a href="#hallazgos">inventario consolidado</a>.</p>')
    return f'<details class="nodo n-{e(n["e"])}"><summary>{resumen}</summary><div class="hz-cuerpo"><div>{detalle}</div></div></details>'


def _datos(modelo: dict, compacto: bool = False) -> str:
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
        columnas = [f'<div class="etapa"><div class="etapa-nombre">{e(etapa)}</div>{"".join(_nodo(n, compacto) for n in nodos)}</div>'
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


def _rama(n: dict, abierta: bool) -> str:
    etiqueta_p = etiqueta(n["prioridad"], f'e-{n["prioridad"]}') if n["prioridad"] else ""
    arrastra = (f'<span class="nota">arrastra {e(n["arrastra"])}</span>'
                if n["arrastra"] and n["arrastra"] != n["prioridad"] else "")
    dev = '<span class="nota">desarrollo</span>' if n["desarrollo"] else ""
    titulo = (f'<span class="mono">{e(n["nombre"])}</span> <span class="nota mono">{e(n["version"])}</span> '
              f'{etiqueta_p}{arrastra}{dev}')
    ocultos = f'<li class="nota">Y {n["ocultos"]} más.</li>' if n["ocultos"] else ""
    if not n["hijos"]:
        return f'<li class="hoja">{titulo}</li>' if not ocultos else f'<li>{titulo}<ul>{ocultos}</ul></li>'
    hijos = "".join(_rama(h, False) for h in n["hijos"]) + ocultos
    return f'<li><details{" open" if abierta else ""}><summary>{titulo}</summary><ul>{hijos}</ul></details></li>'


def _dependencias(modelo: dict) -> str:
    d = modelo.get("dependencias") or {}
    if d.get("sin_sbom", True):
        return '<div class="tarjeta"><p class="vacio">Esta evaluación no tiene SBOM: no se puede armar el grafo.</p></div>'
    metricas = ('<div class="grilla angosta">'
                + metrica("Componentes", str(d["total"]))
                + metrica("Directas", str(len(d["directas"])))
                + metrica("Con vulnerabilidades", str(d["vulnerables"]), "", "st-falla" if d["vulnerables"] else "")
                + metrica("Solo de desarrollo", str(d["desarrollo"])) + '</div>')
    leer = ('<div class="leer">' + vistas.icono("escudo") + '<div><b>Cómo leerlo.</b> Arriba están las dependencias que '
            'declara el repo; adentro, las que cada una trae. «Arrastra» indica la peor prioridad que hay más abajo: '
            'actualizar esa directa suele resolverla.</div></div>')
    avisos = []
    if d.get("sin_directas"):
        avisos.append("El SBOM no indica cuáles son las dependencias directas.")
    if d.get("recortado"):
        avisos.append(f"Se muestran {d['mostrados']} componentes de {d['total']}; el resto está en el SBOM de la evaluación.")
    avisos.append("En proyectos Maven sin lockfile solo se ven las dependencias declaradas: el SBOM se arma sin instalar nada.")
    nota = "".join(f'<p class="nota">{e(a)}</p>' for a in avisos)
    arbol = "".join(_rama(n, i == 0 and bool(n["arrastra"])) for i, n in enumerate(d["directas"]))
    return leer + metricas + nota + f'<div class="tarjeta"><ul class="arbol-dep">{arbol}</ul></div>'


DIAGRAMAS = (("dg-arquitectura", "1. Arquitectura de la aplicación"), ("dg-datos", "2. Flujo de datos"),
             ("dg-dependencias", "3. Grafo de dependencias"), ("dg-endpoints", "4. Mapa de endpoints"))


def armar_diagramas(modelo: dict, repo: str, compacto: bool = False) -> str:
    """Las cuatro vistas de un componente; las usa el informe y la pantalla Arquitectura de la web."""
    cuerpos = (_partes(modelo, repo, compacto), _datos(modelo, compacto), _dependencias(modelo),
               dg.vista_endpoints("", modelo, "", con_filtros=False, compacto=compacto))
    return "".join(_sub(ident, titulo, cuerpo) for (ident, titulo), cuerpo in zip(DIAGRAMAS, cuerpos, strict=True))


# ------------------------------------------------------------------------------------------------- herramientas y fuentes


def _huellas_html(item: dict) -> str:
    """Huellas SHA-256 de la evidencia y datos de la fuente; comparte la lógica y el tapado con los informes clásicos."""
    from ... import reporting
    traza = reporting.trazabilidad(item)
    html = f'<p>{e(traza["alcance"])}</p>' + "".join(f"<p>{e(k)}: <code>{e(v)}</code></p>" for k, v in traza["fuente"])
    if traza["aviso"]:
        html += f'<p class="aviso">{e(traza["aviso"])}</p>'
    return html + tabla(["Motor", "SHA-256", "Fecha"], [fila(e(m), f"<code>{e(h)}</code>", e(c)) for m, h, c in traza["huellas"]],
                        "No hay artefactos con huella en esta evaluación.")


def armar(item, hallazgos, fichas, modelo, datos, cripto_html, higiene_html, contrato_html, fuentes_html, herramientas_html,
          validaciones=None, eventos=(), alcance_contrato=None, curls=()):
    context = item.get("context") or {}
    repo = context.get("repository") or item.get("source_name") or item["id"]
    producto = context.get("product")
    incompleta = item["status"] != "completa" or item.get("state", "succeeded") != "succeeded"
    meta = [f"Evaluación {item['id']}", reporting.fecha(item["created"])]
    for clave, valor in (("Producto", producto), ("Rama", item.get("branch")), ("Commit", item.get("commit")),
                         ("Huella de la fuente", item.get("source_sha256"))):
        if valor:
            meta.append(f"{clave}: {valor}")
    if not item.get("commit") and not item.get("source_sha256"):
        meta.append("Sin commit ni huella de la fuente en los metadatos del informe")
    bajada = e(" · ".join(meta))
    portada = (f'<div class="marca-informe"><span class="marca-logo" aria-hidden="true">Ω</span>OMEGA · informe de seguridad del repositorio'
               f' · <a class="solo-pantalla" href="/v3#live/{e(item["id"])}">← Evaluación en OMEGA</a></div>'
               f'<div class="portada"><div><h1>{e(repo)}</h1><p class="nota">{bajada}</p></div>'
               f'<a class="boton chico solo-pantalla" href="?format=v3&amp;download=1" download="informe-{e(item["id"])}.html">'
               'Descargar informe HTML</a></div>')

    indice = (("resumen", "Resumen"), ("primeros", "Acciones"), ("cobertura", "Cobertura"),
              ("contrato", "Contrato y datos"), ("hallazgos", "Inventario"))
    nav = ('<nav class="secciones indice" aria-label="En este informe">'
           + "".join(f'<a href="#{i}">{t}</a>' for i, t in indice) + '</nav>')
    # Ya se informa la cobertura DAST en su anexo. No repetir la misma explicación del analizador.
    avisos = list(dict.fromkeys(a for a in item.get("limitations", []) if
                               not (validaciones and a.startswith("Motor DAST experimental."))))
    cobertura = (f'<ul>{"".join(f"<li>{e(a)}</li>" for a in avisos)}</ul>' if avisos
                 else '<p class="nota">Sin limitaciones adicionales registradas. Consultar el estado de los motores.</p>')
    if eventos:
        cobertura += '<h3>Eventos de ejecución</h3>' + tabla(["Motor", "Estado / motivo"],
            [fila(e(x["engine"]), e(x["message"])) for x in eventos])
    if validaciones and (validaciones.get("resultados") or validaciones.get("historial")):
        cobertura += _anexo("dast", "Validación dinámica (DAST)", _dast_html(validaciones))
    if curls:
        cobertura += _anexo("curls", "Pruebas HTTP ad-hoc", _curls_html(curls))
    cobertura += _anexo("huellas", "Huellas de la evidencia", _huellas_html(item))
    cobertura += _anexo("herramientas", "Herramientas y versiones", herramientas_html)
    cobertura += _anexo("practicas", "Buenas prácticas del repo", higiene_html)
    cobertura += _anexo("fuentes", "Fuentes y criterios", fuentes_html)

    alcance_contrato = alcance_contrato or {}
    total, mapa = alcance_contrato.get("total", 0), modelo["endpoints"]["resumen"]["total"]
    contrato_nota = ""
    if mapa != total:
        contrato_nota = (f'<p class="aviso">El mapa enumera {mapa} fichas y el contrato {total} operaciones. '
                         'Son conteos distintos; revisar la correspondencia antes de interpretar la cobertura.</p>')
    anexos = (_anexo("openapi", "Operaciones del contrato", contrato_html)
              + _anexo("datos-sensibles", "Flujos y datos de terceros", datos)
              + _anexo("cripto", "Inventario criptográfico (CBOM)", cripto_html)
              + _anexo("diagramas", "Diagramas y mapa de endpoints", armar_diagramas(modelo, repo, compacto=True)))
    secciones = [
        _seccion("resumen", "Resumen", "Resultado, alcance y señales prioritarias.", _resumen(item, hallazgos, incompleta, validaciones)),
        _seccion("primeros", "Qué hacer ahora", "Las acciones apuntan a la evidencia; no repiten los hallazgos.",
                 _acciones(hallazgos, incompleta, bool(mapa or total))),
        _seccion("cobertura", "Qué cubrió la evaluación", "Una ejecución finalizada no equivale a un control verificado.", cobertura),
        _seccion("contrato", "Contrato y datos de API", "Separar inventario documental, inferencias y validación en ejecución.",
                 contrato_nota + anexos),
        _seccion("hallazgos", "Inventario consolidado", "Cada regla y causa se explica una vez y conserva sus ubicaciones.",
                 _lista_hallazgos(hallazgos, fichas, validaciones)),
    ]
    pie = (f'<p class="pie-informe">Armado por Omega {e(__version__)} con la evidencia disponible. '
           'Este archivo no carga recursos externos. Puede abrirse sin conexión e imprimirse como PDF.</p>')
    estilo = vistas.ESTILO_BASE + dg.ESTILO_DG + ESTILO_INFORME
    return ('<!doctype html><html lang="es"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}">{MARCA}'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>Informe de seguridad · {e(repo)}</title><style>{estilo}</style></head><body>'
            f'<main class="informe">{portada}{nav}{"".join(secciones)}{pie}</main>'
            f'<script>{SCRIPT}</script></body></html>')
