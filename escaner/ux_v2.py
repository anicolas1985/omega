"""OMEGA v2: interfaz de lectura y navegación para SAE.

No altera el pipeline ni escribe datos. Las métricas proceden de las últimas
fotografías con evidencia por repositorio; no representan riesgo actual ni
cobertura de herramientas sobre productos sin catálogo formal.
Todo HTML externo se escapa; no hay JS ni recursos de terceros.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime
from html import escape
from typing import Callable, Iterable, Mapping
from urllib.parse import quote, urlencode

from .consolidado import Producto

PRIORIDADES = ("P0", "P1", "P2", "P3", "P4")
SECCIONES = {
    "panel": ("Panel de Seguridad", "/v2", "⌂"),
    "productos": ("Productos", "/v2/productos", "▣"),
    "evaluaciones": ("Evaluaciones", "/v2/evaluaciones", "▷"),
    "hallazgos": ("Hallazgos", "/v2/hallazgos", "⚠"),
    "informes": ("Informes", "/v2/informes", "▤"),
    "arquitectura": ("Arquitectura", "/v2/arquitectura", "◇"),
    "controles": ("Biblioteca de controles", "/v2/controles", "▦"),
    "aprobaciones": ("Aprobaciones", "/v2/aprobaciones", "✓"),
    "publicaciones": ("Publicaciones", "/v2/publicaciones", "↥"),
    "administracion": ("Administración", "/v2/administracion", "⚙"),
}
GRUPOS = {
    "Análisis de componentes": ("cdxgen", "trivy-sca", "grype", "osv"),
    "Código y flujo": ("semgrep", "semgrep-datos", "bearer", "bearer-dataflow"),
    "Infraestructura y secretos": ("checkov", "trivy-fs"),
    "Prácticas y comportamiento": ("scorecard", "zizmor", "guarddog", "presidio-pii"),
}


def e(obj: object) -> str:
    return escape(str(obj), quote=True)


def enlace_corrida(rel: object, extra: str = "") -> str:
    return "/corrida" + "?" + urlencode({"i": str(rel)}) + extra


def _primero(valor: object, defecto: str = "—") -> str:
    return str(valor).strip() if isinstance(valor, str) and valor.strip() else defecto


def mostrar_fecha(valor: object) -> str:
    if not isinstance(valor, str) or not valor:
        return "Sin fecha"
    try:
        momento = datetime.fromisoformat(valor.replace("Z", "+00:00"))
        return momento.strftime("%d/%m/%Y · %H:%M")
    except ValueError:
        return "Fecha no determinada"


def _conteo(resumen: Mapping) -> dict[str, int]:
    c = resumen.get("conteo", {})
    if not isinstance(c, dict):
        c = {}
    resultado = {}
    for p in PRIORIDADES:
        v = c.get(p, 0)
        resultado[p] = max(0, v) if isinstance(v, int) and not isinstance(v, bool) else 0
    return resultado


def _resumen_valido(r: object) -> bool:
    return isinstance(r, dict) and isinstance(r.get("hallazgos"), list) and isinstance(r.get("conteo"), dict)


def preparar_datos(corridas: Iterable[dict], repos: Iterable[str],
                   cargar_resumen: Callable[[str], dict | None],
                   productos: Mapping[str, Producto] | None = None) -> dict:
    """Toma solo datos disponibles. No inventa productos ni componentes.
    
    Si una corrida posterior falla, el dashboard conserva la última fotografía
    completa verificable, pero alerta de la falla y nunca afirma que es actual.
    """
    productos = productos or {}
    corridas = [c for c in corridas if isinstance(c, dict)]
    conocidos = {r for r in repos if isinstance(r, str) and r.strip()}
    conocidos.update(c["repo"] for c in corridas if isinstance(c.get("repo"), str) and c["repo"])
    latest_event = {}
    fotos = {}
    for c in corridas:  # leer_corridas entrega reciente -> antigua
        nombre = c.get("repo")
        if not isinstance(nombre, str) or not nombre:
            continue
        latest_event.setdefault(nombre, c)
        rel = c.get("informe")
        if nombre in fotos or not isinstance(rel, str) or not rel:
            continue
        resumen = cargar_resumen(rel)
        if not _resumen_valido(resumen):
            continue
        registros = resumen.get("carriles")
        incompleta = (None if not isinstance(registros, list) or not registros else
                      any(not isinstance(t, dict) or t.get("estado") not in ("ok", "omitido")
                          for t in registros))
        producto = productos.get(nombre)
        # No usar el nombre de repo como si fuera un producto formal.
        if producto is None and isinstance(nombre, str):
            # Soportar convención de sub-repos con mapeo heredado como versión anterior.
            candidatos = [(clave, p) for clave, p in productos.items()
                          if nombre.startswith(clave + "-")]
            if candidatos:
                producto = max(candidatos, key=lambda x: len(x[0]))[1]
        fotos[nombre] = {
            "repo": nombre,
            "producto": producto.nombre if producto else None,
            "responsable": producto.responsable if producto else "",
            "rel": rel,
            "fecha": _primero(c.get("inicio"), ""),
            "estado": _primero(c.get("resultado"), "no determinado"),
            "conteo": _conteo(resumen),
            "hallazgos": [h for h in resumen["hallazgos"] if isinstance(h, dict)],
            "incompleta": incompleta,
            "meta": resumen.get("meta") if isinstance(resumen.get("meta"), dict) else {},
        }
    suma = Counter()
    for f in fotos.values():
        suma.update(f["conteo"])
    pendientes = sorted(conocidos - fotos.keys())
    recientes = sorted(fotos.values(), key=lambda f: f["fecha"], reverse=True)
    reportes = [c for c in corridas if isinstance(c.get("informe"), str) and c.get("informe")]
    fallos = [c for repo, c in latest_event.items() if c.get("resultado") != "ok"]
    sin_producto = sum(1 for f in fotos.values() if f["producto"] is None)
    criticos = sorted((f for f in fotos.values() if f["conteo"]["P0"] > 0),
                      key=lambda f: -f["conteo"]["P0"])
    parciales = [f for f in fotos.values() if f["incompleta"] is True]
    return {
        "corridas": corridas, "conocidos": sorted(conocidos), "fotos": fotos,
        "ultimas": recientes, "eventos": latest_event, "reportes": reportes,
        "conteo": {k: suma[k] for k in PRIORIDADES},
        "pendientes": pendientes, "fallos": fallos,
        "sin_producto": sin_producto, "criticos": criticos, "parciales": parciales,
        "completas": sum(f["incompleta"] is False for f in fotos.values()),
        "no_verificadas": sum(f["incompleta"] is None for f in fotos.values()),
    }


def _tag(texto: str, clase: str = "") -> str:
    return f'<span class="tag {e(clase)}">{e(texto)}</span>'


def _panel(titulo: str, cuerpo: str, enlace: str = "", texto: str = "Ver todo") -> str:
    link = f'<a href="{e(enlace)}">{e(texto)} →</a>' if enlace else ""
    return f'<section class="panel"><div class="panel-heading"><h2>{e(titulo)}</h2>{link}</div>{cuerpo}</section>'


def _vacio(titulo: str, texto: str) -> str:
    return f'<div class="empty"><strong>{e(titulo)}</strong>{e(texto)}</div>'


def _cabecera(titulo: str, bajada: str, acciones: str = "") -> str:
    return (f'<div class="page-header"><div><h1>{e(titulo)}</h1>'
            f'<p>{e(bajada)}</p></div><div class="header-actions">{acciones}</div></div>')


def _boton(texto: str, href: str, primario: bool = False, chico: bool = False) -> str:
    return (f'<a class="btn{" primary" if primario else ""}{" small" if chico else ""}" '
            f'href="{e(href)}">{e(texto)}</a>')


def _tabla(cabeceras: tuple[str, ...], filas: list[str], vacio: str) -> str:
    if not filas:
        return _vacio("Sin registros", vacio)
    return ('<div class="tabla-scroll"><table><thead><tr>'
            + "".join(f'<th scope="col">{e(x)}</th>' for x in cabeceras)
            + '</tr></thead><tbody>' + "".join(filas) + '</tbody></table></div>')


def _estado(c: Mapping) -> str:
    estado = c.get("resultado")
    if estado == "ok":
        return _tag("Terminada", "ok")
    if estado in ("fallo", "error", "fallida"):
        return _tag("Fallida", "fail")
    return _tag("No confirmada", "wait")


def _badges(conteo: Mapping) -> str:
    return " ".join(_tag(f"{p} · {conteo.get(p, 0)}", p.lower())
                    for p in ("P0", "P1", "P2") if conteo.get(p, 0)) or _tag("Sin P0–P2 detectados", "wait")


def _eje_prioridades(conteo: Mapping) -> str:
    """Gráfico SVG puramente declarativo, valores construidos a partir de snapshots."""
    maximo = max((conteo.get(p, 0) for p in PRIORIDADES), default=0)
    if not maximo:
        return _vacio("Sin distribución disponible", "Se mostrará cuando exista una fotografía con hallazgos.")
    colores = {"P0": "#ff5a6b", "P1": "#ffab4d", "P2": "#efd44e", "P3": "#23cd8b", "P4": "#59b4ff"}
    barras = []
    for idx, p in enumerate(PRIORIDADES):
        valor = conteo.get(p, 0)
        y = 14 + idx * 39
        ancho = int(290 * valor / maximo) if maximo else 0
        barras.append(f'<text class="chart-label" x="6" y="{y+17}">{p}</text>'
                     f'<rect x="39" y="{y}" width="290" height="24" rx="5" fill="#243149"/>'
                     f'<rect x="39" y="{y}" width="{ancho}" height="24" rx="5" fill="{colores[p]}"/>'
                     f'<text class="chart-label" x="340" y="{y+17}">{valor}</text>')
    return ('<svg class="chart" viewBox="0 0 380 215" role="img" '
            'aria-label="Distribución de hallazgos de la última evaluación disponible por repositorio">'
            + "".join(barras) + '</svg>'
            '<div class="smallmuted">Conteo por prioridad de tratamiento, no evolución temporal del riesgo.</div>')


def _dona(evaluados: int, conocidos: int) -> str:
    if conocidos <= 0:
        return _vacio("Cobertura sin base", "Todavía no hay repositorios registrados para calcular el indicador.")
    proporcion = max(0, min(1, evaluados / conocidos))
    pct = round(proporcion * 100)
    longitud = round(502.65 * proporcion, 1)
    grafico = (f'<svg class="donut" viewBox="0 0 200 200" role="img" '
               f'aria-label="{evaluados} de {conocidos} repositorios con fotografía; {pct} por ciento">'
               '<circle cx="100" cy="100" r="80" fill="none" stroke="#3b4865" stroke-width="22"/>'
               f'<circle cx="100" cy="100" r="80" fill="none" stroke="#23cd8b" stroke-width="22" '
               f'stroke-dasharray="{longitud} 502.65" transform="rotate(-90 100 100)"/>'
               f'<text class="donut-number" x="100" y="104">{pct}%</text>'
               '<text class="donut-desc" x="100" y="125">con fotografía</text></svg>')
    leyenda = (f'<div class="donut-legend"><span>Con evaluación <strong>{evaluados}</strong></span>'
               f'<span>Sin evaluación <strong>{conocidos-evaluados}</strong></span>'
               f'<span>Repos conocidos <strong>{conocidos}</strong></span></div>')
    return (f'<div class="donut-wrap">{grafico}{leyenda}</div>'
            '<p class="mini-guide">Mide repositorios con resultados, no cobertura efectiva de controles.</p>')


def _alertas(datos: dict) -> str:
    avisos = []
    for f in datos["criticos"][:2]:
        n = f["conteo"]["P0"]
        avisos.append(("critico", f"{n} hallazgo(s) P0 en {_primero(f['repo'])}",
                       "La prioridad de tratamiento exige revisión; no acredita explotación del componente."))
    for f in datos["parciales"][:2]:
        avisos.append(("aviso", f"Cobertura de herramientas incompleta en {_primero(f['repo'])}",
                       "La última fotografía no incluye todas las verificaciones previstas."))
    if datos["fallos"]:
        avisos.append(("aviso", f"{len(datos['fallos'])} repositorio(s) con última corrida no exitosa",
                       "Revisar el historial para determinar la causa."))
    if datos["pendientes"]:
        avisos.append(("info", f"{len(datos['pendientes'])} repositorio(s) sin evaluación disponible",
                       "No se puede inferir ausencia de vulnerabilidades."))
    if datos["sin_producto"]:
        avisos.append(("info", f"{datos['sin_producto']} repositorio(s) sin producto declarado",
                       "El catálogo requiere asignación manual de SAE."))
    if not avisos:
        return _vacio("No hay alertas calculables", "Esta vista solo muestra evidencia registrada; no implica ausencia de riesgo.")
    return "".join(f'<div class="alerta"><span class="alert-icon {e(c)}" aria-hidden="true">'
                   f'{"!" if c != "info" else "i"}</span><div><strong>{e(t)}</strong>'
                   f'<p>{e(n)}</p></div></div>' for c, t, n in avisos[:4])


def _tabla_ultimas(datos: dict, cantidad: int = 7) -> str:
    filas = []
    for f in datos["ultimas"][:cantidad]:
        rel = enlace_corrida(f["rel"])
        producto = f["producto"] or "Sin producto asignado"
        cobertura = ("Parcial" if f["incompleta"] else
                     "Verificada en carriles" if f["incompleta"] is False else "No determinada")
        filas.append('<tr>'
                     f'<td><a href="{e(rel)}"><strong>{e(f["repo"])}</strong></a>'
                     f'<span class="minor">{e(producto)}</span></td>'
                     f'<td>{_tag(cobertura, "wait" if f["incompleta"] is None else ("fail" if f["incompleta"] else "ok"))}</td>'
                     f'<td>{_badges(f["conteo"])}</td>'
                     f'<td>{e(mostrar_fecha(f["fecha"]))}</td>'
                     f'<td>{_boton("Abrir",rel,chico=True)}</td></tr>')
    return _tabla(("Repositorio / Producto", "Cobertura", "Hallazgos", "Última foto", ""), filas,
                  "Todavía no hay evaluaciones con resultados verificables.")


def _grafico_arquitectura(datos: dict) -> str:
    agrupados = {}
    for f in datos["ultimas"]:
        agrupados.setdefault(f["producto"] or "Sin asignar", []).append(f)
    if not agrupados:
        return _vacio("Sin arquitectura registrada", "Todavía no hay repositorios evaluados para relacionar.")
    producto, fotos = sorted(agrupados.items(), key=lambda x: -len(x[1]))[0]
    nodos = "".join(f'<a class="graph-node" href="{e(enlace_corrida(f["rel"],"&amp;"))}">{e(f["repo"])}</a>'
                    for f in fotos[:3])
    return ('<div class="graph">'
            f'<div class="graph-node">{e(producto)}</div>'
            '<div class="graph-arrow" aria-hidden="true">→</div>'
            f'<div class="graph-nodes">{nodos}</div></div>'
            '<p class="mini-guide">Relación de catálogo, no topología de ejecución ni límite de confianza validado.</p>')


def vista_panel(datos: dict) -> str:
    conocidos = len(datos["conocidos"])
    evaluados = len(datos["fotos"])
    total = sum(datos["conteo"].values())
    acciones = _boton("Últimos 30 días: sin filtro", "/v2/evaluaciones") + _boton("+ Nueva evaluación", "/unico", True)
    cab = _cabecera("Panel de Seguridad", "Últimas fotografías de seguridad disponibles para el portfolio de software.", acciones)
    kpis = [
        ("p0", "!", "Hallazgos P0", datos["conteo"]["P0"], "Último resultado conocido, no riesgo vigente."),
        ("p1", "!", "Hallazgos P1", datos["conteo"]["P1"], "Prioridad de tratamiento, no severidad."),
        ("", "▣", "Repositorios con fotografía", f"{evaluados} / {conocidos}" if conocidos else "—",
         "No incluye repos desconocidos."),
        ("cov", "✓", "Corridas con cobertura completa", f"{datos['completas']} / {evaluados}" if evaluados else "—",
         "Según estados declarados por motores."),
    ]
    tarjetas = "".join(f'<div class="kpi {clase}"><div class="kpi-icon" aria-hidden="true">{e(ico)}</div>'
                       f'<div><div class="label">{e(titulo)}</div><div class="value">{e(valor)}</div>'
                       f'<div class="sub">{e(nota)}</div></div></div>' for clase, ico, titulo, valor, nota in kpis)
    analitica = ('<div class="row analytics">'
                 + _panel("Distribución de prioridades", _eje_prioridades(datos["conteo"]))
                 + _panel("Cobertura de repositorios", _dona(evaluados, conocidos))
                 + _panel("Alertas de la última fotografía", _alertas(datos), "/v2/hallazgos", "Ver hallazgos")
                 + '</div>')
    recientes = (_panel("Evaluaciones recientes", _tabla_ultimas(datos, 5),
                        "/v2/evaluaciones", "Ver historial")
                + _panel("Contexto de arquitectura", _grafico_arquitectura(datos),
                         "/v2/arquitectura", "Ver arquitectura"))
    acciones_rapidas = '<div class="panel quick"><h2>Accesos rápidos</h2>' + "".join(
        _boton(t, l) for t, l in (("Productos", "/v2/productos"), ("Nueva evaluación", "/unico"),
                                 ("Informes", "/v2/informes"), ("Arquitectura", "/v2/arquitectura"),
                                 ("Controles", "/v2/controles"), ("Aprobaciones", "/v2/aprobaciones"))) + '</div>'
    aviso = (f'<div class="aviso-global">Se muestran {e(total)} hallazgos de las últimas fotografías '
             'disponibles por repositorio. <strong>No equivale al riesgo actual del Banco</strong>: '
             'puede haber cambios de código, inteligencia nueva, cobertura incompleta o componentes sin catalogar.</div>')
    return cab + aviso + f'<div class="grid-kpis">{tarjetas}</div>' + analitica + '<div class="row bottom">' + recientes + '</div>' + acciones_rapidas


def vista_productos(datos: dict) -> str:
    grupos: dict[str, list[dict]] = {}
    for f in datos["ultimas"]:
        grupos.setdefault(f["producto"] or "Sin asignar a producto", []).append(f)
    filas = []
    for nombre, repos in sorted(grupos.items()):
        p0 = sum(f["conteo"]["P0"] for f in repos)
        p1 = sum(f["conteo"]["P1"] for f in repos)
        parcial = sum(f["incompleta"] is True for f in repos)
        enlaces = ", ".join(f'<a href="{e(enlace_corrida(f["rel"]))}">{e(f["repo"])}</a>'
                            for f in repos[:5])
        if len(repos) > 5:
            enlaces += f" y {len(repos)-5} más"
        filas.append('<tr>' + f'<td><strong>{e(nombre)}</strong>'
                     f'<span class="minor">{len(repos)} repo(s) con fotografía</span></td>'
                     f'<td>{enlaces}</td><td>{_tag(str(p0)+" P0", "p0")} {_tag(str(p1)+" P1", "p1")}</td>'
                     f'<td>{_tag(str(parcial)+" parcial(es)", "fail" if parcial else "ok")}</td></tr>')
    vacio = "El catálogo de productos no contiene fotografías disponibles."
    note = _vacio("Componentes todavía sin catalogar", "OMEGA 1.5.6 conoce repositorios y productos opcionales, pero no una jerarquía formal de componentes. No inventamos esa relación.")
    return (_cabecera("Productos digitales", "Inventario vinculado a evaluaciones disponibles.",
                      _boton("Administrar repositorios", "/repos"))
            + _panel("Productos y repositorios", _tabla(("Producto", "Repositorios", "Prioridades", "Cobertura"), filas, vacio))
            + '<div class="row" style="margin-top:16px"></div>' + note)


def vista_evaluaciones(datos: dict, consulta: dict) -> str:
    q = str(consulta.get("q", ""))[:100].strip().lower()
    eventos = [c for c in datos["corridas"] if q in str(c.get("repo", "")).lower()][:100]
    filas = []
    for c in eventos:
        repo = str(c.get("repo") or "No informado")
        rel = c.get("informe")
        if isinstance(rel, str) and rel:
            acceso = _boton("Abrir evaluación", enlace_corrida(rel), chico=True)
        elif isinstance(c.get("log"), str) and c["log"]:
            acceso = _boton("Ver log", "/log?" + urlencode({"f":c["log"]}), chico=True)
        else:
            acceso = "Sin informe"
        filas.append('<tr>' + f'<td>{e(mostrar_fecha(c.get("inicio")))}</td><td><strong>{e(repo)}</strong></td>'
                     f'<td>{e(_primero(c.get("motivo"),"—"))}</td><td>{_estado(c)}</td><td>{acceso}</td></tr>')
    filtro = ('<form class="filters" method="get" action="/v2/evaluaciones">'
              f'<label class="filter-label" for="evaluaciones-q">Filtrar repositorio</label>'
              f'<input id="evaluaciones-q" name="q" type="search" value="{e(q)}" placeholder="Buscar...">'
              '<button class="btn" type="submit">Buscar</button></form>')
    return (_cabecera("Evaluaciones", "Historial de ejecuciones, diferenciando fallas y fotografías disponibles.",
                      _boton("+ Nueva evaluación", "/unico", True))
            + filtro + _panel("Últimas ejecuciones", _tabla(("Fecha", "Repositorio", "Origen", "Estado", "Acción"),
                                                             filas, "Todavía no existen ejecuciones registradas.")))


def vista_hallazgos(datos: dict, consulta: dict) -> str:
    prioridad = str(consulta.get("p", ""))[:2].upper()
    if prioridad not in PRIORIDADES:
        prioridad = ""
    q = str(consulta.get("q", ""))[:100].lower().strip()
    encontrados = []
    for f in datos["ultimas"]:
        for h in f["hallazgos"]:
            titulo = str(h.get("titulo", ""))
            rule = str(h.get("regla", ""))
            path = str(h.get("archivo") or h.get("paquete") or "")
            if prioridad and h.get("prioridad") != prioridad:
                continue
            if q and q not in (f["repo"] + " " + titulo + " " + rule + " " + path).lower():
                continue
            encontrados.append((f, h))
    orden = {p: idx for idx, p in enumerate(PRIORIDADES)}
    encontrados.sort(key=lambda x: (orden.get(x[1].get("prioridad"), 99), x[0]["repo"], str(x[1].get("titulo"))))
    filas = []
    for f, h in encontrados[:200]:
        p = h.get("prioridad", "—")
        filas.append('<tr>' + f'<td>{_tag(str(p), str(p).lower())}</td>'
                     f'<td><strong>{e(_primero(h.get("titulo")))}</strong><span class="minor">{e(_primero(h.get("regla")))}</span></td>'
                     f'<td>{e(f["repo"])}</td><td>{e(_primero(h.get("archivo") or h.get("paquete")))}</td>'
                     f'<td>{_boton("Evidencia", enlace_corrida(f["rel"]), chico=True)}</td></tr>')
    opciones = '<option value="">Todas las prioridades</option>' + "".join(
        f'<option value="{p}"{" selected" if prioridad == p else ""}>{p}</option>' for p in PRIORIDADES)
    filtros = ('<form class="filters" action="/v2/hallazgos" method="get">'
               f'<label class="filter-label" for="hallazgos-p">Prioridad</label><select name="p" id="hallazgos-p">{opciones}</select>'
               f'<label class="filter-label" for="hallazgos-q">Buscar</label><input name="q" id="hallazgos-q" '
               f'type="search" value="{e(q)}" placeholder="Regla, archivo o repo">'
               '<button class="btn" type="submit">Aplicar filtros</button></form>')
    nota = (f'<p class="mini-guide">Se muestran {min(len(encontrados), 200)} de {len(encontrados)} hallazgos '
            'de las últimas fotografías por repositorio. No hay deduplicación transversal entre repositorios.</p>')
    return (_cabecera("Hallazgos", "Prioridades técnicas para investigar y tratar. La aceptación del riesgo corresponde a su dueño.")
            + filtros + _panel("Hallazgos con evidencia", _tabla(("Prioridad", "Hallazgo", "Repositorio", "Ubicación", ""),
                                                                filas, "No hay hallazgos para los filtros seleccionados."))
            + nota)


def vista_informes(datos: dict) -> str:
    filas = []
    for f in datos["ultimas"]:
        url = f"/ver/informes/{quote(f['rel'], safe='/')}/informe.html"
        filas.append('<tr>' + f'<td><strong>{e(f["repo"])}</strong><span class="minor">{e(f["producto"] or "Sin producto asignado")}</span></td>'
                     f'<td>{e(mostrar_fecha(f["fecha"]))}</td><td>{_badges(f["conteo"])}</td>'
                     f'<td>{_boton("Informe actual", url, chico=True)}</td></tr>')
    explicacion = ('<div class="policy-note">Los informes disponibles son los generados por OMEGA 1.5.6. '
                   'La separación Ejecutivo / Técnico / Remediación y el circuito Borrador → Aprobación SAE → '
                   'Publicación están pendientes. Ninguno de estos informes figura como aprobado por SAE.</div>')
    return (_cabecera("Informes", "Acceso a informes realmente disponibles, con su fecha y repositorio.")
            + explicacion + _panel("Últimos informes disponibles",
                                 _tabla(("Repositorio / Producto", "Fecha", "Prioridades", ""), filas,
                                        "Todavía no hay informes disponibles.")))


def vista_arquitectura(datos: dict) -> str:
    filas = []
    for f in datos["ultimas"]:
        link = "/corrida/diagramas?" + urlencode({"i":f["rel"]})
        filas.append('<tr>' + f'<td><strong>{e(f["repo"])}</strong></td>'
                     f'<td>{e(f["producto"] or "Sin producto asignado")}</td>'
                     f'<td>{e(mostrar_fecha(f["fecha"]))}</td>'
                     f'<td>{_boton("Explorar arquitectura detectada", link, chico=True)}</td></tr>')
    note = ('<div class="policy-note">Los diagramas existentes son inferencias a partir del código, '
            'no arquitecturas aprobadas. El editor estructurado con procedencia '
            '(detectado / inferido / validado / no determinado) todavía no está implementado.</div>')
    return (_cabecera("Arquitectura", "Exploración de componentes detectados y relaciones inferidas.")
            + note + _panel("Evaluaciones con diagrama", _tabla(("Repositorio", "Producto", "Fotografía", ""),
                                                              filas, "No hay arquitecturas derivadas de evaluaciones.")))


def vista_controles(datos: dict) -> str:
    filas = []
    ultimas = datos["ultimas"]
    for categoria, nombres in GRUPOS.items():
        usados = set()
        for f in ultimas:
            # Solo hay evidencia en la fotografía; el detalle está en la vista de corrida.
            usados.update(str(x.get("nombre")) for x in f.get("carriles", []) if isinstance(x, dict))
        filas.append('<tr>' + f'<td><strong>{e(categoria)}</strong></td>'
                     f'<td>{e(", ".join(nombres))}</td><td>{_tag("Catálogo de referencia", "wait")}</td></tr>')
    return (_cabecera("Biblioteca de controles", "Capacidades de análisis previstas y evidencia disponible.")
            + '<div class="policy-note">Los motores que figuran aquí no están necesariamente habilitados, '
              'actualizados ni ejecutados. Consultá el detalle de cada corrida antes de afirmar cobertura.</div>'
            + _panel("Capacidades del escáner", _tabla(("Categoría", "Motores", "Estado"), filas, "Sin capacidades.")))


def vista_administracion(datos: dict) -> str:
    filas = [("Iniciar evaluación", "Crear una solicitud de análisis en la interfaz operativa", "/unico"),
             ("Programación", "Administrar escaneos periódicos", "/"),
             ("Repositorios", "Importar, revisar y asignar repositorios", "/repos"),
             ("Colecciones", "Organizar conjuntos de repositorios", "/colecciones"),
             ("Ajustes", "Configuración existente de OMEGA", "/ajustes"),
             ("Historial de ejecuciones", "Inspeccionar logs y estados técnicos", "/historial")]
    items = "".join(f'<div class="summary-item"><div><strong>{e(a)}</strong>'
                    f'<div class="smallmuted">{e(b)}</div></div>{_boton("Abrir",c,chico=True)}</div>'
                    for a,b,c in filas)
    return (_cabecera("Administración", "Operación de OMEGA y accesos al sistema actual.")
            + '<div class="policy-note">Las acciones operativas todavía abren la interfaz 1.5.6. '
              'La UX v2 es de lectura y navegación; no reemplaza permisos, autenticación ni flujos de ejecución.</div>'
            + _panel("Funciones operativas", f'<div class="summary-list">{items}</div>'))


def vista_pendiente(titulo: str, detalle: str) -> str:
    return (_cabecera(titulo, "Espacio previsto en la experiencia OMEGA v2.")
            + _panel("En desarrollo", _vacio("Todavía no implementado", detalle))
            + '<p class="mini-guide">No se muestran cantidades, aprobaciones ni publicaciones simuladas.</p>')


def renderizar(datos: dict, seccion: str = "panel", consulta: dict | None = None, version: str = "") -> str:
    if seccion not in SECCIONES:
        raise ValueError("sección inexistente")
    consulta = consulta or {}
    contenido = {
        "panel": lambda: vista_panel(datos),
        "productos": lambda: vista_productos(datos),
        "evaluaciones": lambda: vista_evaluaciones(datos, consulta),
        "hallazgos": lambda: vista_hallazgos(datos, consulta),
        "informes": lambda: vista_informes(datos),
        "arquitectura": lambda: vista_arquitectura(datos),
        "controles": lambda: vista_controles(datos),
        "aprobaciones": lambda: vista_pendiente("Aprobaciones SAE", "El circuito de revisión y aprobación de informes no existe en OMEGA 1.5.6."),
        "publicaciones": lambda: vista_pendiente("Publicaciones", "El versionado inmutable y la publicación aprobada por SAE están pendientes."),
        "administracion": lambda: vista_administracion(datos),
    }[seccion]()
    titulo = SECCIONES[seccion][0]
    n_p0 = datos["conteo"]["P0"]
    nav = []
    for clave, (nombre, href, icono) in SECCIONES.items():
        if clave == "administracion":
            nav.append('<div class="seccion-nav">Gestión</div>')
        if clave == "productos":
            nav.append('<div class="seccion-nav">Portafolio</div>')
        etiqueta = f'<span class="nav-aviso">{n_p0}</span>' if clave == "hallazgos" and n_p0 else ""
        actual = ' aria-current="page"' if clave == seccion else ""
        nav.append(f'<a class="navlink{" activo" if clave == seccion else ""}" href="{href}"{actual}>'
                   f'<span class="navicon" aria-hidden="true">{e(icono)}</span>{e(nombre)}{etiqueta}</a>')
    top_nav = ('<a class="top-tab activo" href="/v2">◇ Seguridad</a>'
               '<a class="top-tab" href="/v2/administracion">⚙ Administración</a>')
    if seccion == "administracion":
        top_nav = ('<a class="top-tab" href="/v2">◇ Seguridad</a>'
                   '<a class="top-tab activo" href="/v2/administracion">⚙ Administración</a>')
    buscar = ('<form class="buscador-top" action="/v2/hallazgos" method="get" role="search">'
              '<label for="buscador-global" class="smallmuted">Buscar</label>'
              '<input id="buscador-global" type="search" name="q" maxlength="100" '
              'placeholder="Hallazgo, repositorio o regla..." aria-label="Buscar hallazgos">'
              '</form>')
    layout = ('<!doctype html><html lang="es-AR"><head><meta charset="utf-8">'
              '<meta name="viewport" content="width=device-width, initial-scale=1">'
              f'<title>{e(titulo)} · OMEGA v2</title>'
              '<link rel="stylesheet" href="/v2/estilo.css"></head><body>'
              '<header class="barra-top"><a class="brand" href="/v2" aria-label="OMEGA v2, inicio">'
              '<span class="brand-mark" aria-hidden="true">Ω</span><span><span class="brand-name">OMEGA <small>v2</small></span>'
              '<span class="brand-sub">Plataforma de seguridad de software</span></span></a>'
              f'<nav class="top-tabs" aria-label="Áreas">{top_nav}</nav>{buscar}'
              '<div class="contexto"><span class="capsula">Vista previa · SAE</span>'
              '<span aria-label="Versión de origen">Origen: ' + e(version or "OMEGA") + '</span></div></header>'
              '<div class="shell"><aside class="lateral" aria-label="Navegación principal">'
              + "".join(nav)
              + '<div class="sidefoot"><strong><span class="punto"></span>Vista previa en Git</strong>'
                '<p>Lectura de fotografías existentes. Sin datos ilustrativos.</p></div></aside>'
              f'<main id="contenido">{contenido}'
              '<footer>OMEGA v2 · Interfaz de evaluación técnica · No representa aprobación ni aceptación de riesgo.</footer>'
              '</main></div></body></html>')
    return layout
