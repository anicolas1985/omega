from __future__ import annotations

from dataclasses import dataclass

from .consolidado import FilaProducto, contar_niveles
from .html_comun import (CABECERAS_HALLAZGO, JS_FILTRO, Html, atributos_hallazgo, avisos, buscador, e, fila_hallazgo,
                         insignia, pagina, selector, tabla, tarjetas)
from .modelo import (ETIQUETA_SEVERIDAD, ETIQUETA_TIPO, PRIORIDADES, SEVERIDADES, Hallazgo, ResultadoCarril,
                     motivo_incompleta)
from .priorizacion import (NIVELES, REGLAS_NIVEL, REGLAS_PRIORIDAD, contar_por_prioridad, contar_tipo_por_columna,
                           explicar_nivel, nivel_riesgo)

LIMITE_FILAS_REPO = 5000
LIMITE_FILAS_GLOBAL = 10000
PRIMEROS_A_ATENDER = 25


@dataclass(frozen=True)
class DatosInforme:
    repo: str
    producto: str
    metadata: dict
    hallazgos: list[Hallazgo]
    carriles: list[ResultadoCarril]
    avisos: list[str]
    tiene_diagramas: bool


def _matriz(hallazgos: list[Hallazgo], columna: str, valores: tuple[str, ...], rotulos: dict[str, str] | None = None) -> str:
    matriz = contar_tipo_por_columna(hallazgos, columna, valores)
    filas = []
    for tipo, etiqueta in ETIQUETA_TIPO.items():
        if tipo in matriz:
            conteo = matriz[tipo]
            filas.append([etiqueta, *(conteo[v] or "" for v in valores), sum(conteo.values())])
    totales = [sum(matriz[t][v] for t in matriz) for v in valores]
    filas.append([Html("<strong>Total</strong>"), *totales, sum(totales)])
    cabeceras = ["Tipo", *((rotulos or {}).get(v, v) for v in valores), "Total"]
    return tabla(cabeceras, filas, numericas=frozenset(range(1, len(valores) + 2)))


def _listado(hallazgos: list[Hallazgo], ident: str, limite: int, con_producto: dict[int, str] | None = None) -> str:
    visibles = hallazgos[:limite]
    cabeceras = list(CABECERAS_HALLAZGO)
    filas, atributos = [], []
    for h in visibles:
        fila = fila_hallazgo(h)
        attrs = atributos_hallazgo(h)
        if con_producto is not None:
            producto = con_producto[id(h)]
            fila.insert(0, producto)
            attrs["producto"] = producto
        filas.append(fila)
        atributos.append(attrs)
    if con_producto is not None:
        cabeceras.insert(0, "Producto")
    nota = ""
    if len(hallazgos) > limite:
        nota = f'<p class="tenue">Se muestran {limite} de {len(hallazgos)}. El detalle completo está en hallazgos.json.</p>'
    return tabla(cabeceras, filas, ident=ident, atributos=atributos) + nota


def _filtros(ident: str, hallazgos: list[Hallazgo], productos: list[str] | None = None) -> str:
    tipos = [ETIQUETA_TIPO[t] for t in ETIQUETA_TIPO if any(h.tipo == t for h in hallazgos)]
    partes = [selector(ident, "prioridad", "Prioridad", PRIORIDADES), selector(ident, "tipo", "Tipo", tipos)]
    if productos:
        partes.insert(0, selector(ident, "producto", "Producto", productos))
    partes.append(buscador(ident))
    return f'<div class="filtros solo-pantalla">{"".join(partes)}</div>'


def _cobertura(carriles: list[ResultadoCarril]) -> str:
    filas = []
    for c in sorted(carriles, key=lambda c: c.nombre):
        clase = "ok" if c.completo else "mal"
        filas.append([c.nombre, Html(f'<span class="{clase}">{e(c.estado)}</span>'), c.duracion_s or "", c.motivo])
    return tabla(["Carril", "Estado", "Duración (s)", "Detalle"], filas, numericas=frozenset({2}))


def _resumen_prioridades(hallazgos: list[Hallazgo]) -> str:
    conteo = contar_por_prioridad(hallazgos)
    nuevos = sum(h.nuevo for h in hallazgos)
    pares = [(p, conteo[p], f"borde-{p}") for p in PRIORIDADES]
    pares += [("Total", len(hallazgos), ""), ("Nuevos", nuevos, "")]
    return tarjetas(pares)


def render_informe_repo(datos: DatosInforme) -> str:
    meta = datos.metadata
    hallazgos = datos.hallazgos
    nivel = nivel_riesgo(hallazgos)
    incompleta = any(not c.completo for c in datos.carriles)
    avisos_todos = list(datos.avisos)
    if incompleta:
        avisos_todos.insert(0, f"Cobertura incompleta: {motivo_incompleta(datos.carriles)}. "
                               f"Que algo no aparezca no significa que no exista; el detalle está en Cobertura.")

    primeros = [h for h in hallazgos if h.prioridad in ("P0", "P1", "P2")][:PRIMEROS_A_ATENDER]
    boton = '<p class="solo-pantalla"><a class="boton" href="diagramas.html">Ver diagramas</a></p>' if datos.tiene_diagramas else ""
    bases = meta.get("bases") or {}

    cuerpo = [
        f"<h1>Informe de seguridad — {e(datos.repo)}</h1>",
        f'<div class="meta">Producto: <strong>{e(datos.producto)}</strong> · Commit <code>{e(meta.get("commit") or "—")}</code>'
        f' · Rama {e(meta.get("rama") or "—")} · {e(meta.get("fin", ""))[:19]} UTC · escáner {e(meta.get("version_escaner", ""))}</div>',
        boton,
        avisos(avisos_todos),
        "<h2>Resumen ejecutivo</h2>",
        f"<p>Nivel de riesgo: {insignia(nivel)} — {e(explicar_nivel(hallazgos))}"
        f'{" · cobertura <strong>Incompleta</strong>" if incompleta else ""}</p>',
        _resumen_prioridades(hallazgos),
        "<h3>Tipo de hallazgo por prioridad</h3>",
        _matriz(hallazgos, "prioridad", PRIORIDADES),
        "<h3>Tipo de hallazgo por criticidad</h3>",
        _matriz(hallazgos, "severidad", SEVERIDADES, ETIQUETA_SEVERIDAD),
        '<div class="detalle">',
        "<h2>Lo primero a atender</h2>",
        tabla(CABECERAS_HALLAZGO, [fila_hallazgo(h) for h in primeros]) if primeros else "<p>No hay hallazgos P0, P1 ni P2.</p>",
        "<h2>Todos los hallazgos</h2>",
        _filtros("tabla-hallazgos", hallazgos),
        _listado(hallazgos, "tabla-hallazgos", LIMITE_FILAS_REPO),
        "<h2>Cobertura del escaneo</h2>",
        _cobertura(datos.carriles),
        "<h2>Fuentes</h2>",
        tabla(["Fuente", "Estado"], [
            ["Base de Trivy", bases.get("trivy") or "sin dato"],
            ["Base de Grype", bases.get("grype") or "sin dato"],
            ["KEV (CISA)", meta.get("fuente_kev", "")],
            ["EPSS (FIRST)", meta.get("fuente_epss", "")],
            ["Paquetes de Semgrep", ", ".join(meta.get("paquetes_semgrep") or [])],
        ]),
        "<h2>Cómo se prioriza</h2>",
        tabla(["Prioridad", "Criterio"], [[insignia(p), c] for p, c in REGLAS_PRIORIDAD]),
        "</div>",
    ]
    return pagina(f"Informe — {datos.repo}", cuerpo, JS_FILTRO)


def render_consolidado(filas: list[FilaProducto], fecha: str, version: str, avisos_extra: list[str]) -> str:
    niveles = contar_niveles(filas)
    cabeceras = ["Producto", "Responsable", "Nivel", *PRIORIDADES, "Total", "Qué explica el nivel", "Tendencia",
                 "Último escaneo", "Cobertura", "Repos"]
    tabla_productos = tabla(
        cabeceras,
        [[f.producto, f.responsable, insignia(f.nivel), *(f.conteo[p] for p in PRIORIDADES), f.total, f.motivo,
          f.tendencia, f.ultimo_escaneo, f.cobertura, ", ".join(f.repos)] for f in filas],
        ident="tabla-productos", numericas=frozenset(range(3, 9)),
    )
    producto_por_hallazgo = {id(h): f.producto for f in filas for h in f.hallazgos}
    todos = sorted((h for f in filas for h in f.hallazgos), key=lambda h: (PRIORIDADES.index(h.prioridad), SEVERIDADES.index(h.severidad)))
    primeros = [h for h in todos if h.prioridad in ("P0", "P1", "P2")][:PRIMEROS_A_ATENDER]
    incompletos = [f.producto for f in filas if f.cobertura == "Incompleta"]

    cuerpo = [
        "<h1>Informe consolidado de seguridad de repositorios</h1>",
        f'<div class="meta">{len(filas)} producto(s) · generado {e(fecha)} UTC · escáner {e(version)}</div>',
        '<p class="solo-pantalla"><button onclick="window.print()">Imprimir resumen / guardar PDF</button> '
        "<button onclick=\"descargarCsv('tabla-productos','resumen_por_producto.csv')\">Descargar resumen por producto (CSV)</button></p>",
        avisos(([f"Cobertura incompleta en: {', '.join(incompletos)}. El nivel puede estar subestimado; "
                 f"el motivo está en el informe de cada repo."] if incompletos else [])
               + avisos_extra),
        "<h2>Resumen ejecutivo</h2>",
        tarjetas((n, niveles[n], f"borde-{'P0' if n == 'Crítico' else 'P1' if n == 'Alto' else 'P2' if n == 'Medio' else 'P4'}")
                 for n in NIVELES),
        tabla_productos,
        tabla(["Nivel", "Criterio"], [[insignia(n), c] for n, c in REGLAS_NIVEL]),
        '<div class="detalle">',
        "<h2>Detalle técnico</h2>",
        "<h3>Tipo de hallazgo por prioridad</h3>",
        _matriz(todos, "prioridad", PRIORIDADES),
        "<h3>Lo primero a atender</h3>",
        tabla(["Producto", *CABECERAS_HALLAZGO], [[producto_por_hallazgo[id(h)], *fila_hallazgo(h)] for h in primeros])
        if primeros else "<p>No hay hallazgos P0, P1 ni P2.</p>",
        "<h3>Todos los hallazgos</h3>",
        _filtros("tabla-global", todos, [f.producto for f in filas]),
        _listado(todos, "tabla-global", LIMITE_FILAS_GLOBAL, producto_por_hallazgo),
        "</div>",
    ]
    return pagina("Informe consolidado", cuerpo, JS_FILTRO)
