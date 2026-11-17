from __future__ import annotations

from .consolidado import FilaProducto, contar_niveles
from .html_comun import (CABECERAS_HALLAZGO, JS_FILTRO, Html, atributos_hallazgo, avisos, buscador, e, fila_hallazgo,
                         insignia, pagina, selector, tabla, tarjetas)
from .modelo import ETIQUETA_TIPO, PRIORIDADES, SEVERIDADES, Hallazgo
from .priorizacion import NIVELES, REGLAS_NIVEL, contar_tipo_por_columna

LIMITE_FILAS_GLOBAL = 10000
PRIMEROS_A_ATENDER = 25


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


def render_consolidado(filas: list[FilaProducto], fecha: str, version: str, avisos_extra: list[str],
                       titulo: str = "Informe consolidado de seguridad de repositorios") -> str:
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
        f"<h1>{e(titulo)}</h1>",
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
