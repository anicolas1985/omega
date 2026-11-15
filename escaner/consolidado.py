"""Agregación por producto de negocio (funciones puras)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .modelo import PRIORIDADES, Hallazgo, ResultadoCarril
from .priorizacion import NIVELES, contar_por_prioridad, explicar_nivel, nivel_riesgo


@dataclass(frozen=True)
class Producto:
    nombre: str
    responsable: str = ""


@dataclass(frozen=True)
class EscaneoRepo:
    repo: str
    escaneo: str
    fecha: str
    hallazgos: list[Hallazgo]
    carriles: list[ResultadoCarril]
    total_anterior: int | None


@dataclass(frozen=True)
class FilaProducto:
    producto: str
    responsable: str
    repos: tuple[str, ...]
    nivel: str
    conteo: dict[str, int]
    total: int
    motivo: str
    tendencia: str
    ultimo_escaneo: str
    cobertura: str
    hallazgos: list[Hallazgo] = field(repr=False)


def validar_productos(datos: object) -> dict[str, Producto]:
    """Acepta {"repo": "Producto"} o {"repo": {"producto": "...", "responsable": "..."}}."""
    if datos is None:
        return {}
    if not isinstance(datos, dict):
        raise ValueError("productos.json debe ser un objeto {repo: producto}")
    productos = {}
    for repo, valor in datos.items():
        if isinstance(valor, str) and valor.strip():
            productos[repo] = Producto(valor.strip()[:120])
        elif isinstance(valor, dict) and isinstance(valor.get("producto"), str) and valor["producto"].strip():
            responsable = valor.get("responsable", "")
            productos[repo] = Producto(valor["producto"].strip()[:120], responsable.strip()[:120] if isinstance(responsable, str) else "")
        else:
            raise ValueError(f"productos.json: valor inválido para {repo!r}")
    return productos


def producto_de(repo: str, productos: dict[str, Producto]) -> Producto:
    # Un repo escaneado por carpeta ("repo-carpeta") hereda el producto del repo si no tiene entrada propia.
    if repo in productos:
        return productos[repo]
    for nombre, producto in productos.items():
        if repo.startswith(nombre + "-"):
            return producto
    return Producto(repo)


def tendencia(actual: int, anterior: int | None) -> str:
    if anterior is None:
        return "Primer escaneo"
    diferencia = actual - anterior
    if diferencia > 0:
        return f"▲ +{diferencia}"
    if diferencia < 0:
        return f"▼ {diferencia}"
    return "= sin cambios"


def filas_por_producto(escaneos: list[EscaneoRepo], productos: dict[str, Producto]) -> list[FilaProducto]:
    grupos: dict[str, list[EscaneoRepo]] = {}
    responsables: dict[str, str] = {}
    for escaneo in escaneos:
        producto = producto_de(escaneo.repo, productos)
        grupos.setdefault(producto.nombre, []).append(escaneo)
        if producto.responsable:
            responsables[producto.nombre] = producto.responsable

    filas = []
    for nombre, lista in grupos.items():
        hallazgos = [h for e in lista for h in e.hallazgos]
        total = len(hallazgos)
        anteriores = [e.total_anterior for e in lista]
        total_anterior = None if all(a is None for a in anteriores) else sum(
            a if a is not None else len(e.hallazgos) for a, e in zip(anteriores, lista))
        incompleta = any(not c.completo for e in lista for c in e.carriles)
        filas.append(FilaProducto(
            producto=nombre, responsable=responsables.get(nombre, ""), repos=tuple(sorted(e.repo for e in lista)),
            nivel=nivel_riesgo(hallazgos), conteo=contar_por_prioridad(hallazgos), total=total,
            motivo=explicar_nivel(hallazgos), tendencia=tendencia(total, total_anterior),
            ultimo_escaneo=max(e.fecha for e in lista), cobertura="Incompleta" if incompleta else "Completa",
            hallazgos=hallazgos,
        ))
    return sorted(filas, key=lambda f: (NIVELES.index(f.nivel), *(-f.conteo[p] for p in PRIORIDADES), f.producto))


def contar_niveles(filas: list[FilaProducto]) -> dict[str, int]:
    conteo = dict.fromkeys(NIVELES, 0)
    for fila in filas:
        conteo[fila.nivel] += 1
    return conteo
