"""Alcance del rol Lector: productos y colecciones que puede ver.

Un lector solo accede a evaluaciones e informes de repositorios dentro de los productos y colecciones
que tenga asignados; todo lo demás se deniega. Sin asignaciones no ve datos: solo su sesión y el estado
del ingreso con SSO, hasta que un administrador le asigne un alcance. Los demás roles no se acotan.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from . import auth, catalog, data

# Se aplica solo al camino de la URL (sin consulta) y anclado al recurso «evaluación»: un identificador
# escrito en la consulta o en otro tramo no puede hacer pasar por permitido un listado o una vista agregada.
EVALUACION = re.compile(r"^/api/evaluations/(ev-[a-f0-9]{20})(?:/|$)")
INFORME = re.compile(r"^/api/reports/(inf-[a-f0-9]{20})(?:/|$)")
LIBRES = ("/api/session", "/api/oidc/status", "/v3/novedades.json")


class AlcanceError(ValueError):
    """Asignación de alcance inválida."""


def initialize() -> None:
    with data.connect() as con:
        con.execute("CREATE TABLE IF NOT EXISTS alcance_lector("
                    "username TEXT NOT NULL, node_id TEXT NOT NULL, PRIMARY KEY(username,node_id))")


def asignar(actor: str, username: str, nodos: list) -> list[str]:
    initialize()
    if not isinstance(nodos, list) or len(nodos) > 200 or any(not isinstance(n, str) for n in nodos):
        raise AlcanceError("Alcance inválido")
    with data.connect() as con:
        usuario = con.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone()
        if usuario is None:
            raise AlcanceError("Usuario inexistente")
        if usuario["role"] != "lector":
            raise AlcanceError("El alcance se asigna solo a usuarios con rol lector")
        catalog.portfolio_schema(con)
        for nodo in nodos:
            es_producto = con.execute("SELECT 1 FROM catalog_nodes WHERE id=? AND kind='product'", (nodo,)).fetchone()
            es_coleccion = con.execute("SELECT 1 FROM portfolio_groups WHERE id=?", (nodo,)).fetchone()
            if not (es_producto or es_coleccion):
                raise AlcanceError("Solo se asignan productos o colecciones existentes")
        con.execute("DELETE FROM alcance_lector WHERE username=?", (username,))
        con.executemany("INSERT INTO alcance_lector VALUES(?,?)", [(username, n) for n in sorted(set(nodos))])
    auth.audit(actor, "alcance.lector", username, ", ".join(sorted(set(nodos))) or "sin alcance")
    return sorted(set(nodos))


def asignado(username: str) -> list[str]:
    initialize()
    with data.connect() as con:
        return [r["node_id"] for r in con.execute("SELECT node_id FROM alcance_lector WHERE username=? ORDER BY node_id", (username,))]


def repositorios(username: str) -> set[str]:
    """Repositorios visibles para el lector; vacío si no tiene alcance asignado."""
    nodos = asignado(username)
    visibles: set[str] = set()
    with data.connect() as con:
        catalog.portfolio_schema(con)
        for nodo in nodos:
            visibles |= {r["id"] for r in con.execute(
                "SELECT r.id FROM catalog_nodes r JOIN catalog_nodes c ON r.parent_id=c.id "
                "WHERE r.kind='repository' AND c.kind='component' AND c.parent_id=?", (nodo,))}
            visibles |= {r["repo_id"] for r in con.execute("SELECT repo_id FROM portfolio_members WHERE group_id=?", (nodo,))}
    return visibles


def permite(user: dict, ruta: str) -> bool:
    if user.get("role") != "lector":
        return True
    # Mismo análisis de la URL que usa el despacho de api.py, para que ambos vean el mismo camino.
    camino = urlsplit(ruta).path
    if camino in LIBRES:
        return True
    visibles = repositorios(user["username"])
    if not visibles:
        return False
    with data.connect() as con:
        if m := INFORME.match(camino):
            fila = con.execute("SELECT c.repository_id FROM report_versions v JOIN evaluation_context c "
                               "ON c.evaluation_id=v.evaluation_id WHERE v.id=?", (m[1],)).fetchone()
        elif m := EVALUACION.match(camino):
            fila = con.execute("SELECT repository_id FROM evaluation_context WHERE evaluation_id=?", (m[1],)).fetchone()
        else:
            return False  # Vistas agregadas y listados: denegados hasta tener versiones filtradas.
    return bool(fila and fila["repository_id"] in visibles)
