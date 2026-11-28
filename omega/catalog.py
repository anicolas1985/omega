"""Catálogo manual: institución > producto > componente > repositorio.

Este catálogo no infiere ownership, código ni riesgos desde los nombres.
"""
from __future__ import annotations

import uuid
from . import data
from .errores import EntradaInvalida

PARENTS = {"institution": None, "product": "institution",
           "component": "product", "repository": "component"}


def clean_name(raw: object) -> str:
    if not isinstance(raw, str):
        raise EntradaInvalida("Nombre inválido")
    name = " ".join(raw.strip().split())
    if not 2 <= len(name) <= 120 or any(ord(c) < 32 for c in name):
        raise EntradaInvalida("El nombre debe tener entre 2 y 120 caracteres imprimibles")
    return name


def nodes() -> list[dict]:
    with data.connect() as con:
        rows = con.execute(
            "SELECT id,kind,parent_id,name,created FROM catalog_nodes "
            "ORDER BY CASE kind WHEN 'institution' THEN 1 WHEN 'product' THEN 2 "
            "WHEN 'component' THEN 3 ELSE 4 END, name COLLATE NOCASE"
        ).fetchall()
    return [dict(row) for row in rows]


def one(node_id: str) -> dict | None:
    with data.connect() as con:
        item = con.execute(
            "SELECT id,kind,parent_id,name,created FROM catalog_nodes WHERE id=?",
            (node_id,)
        ).fetchone()
    return dict(item) if item else None


def add(kind: str, name: str, parent_id: str | None = None) -> dict:
    if kind not in PARENTS:
        raise EntradaInvalida("Tipo de entidad desconocido")
    name = clean_name(name)
    if parent_id is not None and (not isinstance(parent_id, str)
                                   or len(parent_id) > 64):
        raise EntradaInvalida("Identificador del padre inválido")
    parent_kind = PARENTS[kind]
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        if parent_kind is None and parent_id is not None:
            raise EntradaInvalida("La institución no debe tener padre")
        if parent_kind:
            parent = con.execute(
                "SELECT kind FROM catalog_nodes WHERE id=?", (parent_id,)
            ).fetchone()
            if not parent or parent["kind"] != parent_kind:
                raise EntradaInvalida("Jerarquía inválida; se requiere " + parent_kind)
        # No se permite duplicar el mismo nombre bajo el mismo padre.
        duplicate = con.execute(
            "SELECT 1 FROM catalog_nodes WHERE kind=? AND "
            "parent_id IS ? AND lower(name)=lower(?)",
            (kind, parent_id, name)
        ).fetchone()
        if duplicate:
            raise EntradaInvalida("Ya existe una entidad con ese nombre")
        node_id = "cat-" + uuid.uuid4().hex[:20]
        con.execute(
            "INSERT INTO catalog_nodes(id,kind,parent_id,name,created) VALUES(?,?,?,?,?)",
            (node_id, kind, parent_id, name, data.now())
        )
    return one(node_id)


def lineage(repo_id: str) -> dict | None:
    current = one(repo_id)
    if not current or current["kind"] != "repository":
        return None
    result = {"repository_id": repo_id, "repository": current["name"]}
    for kind in ("component", "product", "institution"):
        current = one(current["parent_id"])
        if not current or current["kind"] != kind:
            return None
        result[kind] = current["name"]
        result[kind + "_id"] = current["id"]
    return result


def portfolio_schema(con):
    con.execute("CREATE TABLE IF NOT EXISTS portfolio_groups (id TEXT PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS production_branches (repo_id TEXT PRIMARY KEY, branch TEXT NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS portfolio_members (group_id TEXT NOT NULL, repo_id TEXT NOT NULL, PRIMARY KEY(group_id,repo_id))")


def portfolios():
    with data.connect() as con:
        portfolio_schema(con)
        groups = {r["id"]: {**dict(r), "repositories": []} for r in
                  con.execute("SELECT id,name FROM portfolio_groups ORDER BY name COLLATE NOCASE")}
        for row in con.execute("SELECT group_id,repo_id FROM portfolio_members"):
            groups[row["group_id"]]["repositories"].append(row["repo_id"])
    return list(groups.values())


def import_portfolio(name, component, repositories):
    name = clean_name(name)
    if not isinstance(component,str) or not isinstance(repositories,list) or not 1 <= len(repositories) <= 250:
        raise EntradaInvalida("Se requieren un componente y entre 1 y 250 nombres de repositorios")
    names = [clean_name(n) for n in repositories]
    with data.connect() as con:
        portfolio_schema(con)
        con.execute("BEGIN IMMEDIATE")
        if not con.execute("SELECT 1 FROM catalog_nodes WHERE id=? AND kind='component'",(component,)).fetchone():
            raise EntradaInvalida("Seleccioná un componente existente")
        con.execute("INSERT OR IGNORE INTO portfolio_groups VALUES(?,?)",("col-"+uuid.uuid4().hex[:20],name))
        gid = con.execute("SELECT id FROM portfolio_groups WHERE name=?",(name,)).fetchone()[0]
        product = con.execute("SELECT parent_id FROM catalog_nodes WHERE id=?", (component,)).fetchone()[0]
        other = con.execute("""SELECT 1 FROM portfolio_members m JOIN catalog_nodes r ON r.id=m.repo_id
                               JOIN catalog_nodes c ON c.id=r.parent_id
                               WHERE m.group_id=? AND c.parent_id!=? LIMIT 1""", (gid, product)).fetchone()
        if other:
            raise EntradaInvalida("La colección contiene repositorios de otro producto")
        for repo in names:
            existing = con.execute("SELECT id FROM catalog_nodes WHERE parent_id=? AND name=? COLLATE NOCASE AND kind='repository'",(component,repo)).fetchone()
            rid = existing[0] if existing else "cat-"+uuid.uuid4().hex[:20]
            if not existing:
                con.execute("INSERT INTO catalog_nodes VALUES(?,?,?,?,?)",(rid,"repository",component,repo,data.now()))
            con.execute("INSERT OR IGNORE INTO portfolio_members VALUES(?,?)",(gid,rid))
        return gid

def set_production_branch(repo_id, branch):
    if not isinstance(repo_id, str) or not lineage(repo_id):
        raise EntradaInvalida("Elegí un repositorio del catálogo")
    if not isinstance(branch, str) or len(branch) > 160 or (branch and not branch.isprintable()):
        raise EntradaInvalida("Rama inválida")
    with data.connect() as con:
        portfolio_schema(con)
        con.execute("INSERT OR REPLACE INTO production_branches VALUES(?,?)", (repo_id, branch.strip()))


def production_branches():
    with data.connect() as con:
        portfolio_schema(con)
        return dict(con.execute("SELECT repo_id,branch FROM production_branches"))
