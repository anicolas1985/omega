"""Catálogo manual: institución > producto > componente > repositorio.

Este catálogo no infiere ownership, código ni riesgos desde los nombres.
"""
from __future__ import annotations

import sqlite3
import uuid
from . import data

PARENTS = {"institution": None, "product": "institution",
           "component": "product", "repository": "component"}


def clean_name(raw: object) -> str:
    if not isinstance(raw, str):
        raise ValueError("Nombre inválido")
    name = " ".join(raw.strip().split())
    if not 2 <= len(name) <= 120 or any(ord(c) < 32 for c in name):
        raise ValueError("El nombre debe tener entre 2 y 120 caracteres imprimibles")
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
        raise ValueError("Tipo de entidad desconocido")
    name = clean_name(name)
    if parent_id is not None and (not isinstance(parent_id, str)
                                   or len(parent_id) > 64):
        raise ValueError("Identificador del padre inválido")
    parent_kind = PARENTS[kind]
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        if parent_kind is None and parent_id is not None:
            raise ValueError("La institución no debe tener padre")
        if parent_kind:
            parent = con.execute(
                "SELECT kind FROM catalog_nodes WHERE id=?", (parent_id,)
            ).fetchone()
            if not parent or parent["kind"] != parent_kind:
                raise ValueError("Jerarquía inválida; se requiere " + parent_kind)
        # No se permite duplicar el mismo nombre bajo el mismo padre.
        duplicate = con.execute(
            "SELECT 1 FROM catalog_nodes WHERE kind=? AND "
            "parent_id IS ? AND lower(name)=lower(?)",
            (kind, parent_id, name)
        ).fetchone()
        if duplicate:
            raise ValueError("Ya existe una entidad con ese nombre")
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
