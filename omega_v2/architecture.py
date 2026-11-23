"""Diagramas versionados por repositorio: sólo declaraciones manuales, sin aprobación."""
from __future__ import annotations

import hashlib
import json
import re
from . import catalog, data

NODE_TYPES = {"service", "api", "database", "external", "network", "control"}
EDGE_TYPES = {"consume", "expone", "almacena", "protege", "conecta"}
NODE_RE = re.compile(r"^n-[a-f0-9]{16}$")
EDGE_RE = re.compile(r"^e-[a-f0-9]{16}$")


class RevisionConflict(ValueError):
    pass


def normalize(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("Diagrama inválido")
    raw_nodes = payload.get("nodes")
    raw_edges = payload.get("edges")
    if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
        raise ValueError("Se requieren nodos y relaciones")
    if len(raw_nodes) > 100 or len(raw_edges) > 200:
        raise ValueError("Diagrama excede límites de la PoC")
    nodes = []
    ids = set()
    for item in raw_nodes:
        if not isinstance(item, dict):
            raise ValueError("Nodo inválido")
        nid = item.get("id")
        name = catalog.clean_name(item.get("name"))
        kind = item.get("kind")
        x,y = item.get("x"),item.get("y")
        if not isinstance(nid,str) or not NODE_RE.fullmatch(nid) or nid in ids:
            raise ValueError("ID de nodo repetido o inválido")
        if kind not in NODE_TYPES:
            raise ValueError("Tipo de nodo inválido")
        if isinstance(x,bool) or isinstance(y,bool) or not isinstance(x,(int,float)) or not isinstance(y,(int,float)):
            raise ValueError("Posición de nodo inválida")
        if not 0<=x<=960 or not 0<=y<=560:
            raise ValueError("Nodo fuera de la vista")
        ids.add(nid)
        nodes.append({"id":nid,"name":name,"kind":kind,
                      "x":round(float(x),1),"y":round(float(y),1),
                      "provenance":"manual","validation":"sin_validar"})
    edges = []
    eids = set()
    for item in raw_edges:
        if not isinstance(item,dict):
            raise ValueError("Relación inválida")
        eid=item.get("id")
        src=item.get("source")
        dst=item.get("target")
        kind=item.get("kind")
        if not isinstance(eid,str) or not EDGE_RE.fullmatch(eid) or eid in eids:
            raise ValueError("ID de relación inválido")
        if src not in ids or dst not in ids or src==dst:
            raise ValueError("Relación con nodo inexistente o consigo mismo")
        if kind not in EDGE_TYPES:
            raise ValueError("Tipo de relación inválido")
        eids.add(eid)
        edges.append({"id":eid,"source":src,"target":dst,"kind":kind,
                      "provenance":"manual","validation":"sin_validar"})
    return {"nodes":sorted(nodes,key=lambda n:n["id"]),
            "edges":sorted(edges,key=lambda e:e["id"])}


def get(repo_id: str) -> dict | None:
    if not catalog.lineage(repo_id):
        return None
    with data.connect() as con:
        row=con.execute(
            "SELECT revision,sha256,snapshot,created FROM architecture_revisions "
            "WHERE repository_id=? ORDER BY revision DESC LIMIT 1",(repo_id,)
        ).fetchone()
    if not row:
        return {"repository_id":repo_id,"revision":0,"sha256":None,
                "nodes":[],"edges":[],"created":None,
                "approval":"sin_validar"}
    val=json.loads(row["snapshot"])
    return {"repository_id":repo_id,"revision":row["revision"],"sha256":row["sha256"],
            **val,"created":row["created"],"approval":"sin_validar"}


def save(repo_id: str, expected_revision: int, payload: dict) -> dict:
    if not catalog.lineage(repo_id):
        raise ValueError("Repositorio no registrado")
    if isinstance(expected_revision,bool) or not isinstance(expected_revision,int) or expected_revision<0:
        raise ValueError("Revisión esperada inválida")
    norm=normalize(payload)
    raw=json.dumps(norm,sort_keys=True,separators=(",",":"),ensure_ascii=False)
    digest=hashlib.sha256(raw.encode()).hexdigest()
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        current=con.execute(
            "SELECT revision,sha256 FROM architecture_revisions WHERE repository_id=? "
            "ORDER BY revision DESC LIMIT 1",(repo_id,)
        ).fetchone()
        revision=current["revision"] if current else 0
        if revision != expected_revision:
            raise RevisionConflict("El diagrama fue modificado; recargá antes de guardar")
        if current and current["sha256"]==digest:
            return get(repo_id)
        con.execute(
            "INSERT INTO architecture_revisions(repository_id,revision,sha256,snapshot,created) "
            "VALUES(?,?,?,?,?)",
            (repo_id,revision+1,digest,raw,data.now())
        )
    return get(repo_id)
