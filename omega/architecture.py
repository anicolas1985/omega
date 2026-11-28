"""Arquitectura de seguridad por repositorio: versiones inmutables con procedencia por elemento.

Cada nodo y relación tiene estado (detectado, inferido, validado, no_determinado), origen (sae o motor)
y evidencias. La reconciliación agrega lo que detectan los motores sin borrar ni pisar lo que editó SAE.
"""
from __future__ import annotations

import hashlib
import json
import re
from . import catalog, data
from .errores import EntradaInvalida

NODE_TYPES = {"service", "api", "database", "external", "network", "control", "identity", "data", "boundary"}
STATES = {"detectado", "inferido", "validado", "no_determinado"}
ORIGINS = {"sae", "motor"}
EVIDENCE_RE = re.compile(r"^(ev-[a-f0-9]{20}|[a-f0-9]{24})$")
EDGE_TYPES = {"consume", "expone", "almacena", "protege", "conecta"}
NODE_RE = re.compile(r"^n-[a-f0-9]{16}$")
EDGE_RE = re.compile(r"^e-[a-f0-9]{16}$")


class RevisionConflict(ValueError):
    pass


def normalize(payload: dict, previous: dict | None = None, can_validate: bool = False,
              engine: bool = False) -> dict:
    if not isinstance(payload, dict):
        raise EntradaInvalida("Diagrama inválido")
    raw_nodes = payload.get("nodes")
    raw_edges = payload.get("edges")
    if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
        raise EntradaInvalida("Se requieren nodos y relaciones")
    if len(raw_nodes) > 100 or len(raw_edges) > 200:
        raise EntradaInvalida("El diagrama excede los límites admitidos")
    nodes = []
    ids = set()
    for item in raw_nodes:
        if not isinstance(item, dict):
            raise EntradaInvalida("Nodo inválido")
        nid = item.get("id")
        name = catalog.clean_name(item.get("name"))
        kind = item.get("kind")
        x,y = item.get("x"),item.get("y")
        if not isinstance(nid,str) or not NODE_RE.fullmatch(nid) or nid in ids:
            raise EntradaInvalida("ID de nodo repetido o inválido")
        if kind not in NODE_TYPES:
            raise EntradaInvalida("Tipo de nodo inválido")
        if isinstance(x,bool) or isinstance(y,bool) or not isinstance(x,(int,float)) or not isinstance(y,(int,float)):
            raise EntradaInvalida("Posición de nodo inválida")
        if not 0<=x<=960 or not 0<=y<=560:
            raise EntradaInvalida("Nodo fuera de la vista")
        ids.add(nid)
        nodes.append({"id":nid,"name":name,"kind":kind,
                      "x":round(float(x),1),"y":round(float(y),1),
                      **_guard(_meta(item), (previous or {}).get(nid), can_validate, engine)})
    edges = []
    eids = set()
    for item in raw_edges:
        if not isinstance(item,dict):
            raise EntradaInvalida("Relación inválida")
        eid=item.get("id")
        src=item.get("source")
        dst=item.get("target")
        kind=item.get("kind")
        if not isinstance(eid,str) or not EDGE_RE.fullmatch(eid) or eid in eids:
            raise EntradaInvalida("ID de relación inválido")
        if src not in ids or dst not in ids or src==dst:
            raise EntradaInvalida("Relación con nodo inexistente o consigo mismo")
        if kind not in EDGE_TYPES:
            raise EntradaInvalida("Tipo de relación inválido")
        eids.add(eid)
        edges.append({"id":eid,"source":src,"target":dst,"kind":kind,
                      **_guard(_meta(item), (previous or {}).get(eid), can_validate, engine)})
    return {"nodes":sorted(nodes,key=lambda n:n["id"]),
            "edges":sorted(edges,key=lambda e:e["id"])}


def _meta(item: dict) -> dict:
    """Estado, origen, zona de confianza, evidencias y nota de un elemento; valores por defecto seguros."""
    estado = item.get("estado", "no_determinado")
    origin = item.get("origin", "sae")
    if estado not in STATES or origin not in ORIGINS:
        raise EntradaInvalida("Estado u origen inválido")
    zone = item.get("zone") or ""
    if not isinstance(zone, str) or len(zone) > 60:
        raise EntradaInvalida("Zona de confianza inválida")
    evidence = item.get("evidence") or []
    if not isinstance(evidence, list) or len(evidence) > 20 or not all(
            isinstance(e, str) and EVIDENCE_RE.fullmatch(e) for e in evidence):
        raise EntradaInvalida("Evidencia inválida: ids de evaluación o de hallazgo")
    note = item.get("note") or ""
    if not isinstance(note, str) or len(note) > 300:
        raise EntradaInvalida("Nota inválida")
    return {"estado": estado, "origin": origin, "zone": " ".join(zone.split()),
            "evidence": sorted(set(evidence)), "note": note.strip(),
            "vigente": item.get("vigente", True) is not False}


def _guard(meta: dict, prev: dict | None, can_validate: bool, engine: bool) -> dict:
    """La procedencia la decide el servidor, no el navegador."""
    if engine:
        return meta
    meta["origin"] = (prev or {}).get("origin", "sae")
    prev_state = (prev or {}).get("estado")
    if meta["estado"] == "detectado" and prev_state != "detectado":
        raise EntradaInvalida("«Detectado» solo lo asigna la reconciliación con evidencia de motores")
    if meta["estado"] == "validado" and prev_state != "validado" and not can_validate:
        raise EntradaInvalida("Solo un revisor SAE puede marcar un elemento como validado")
    return meta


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
                "nodes":[],"edges":[],"created":None}
    val=json.loads(row["snapshot"])
    return {"repository_id":repo_id,"revision":row["revision"],"sha256":row["sha256"],
            **val,"created":row["created"],
            "resumen":{e: sum(1 for n in val["nodes"] if n.get("estado")==e) for e in sorted(STATES)}}


def save(repo_id: str, expected_revision: int, payload: dict, can_validate: bool = False,
         engine: bool = False) -> dict:
    if not catalog.lineage(repo_id):
        raise EntradaInvalida("Repositorio no registrado")
    if isinstance(expected_revision,bool) or not isinstance(expected_revision,int) or expected_revision<0:
        raise EntradaInvalida("Revisión esperada inválida")
    current_doc = get(repo_id) or {"nodes": [], "edges": []}
    previous = {x["id"]: x for x in current_doc["nodes"] + current_doc["edges"]}
    norm=normalize(payload, previous, can_validate, engine)
    for item in norm["nodes"] + norm["edges"]:
        for ev in item["evidence"]:
            if ev.startswith("ev-") and data.get(ev) is None:
                raise EntradaInvalida("Evidencia que referencia una evaluación inexistente: " + ev)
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


# ----------------------------------------------------------------------------------------- reconciliación
TF_KIND = (("s3_bucket", "database"), ("db_instance", "database"), ("rds", "database"), ("dynamodb", "database"),
           ("security_group", "network"), ("vpc", "boundary"), ("subnet", "boundary"), ("lb", "network"),
           ("iam", "identity"), ("kms", "control"), ("waf", "control"), ("api_gateway", "api"), ("lambda", "service"))
MANIFESTS = {"package.json": "Aplicación Node.js", "requirements.txt": "Aplicación Python", "pom.xml": "Aplicación Java (Maven)",
             "build.gradle": "Aplicación Java (Gradle)", "go.mod": "Aplicación Go", "composer.json": "Aplicación PHP",
             "Gemfile": "Aplicación Ruby", "Cargo.toml": "Aplicación Rust", "pyproject.toml": "Aplicación Python"}


def _bounded_evidence(values, current_evaluation: str | None = None) -> list[str]:
    """Conservar la evaluación actual al limitar hallazgos; evitar perder procedencia."""
    ids = sorted(set(values))
    if current_evaluation and current_evaluation in ids:
        return sorted(ids[:19] + [current_evaluation]) if current_evaluation not in ids[:19] else ids[:20]
    return ids[:20]


def _node_id(key: str) -> str:
    return "n-" + hashlib.sha256(("detectado:" + key).encode()).hexdigest()[:16]


def discover(eid: str) -> list[dict]:
    """Elementos de arquitectura que la evidencia de los motores permite detectar (sin inventar)."""
    from . import analisis
    found: dict[str, dict] = {}

    def add(key: str, name: str, kind: str, evidence: list[str], note: str) -> None:
        nid = _node_id(key)
        item = found.setdefault(nid, {"id": nid, "name": name[:120], "kind": kind, "estado": "detectado",
                                      "origin": "motor", "zone": "", "evidence": [eid], "note": note[:300]})
        item["evidence"] = _bounded_evidence(set(item["evidence"]) | set(evidence), eid)
    analysis = analisis.analyze(eid, enrich=False)
    if analysis is None:
        raise EntradaInvalida("Evaluación inexistente")
    for f in analysis["findings"]:
        path = f.get("path") or ""
        base = path.rsplit("/", 1)[-1]
        if f["capability"] == "IaC" and base.endswith(".tf"):
            resource = f.get("resource") or ""
            text = (resource + " " + (f.get("message") or "")).lower()
            kind = next((k for frag, k in TF_KIND if frag in text), "service")
            add("tf:" + path + ":" + (resource or f["rule"]), resource or f"Recurso Terraform ({base})", kind, [f["id"]],
                "Recurso de infraestructura con configuración insegura reportada por Trivy (" + path + ").")
        elif f["capability"] == "IaC" and base.lower().startswith("dockerfile"):
            add("docker:" + path, "Contenedor de la aplicación", "service", [f["id"]], "Imagen definida en " + path)
        elif f["capability"] == "Secretos":
            add("secret:" + path, "Credencial en " + base, "identity", [f["id"]],
                "Credencial expuesta en código: identidad técnica a revisar.")
        elif f["capability"] == "SCA" and base in MANIFESTS:
            add("app:" + path, MANIFESTS[base], "service", [f["id"]], "Dependencias declaradas en " + path)
    try:
        sbom = __import__("json").loads(data.artifact_bytes(eid, "cdxgen"))
        for comp in sbom.get("components", [])[:2000]:
            for prop in comp.get("properties") or []:
                value = str(prop.get("value", ""))
                if prop.get("name") == "SrcFile" and value.rsplit("/", 1)[-1] in MANIFESTS:
                    base = value.rsplit("/", 1)[-1]
                    add("app:" + value, MANIFESTS[base], "service", [], "Dependencias declaradas en " + value)
    except (ValueError, OSError):
        pass
    return sorted(found.values(), key=lambda n: n["id"])


def _fusionar(repo_id: str, eid: str) -> tuple[dict, dict, dict]:
    """Calcula la revisión que resultaría de reconciliar. Nunca borra ni modifica lo que editó SAE:
    - nodo nuevo → se agrega como «detectado» en una posición libre;
    - nodo existente → solo suma la evidencia y vuelve a quedar vigente;
    - nodo detectado antes que ya no aparece → queda, marcado como no vigente."""
    current = get(repo_id)
    if current is None:
        raise EntradaInvalida("Repositorio no registrado")
    evaluation = data.get(eid)
    if evaluation is None or evaluation.get("repository_id") != repo_id:
        raise EntradaInvalida("La evaluación no pertenece a este repositorio")
    if evaluation["state"] not in ("succeeded", "partial"):
        raise EntradaInvalida("Solo se reconcilian evaluaciones finalizadas o parciales")
    nodes = {n["id"]: dict(n) for n in current["nodes"]}
    discovered = discover(eid)
    seen = {d["id"] for d in discovered}
    cambios = {"agregados": [], "actualizados": [], "no_redetectados": []}
    free = [(110 + 175 * (i % 5), 80 + 110 * (i // 5)) for i in range(25)]
    taken = {(round(n["x"]), round(n["y"])) for n in nodes.values()}
    free = [p for p in free if p not in taken]
    for d in discovered:
        if d["id"] in nodes:
            node = nodes[d["id"]]
            before = (set(node.get("evidence") or []), node.get("vigente", True))
            node["evidence"] = _bounded_evidence(set(node.get("evidence") or []) | set(d["evidence"]), eid)
            node["vigente"] = True
            if before != (set(node["evidence"]), True):
                cambios["actualizados"].append(node["name"])
        else:
            if len(nodes) >= 100:
                continue
            x, y = free.pop(0) if free else (480, 280)
            nodes[d["id"]] = {**d, "x": x, "y": y, "vigente": True}
            cambios["agregados"].append(d["name"])
    for nid, node in nodes.items():
        if node.get("origin") == "motor" and nid not in seen and node.get("vigente", True):
            node["vigente"] = False
            cambios["no_redetectados"].append(node["name"])
    cambios["detectados"] = len(discovered)
    return current, {"nodes": list(nodes.values()), "edges": current["edges"]}, cambios


def _resumen(revision: int, cambios: dict) -> dict:
    return {"revision": revision, "agregados": len(cambios["agregados"]), "actualizados": len(cambios["actualizados"]),
            "no_redetectados": len(cambios["no_redetectados"]), "detectados": cambios["detectados"]}


def preview(repo_id: str, eid: str) -> dict:
    """Lo que cambiaría la reconciliación, sin guardar nada."""
    current, _, cambios = _fusionar(repo_id, eid)
    return {**_resumen(current["revision"], cambios),
            "nombres": {k: sorted(v)[:50] for k, v in cambios.items() if isinstance(v, list)}}


def reconcile(repo_id: str, eid: str, actor: str, expected_revision: int | None = None) -> dict:
    """Nueva revisión con lo detectado en la evaluación (ver _fusionar).

    Con expected_revision, falla si alguien guardó después de la vista previa."""
    from . import auth
    current, propuesta, cambios = _fusionar(repo_id, eid)
    if expected_revision is not None and expected_revision != current["revision"]:
        raise RevisionConflict("El diagrama fue modificado; recargá antes de guardar")
    if not (cambios["agregados"] or cambios["actualizados"] or cambios["no_redetectados"]):
        return _resumen(current["revision"], cambios)
    saved = save(repo_id, current["revision"], propuesta, engine=True)
    resumen = _resumen(saved["revision"], cambios)
    auth.audit(actor, "arquitectura.reconciliacion", repo_id,
               f"{eid}: {resumen['agregados']} agregados, {resumen['actualizados']} con evidencia nueva, "
               f"{resumen['no_redetectados']} no redetectados")
    return resumen
