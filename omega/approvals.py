"""Ciclo editorial de informes SAE: borrador → revisión → aprobación → publicación.

Cada versión congela el contenido del informe con su SHA-256. SQLite impide, por trigger,
modificar el contenido, borrar versiones o cambiar una versión ya publicada o rechazada.
"""
from __future__ import annotations

import hashlib
import json
import uuid

from . import auth, data, reporting

KINDS = {"ejecutivo": "Informe Ejecutivo", "tecnico": "Evaluación Técnica",
         "remediacion": "Plan de Remediación"}
STATES = ("borrador", "en_revision", "aprobado", "rechazado", "publicado")
REPORTABLE = ("succeeded", "partial")
# Evaluaciones que terminaron sin completarse pero dejaron evidencia: se informan como parciales.
CON_EVIDENCIA = ("cancelled", "failed", "timed_out", "interrupted")


def reportable(evaluation: dict) -> bool:
    return evaluation["state"] in REPORTABLE or (evaluation["state"] in CON_EVIDENCIA and bool(evaluation.get("artifacts")))


class ApprovalError(ValueError):
    """Transición inválida comunicable al usuario."""


def initialize() -> None:
    with data.connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS report_versions(
          id TEXT PRIMARY KEY, evaluation_id TEXT NOT NULL, kind TEXT NOT NULL,
          version INTEGER NOT NULL, state TEXT NOT NULL, partial INTEGER NOT NULL,
          content TEXT NOT NULL, sha256 TEXT NOT NULL,
          created_by TEXT NOT NULL, created TEXT NOT NULL,
          submitted_by TEXT, submitted TEXT,
          reviewed_by TEXT, reviewed TEXT, justification TEXT NOT NULL DEFAULT '',
          published_by TEXT, published TEXT,
          UNIQUE(evaluation_id, kind, version));
        CREATE TRIGGER IF NOT EXISTS report_content_immutable
          BEFORE UPDATE OF id, evaluation_id, kind, version, partial, content, sha256,
                           created_by, created ON report_versions
          BEGIN SELECT RAISE(ABORT, 'contenido de informe inmutable'); END;
        CREATE TRIGGER IF NOT EXISTS report_closed_immutable
          BEFORE UPDATE ON report_versions WHEN OLD.state IN ('publicado', 'rechazado')
          BEGIN SELECT RAISE(ABORT, 'versión cerrada'); END;
        CREATE TRIGGER IF NOT EXISTS report_no_delete
          BEFORE DELETE ON report_versions
          BEGIN SELECT RAISE(ABORT, 'las versiones de informe no se borran'); END;
        CREATE INDEX IF NOT EXISTS ix_report_eval ON report_versions(evaluation_id, kind);
        """)


def _canonical(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _public(row, with_content: bool = False) -> dict:
    item = {k: row[k] for k in ("id", "evaluation_id", "kind", "version", "state", "sha256",
                                "created_by", "created", "submitted_by", "submitted",
                                "reviewed_by", "reviewed", "justification",
                                "published_by", "published")}
    item["partial"] = bool(row["partial"])
    item["title"] = KINDS.get(row["kind"], row["kind"])
    if with_content:
        item["content"] = json.loads(row["content"])
    return item


def get(rid: str, with_content: bool = False) -> dict | None:
    with data.connect() as con:
        row = con.execute("SELECT * FROM report_versions WHERE id=?", (rid,)).fetchone()
    return _public(row, with_content) if row else None


def listing(evaluation_id: str | None = None, state: str | None = None) -> list[dict]:
    query, args = "SELECT * FROM report_versions WHERE 1=1", []
    if evaluation_id:
        query += " AND evaluation_id=?"; args.append(evaluation_id)
    if state:
        if state not in STATES:
            raise ApprovalError("Estado inválido")
        query += " AND state=?"; args.append(state)
    with data.connect() as con:
        rows = con.execute(query + " ORDER BY created DESC LIMIT 300", args).fetchall()
    return [_public(r) for r in rows]


def decisions() -> list[dict]:
    with data.connect() as con:
        rows = con.execute("SELECT * FROM report_versions WHERE reviewed IS NOT NULL "
                           "ORDER BY reviewed DESC, id DESC LIMIT 300")
        return [_public(row) for row in rows]


def create_draft(actor: str, eid: str, kind: str) -> dict:
    if kind not in KINDS:
        raise ApprovalError("Tipo de informe inválido")
    evaluation = data.get(eid)
    if evaluation is None:
        raise ApprovalError("Evaluación inexistente")
    if not reportable(evaluation):
        raise ApprovalError("Solo se versionan evaluaciones finalizadas, parciales o con evidencia de alguna herramienta")
    content = reporting.report(eid, kind)
    content.pop("approval", None)
    canonical = _canonical(content)
    sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    rid = "inf-" + uuid.uuid4().hex[:20]
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        version = con.execute("SELECT coalesce(max(version),0)+1 FROM report_versions "
                              "WHERE evaluation_id=? AND kind=?", (eid, kind)).fetchone()[0]
        con.execute("INSERT INTO report_versions(id,evaluation_id,kind,version,state,partial,"
                    "content,sha256,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (rid, eid, kind, version, "borrador",
                     int(content.get("status") != "completa"), canonical, sha, actor, data.now()))
    auth.audit(actor, "informe.borrador", rid, f"{eid} {kind} v{version} sha256={sha[:16]}")
    _purgar_si_completo(actor, eid)
    return get(rid)


def ultimo_contenido(eid: str, kind: str) -> dict | None:
    """Contenido del informe guardado más reciente, o None si no hay ninguno."""
    with data.connect() as con:
        row = con.execute("SELECT content FROM report_versions WHERE evaluation_id=? AND kind=? "
                          "ORDER BY version DESC LIMIT 1", (eid, kind)).fetchone()
    return json.loads(row["content"]) if row else None


def _purgar_si_completo(actor: str, eid: str) -> None:
    """Con los tres informes generados, el archivo analizado ya no hace falta y se borra."""
    with data.connect() as con:
        hechos = {r[0] for r in con.execute("SELECT DISTINCT kind FROM report_versions WHERE evaluation_id=?", (eid,))}
    if set(KINDS) <= hechos and data.purge_input(eid):
        auth.audit(actor, "fuente.borrada", eid, "Archivo analizado borrado tras generar los informes")


def _transition(rid: str, expected: str, sets: str, values: tuple) -> None:
    with data.connect() as con:
        cur = con.execute("UPDATE report_versions SET " + sets + " WHERE id=? AND state=?",
                          (*values, rid, expected))
        if cur.rowcount != 1:
            raise ApprovalError("La versión cambió de estado; recargá antes de continuar")


def submit(actor: str, rid: str) -> dict:
    item = get(rid)
    if item is None:
        raise ApprovalError("Versión inexistente")
    if item["state"] != "borrador":
        raise ApprovalError("Solo un borrador puede enviarse a revisión")
    _transition(rid, "borrador", "state='en_revision',submitted_by=?,submitted=?",
                (actor, data.now()))
    auth.audit(actor, "informe.revision", rid)
    return get(rid)


def review(actor: str, rid: str, decision: str, justification: object) -> dict:
    item = get(rid)
    if item is None:
        raise ApprovalError("Versión inexistente")
    if item["state"] != "en_revision":
        raise ApprovalError("Solo se decide sobre versiones en revisión")
    if actor in (item["created_by"], item["submitted_by"]):
        raise ApprovalError("Control de cuatro ojos: quien preparó o envió el informe no puede decidirlo")
    text = " ".join(str(justification or "").split())[:2000]
    if decision == "aprobar":
        if item["partial"] and len(text) < 20:
            raise ApprovalError("El resultado es parcial: justificá las limitaciones aceptadas (mínimo 20 caracteres)")
        state = "aprobado"
    elif decision == "rechazar":
        if len(text) < 10:
            raise ApprovalError("Indicá el motivo del rechazo (mínimo 10 caracteres)")
        state = "rechazado"
    else:
        raise ApprovalError("Decisión inválida")
    _transition(rid, "en_revision", "state=?,reviewed_by=?,reviewed=?,justification=?",
                (state, actor, data.now(), text))
    auth.audit(actor, "informe." + state, rid, text[:200])
    return get(rid)


def publish(actor: str, rid: str) -> dict:
    item = get(rid)
    if item is None:
        raise ApprovalError("Versión inexistente")
    if item["state"] != "aprobado":
        raise ApprovalError("Solo se publica una versión aprobada")
    _transition(rid, "aprobado", "state='publicado',published_by=?,published=?",
                (actor, data.now()))
    auth.audit(actor, "informe.publicado", rid, "sha256=" + item["sha256"])
    return get(rid)


def verify(rid: str) -> bool:
    """Recalcula la huella del contenido congelado."""
    with data.connect() as con:
        row = con.execute("SELECT content,sha256 FROM report_versions WHERE id=?",
                          (rid,)).fetchone()
    return bool(row) and hashlib.sha256(row["content"].encode("utf-8")).hexdigest() == row["sha256"]


def rendered(rid: str) -> dict | None:
    """Contenido congelado más el registro editorial, listo para HTML o PDF."""
    item = get(rid, with_content=True)
    if item is None:
        return None
    content = item.pop("content")
    content["approval"] = item["state"]
    content["approval_record"] = item
    content["integrity_ok"] = verify(rid)
    return content
