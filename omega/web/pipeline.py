"""Resultado de CI basado en la política congelada y la evidencia de cada ejecución."""
import hashlib
import json
import secrets

from .. import auth, catalog, data, engines, reporting
from .findings_search import origin_control
from ..errores import EntradaInvalida

ACTIVE = {"queued", "running", "cancelling"}


def initialize():
    with data.connect() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS v3_pipeline_tokens(
            repository TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE, created TEXT NOT NULL)""")


def token_digest(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def update_token(repository, action, actor):
    repo = catalog.one(repository) if isinstance(repository, str) else None
    if not repo or repo["kind"] != "repository" or action not in ("rotate", "revoke"):
        raise EntradaInvalida("Elegí un repositorio del catálogo y una acción válida.")
    with data.connect() as con:
        if action == "rotate":
            secret = secrets.token_urlsafe(32)
            con.execute("INSERT OR REPLACE INTO v3_pipeline_tokens VALUES(?,?,?)",
                        (repository, token_digest(secret), data.now()))
        else:
            secret = None
            con.execute("DELETE FROM v3_pipeline_tokens WHERE repository=?", (repository,))
    auth.audit(actor, "pipeline.token." + action, repository)
    return {"token": secret}


def token_scope(authorization):
    if not authorization.startswith("Bearer ") or len(authorization) > 100:
        return None
    with data.connect() as con:
        row = con.execute("SELECT repository FROM v3_pipeline_tokens WHERE digest=?",
                          (token_digest(authorization[7:]),)).fetchone()
    return row["repository"] if row else None


def history():
    with data.connect() as con:
        rows = con.execute("""SELECT e.id,e.repository_id,e.repository,e.source_name,e.branch,e.created,
            r.revision,p.name AS profile FROM scan_members m
            JOIN evaluation_display e ON e.id=m.eid LEFT JOIN input_revisions r ON r.input_id=e.input_id
            LEFT JOIN scan_profiles p ON p.id=m.profile WHERE m.root=m.eid
            ORDER BY e.created DESC,e.id DESC LIMIT 100""").fetchall()
    return [dict(row) for row in rows]


def result(eid):
    with data.connect() as con:
        rows = con.execute("""SELECT e.id,e.state,m.policy FROM scan_members m
            JOIN evaluations e ON e.id=m.eid WHERE m.root=(SELECT root FROM scan_members WHERE eid=?)
            ORDER BY m.eid""",(eid,)).fetchall()
        root_row = con.execute("SELECT root FROM scan_members WHERE eid=?", (eid,)).fetchone()
    controls = []
    solo_dast = True
    for row in rows:
        policy = json.loads(row["policy"])
        document = None
        if row["state"] not in ACTIVE:
            try:
                document = reporting.analyze(row["id"], enrich=False)
            except (ValueError, TypeError, KeyError, AttributeError, OSError):
                pass  # Evidencia no utilizable: el control no puede aprobarse.
        for rule in policy:
            motor = rule["motor"]
            if motor != "dast":
                solo_dast = False
            findings = [f for f in (document or {}).get("findings", [])
                        if f["engine"] == motor and origin_control(f) == rule["template"]]
            unknown = motor == "checkov" and any(
                f["engine"] == motor and origin_control(f) == motor
                for f in (document or {}).get("findings", []))
            complete = (document is not None and document["artefactos_completos"]
                        and motor in document["engines"] and not unknown)
            status = ("running" if row["state"] in ACTIVE else
                      "findings" if findings else "clear" if complete else "failed")
            count = len(findings)
            if motor == "dast" and status != "running":
                # Un resultado experimental jamás basta para declarar el control limpio.
                complete = False
                dast = (document or {}).get("dast_motor")
                if dast:
                    count += dast["resumen"]["validado"]
                    status = "findings" if count else "incomplete"
                elif not count:
                    status = "failed"
            controls.append({"evaluation_id":row["id"], "engine":engines.CONTRACTS[motor]["label"],
                             "variant":rule["name"],"blocking":rule["blocking"],"status":status,
                             "complete":complete,"findings":count,
                             "first_finding":findings[0]["id"] if findings else None})
    blockers = [c for c in controls if c["blocking"]]
    if any(c["findings"] or c["status"] == "failed" for c in blockers):
        status = "not_approved"
    elif any(c["status"] == "running" for c in controls):
        status = "running"
    elif not controls or any(not c["complete"] for c in blockers) or (not blockers and solo_dast):
        status = "incomplete"
    else:
        status = "approved"
    root = root_row["root"] if root_row else eid
    return {"evaluation_id":root, "status":status, "controls":controls,
            "blocking_failures":[c for c in blockers if c["findings"] or c["status"] == "failed"],
            "incomplete_controls":[c for c in blockers if c["status"] in ("failed", "incomplete")],
            "report_url":f"/api/evaluations/{root}/reports/tecnico?format=v3"}
