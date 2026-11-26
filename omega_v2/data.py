"""Persistencia local, transaccional y sin dependencias externas para la PoC."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
import stat
import uuid
import zipfile
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(os.getenv("OMEGA_V2_DATA", "/datos"))
FIXTURE = Path("/opt/omega-v2/fixture")
from .engines import CHECKS, CONTRACTS, coverage_plan
MOTORS = {name: contract["output"] for name, contract in CONTRACTS.items()}


def enabled_motors() -> list[str]:
    from .engines import enabled_names
    return enabled_names()

PRIORITIES = {"critica": 4, "alta": 3, "normal": 2, "baja": 1}
MAX_ZIP = 600 * 1024 * 1024
MAX_UNZIPPED = 2 * 1024 * 1024 * 1024
RETENCION_DIAS = 7
MAX_RESULT = 10 * 1024 * 1024


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(ROOT / "omega-v2.sqlite3", timeout=30, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=30000")
    con.execute("PRAGMA journal_mode=WAL")
    return con


def initialize() -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    for directory in ("inputs", "results"):
        (ROOT / directory).mkdir(mode=0o700, exist_ok=True)
    with connect() as con:
        from .v3 import variants
        variants.initialize(con)
        con.executescript("""
        CREATE TABLE IF NOT EXISTS coverage_backlog(
          evaluation_id TEXT NOT NULL, capability TEXT NOT NULL, technology TEXT NOT NULL,
          PRIMARY KEY(evaluation_id,capability,technology));
        CREATE TABLE IF NOT EXISTS v3_check_defaults(id INTEGER PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS inputs(
          id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, filename TEXT NOT NULL,
          created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS evaluations(
          id TEXT PRIMARY KEY, input_id TEXT NOT NULL, priority TEXT NOT NULL,
          state TEXT NOT NULL, token TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
          created TEXT NOT NULL, updated TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS input_revisions(input_id TEXT PRIMARY KEY, repository TEXT NOT NULL,
            revision TEXT NOT NULL, requested_ref TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS artifacts(
          evaluation_id TEXT NOT NULL, motor TEXT NOT NULL, sha256 TEXT NOT NULL,
          filename TEXT NOT NULL, created TEXT NOT NULL,
          PRIMARY KEY(evaluation_id,motor));
        CREATE TABLE IF NOT EXISTS catalog_nodes(
          id TEXT PRIMARY KEY, kind TEXT NOT NULL, parent_id TEXT,
          name TEXT NOT NULL, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS evaluation_context(
          evaluation_id TEXT PRIMARY KEY, repository_id TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS control_commands(control TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS run_commands(evaluation_id TEXT PRIMARY KEY,commands TEXT NOT NULL,trial INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS run_retries(parent_id TEXT PRIMARY KEY, child_id TEXT UNIQUE NOT NULL);
        CREATE TABLE IF NOT EXISTS run_checks(evaluation_id TEXT PRIMARY KEY, checks TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS run_selection(evaluation_id TEXT PRIMARY KEY, motors TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS run_labels(
          evaluation_id TEXT PRIMARY KEY, source_name TEXT NOT NULL, branch TEXT NOT NULL);
        CREATE VIEW IF NOT EXISTS evaluation_display AS
          SELECT e.*, c.repository_id, repo.name AS repository, component.name AS component,
                 product.name AS product, l.branch,
                 coalesce(nullif(l.source_name,''), CASE WHEN e.input_id='demo' THEN 'Repositorio de demostración'
                   ELSE coalesce(i.filename, 'Archivo ZIP') END) AS source_name
          FROM evaluations e LEFT JOIN run_labels l ON l.evaluation_id=e.id
          LEFT JOIN inputs i ON i.id=e.input_id
          LEFT JOIN evaluation_context c ON c.evaluation_id=e.id
          LEFT JOIN catalog_nodes repo ON repo.id=c.repository_id
          LEFT JOIN catalog_nodes component ON component.id=repo.parent_id
          LEFT JOIN catalog_nodes product ON product.id=component.parent_id;
        CREATE TABLE IF NOT EXISTS engine_tasks(
          evaluation_id TEXT NOT NULL, motor TEXT NOT NULL, stage TEXT NOT NULL,
          state TEXT NOT NULL, started TEXT NOT NULL, finished TEXT,
          detail TEXT NOT NULL DEFAULT '',
          PRIMARY KEY(evaluation_id,motor,stage));
        CREATE TABLE IF NOT EXISTS architecture_revisions(
          repository_id TEXT NOT NULL, revision INTEGER NOT NULL,
          sha256 TEXT NOT NULL, snapshot TEXT NOT NULL, created TEXT NOT NULL,
          PRIMARY KEY(repository_id,revision));
        CREATE INDEX IF NOT EXISTS ix_catalog_parent ON catalog_nodes(parent_id);
        """)
        cols = {r[1] for r in con.execute("PRAGMA table_info(engine_tasks)")}
        for col, ddl in (("exit_code", "INTEGER"), ("heartbeat", "TEXT"), ("job", "TEXT"), ("execution_details", "TEXT")):
            if col not in cols:
                con.execute(f"ALTER TABLE engine_tasks ADD COLUMN {col} {ddl}")


def _zip_file(source):
    return zipfile.ZipFile(source if isinstance(source, Path) else io.BytesIO(source))


def validate_zip(source) -> None:
    """Valida un ZIP en memoria (bytes) o en disco (Path), sin copiarlo completo."""
    size = source.stat().st_size if isinstance(source, Path) else len(source)
    if not size or size > MAX_ZIP:
        raise ValueError("ZIP vacío o superior al límite de 600 MiB")
    try:
        with _zip_file(source) as z:
            members = z.infolist()
            if not members or len(members) > 10000:
                raise ValueError("ZIP vacío o con demasiados archivos")
            total = 0
            for member in members:
                p = Path(member.filename.replace("\\", "/"))
                parts = p.parts
                if not parts or p.is_absolute() or ".." in parts or ":" in parts[0]:
                    raise ValueError("Ruta no permitida en ZIP")
                if (member.external_attr >> 16) & 0o170000 == stat.S_IFLNK:
                    raise ValueError("ZIP con enlaces simbólicos")
                total += member.file_size
                if total > MAX_UNZIPPED:
                    raise ValueError("Contenido descomprimido demasiado grande")
    except (zipfile.BadZipFile, EOFError) as exc:
        raise ValueError("Archivo ZIP inválido") from exc


def temp_input() -> Path:
    """Ruta temporal dentro de inputs/, en el mismo volumen que las entradas guardadas."""
    return ROOT / "inputs" / ("tmp-" + uuid.uuid4().hex + ".part")


def store_input(blob: bytes, filename: str = "repositorio.zip") -> str:
    validate_zip(blob)
    input_id = "src-" + uuid.uuid4().hex[:20]
    path = ROOT / "inputs" / (input_id + ".zip")
    with path.open("xb") as f:
        os.chmod(path, 0o600)
        f.write(blob)
    with connect() as con:
        con.execute("INSERT INTO inputs VALUES(?,?,?,?)",
                    (input_id, hashlib.sha256(blob).hexdigest(), filename[:120], now()))
    return input_id


def store_file(temp: Path, filename: str = "repositorio.zip") -> str:
    """Mueve un ZIP ya escrito en disco a inputs/ y registra su hash. No lo carga en memoria.

    Si ya hay una carga idéntica (mismo SHA-256) dentro del período de retención, reutiliza esa
    entrada y renueva su fecha: volver a subir el mismo archivo no ocupa espacio de nuevo.
    Las entradas importadas desde Git no se reutilizan, porque llevan su repositorio y commit.
    """
    validate_zip(temp)
    prune_inputs()
    digest = hashlib.sha256()
    with temp.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    with connect() as con:
        rows = con.execute("SELECT i.id FROM inputs i LEFT JOIN input_revisions r ON r.input_id=i.id "
                           "WHERE i.sha256=? AND r.input_id IS NULL ORDER BY i.created DESC",
                           (digest.hexdigest(),)).fetchall()
        for row in rows:
            if (ROOT / "inputs" / (row["id"] + ".zip")).is_file():
                con.execute("UPDATE inputs SET created=? WHERE id=?", (now(), row["id"]))
                temp.unlink(missing_ok=True)
                return row["id"]
    input_id = "src-" + uuid.uuid4().hex[:20]
    dest = ROOT / "inputs" / (input_id + ".zip")
    os.chmod(temp, 0o600)
    os.replace(temp, dest)
    with connect() as con:
        con.execute("INSERT INTO inputs VALUES(?,?,?,?)",
                    (input_id, digest.hexdigest(), filename[:120], now()))
    return input_id


def prune_inputs(days: int = RETENCION_DIAS) -> int:
    """Borra las entradas guardadas hace más de `days` días y deja de poder repetirlas."""
    cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat()
    with connect() as con:
        rows = con.execute("SELECT id FROM inputs WHERE created < ?", (cutoff,)).fetchall()
        for row in rows:
            (ROOT / "inputs" / (row["id"] + ".zip")).unlink(missing_ok=True)
            con.execute("DELETE FROM inputs WHERE id=?", (row["id"],))
    return len(rows)


def create(input_id: str, priority: str, repository_id: str | None = None, *, source_name: str = "", branch: str = "", motors=None, checks=None, trial=None, frozen=None, on_create=None, transaction=None) -> str:
    if checks is not None:
        if motors is not None or not isinstance(checks,list) or not checks or any(not isinstance(c,str) or c not in CHECKS for c in checks):
            raise ValueError("Selección de capacidades inválida")
        checks = sorted(set(checks))
        motors = [CHECKS[c][1] for c in checks]
    if motors is not None:
        available = enabled_motors()
        if not isinstance(motors, list) or not motors or any(not isinstance(m, str) or m not in available for m in motors):
            raise ValueError("Selección de análisis inválida")
        pending = list(motors)
        selected = set()
        while pending:
            motor = pending.pop()
            if motor in selected:
                continue
            if motor not in available:
                raise ValueError("Dependencia de motor no disponible")
            selected.add(motor)
            pending.extend(CONTRACTS[motor]["depends"])
        motors = sorted(selected)
    for value in (source_name, branch):
        if not isinstance(value, str) or len(value) > 160 or not all(ch.isprintable() for ch in value):
            raise ValueError("Nombre de fuente o rama inválido")
    if priority not in PRIORITIES:
        raise ValueError("Prioridad inválida")
    if repository_id is not None:
        from . import catalog
        if not catalog.lineage(repository_id):
            raise ValueError("Repositorio de catálogo inexistente")
    if input_id != "demo":
        with connect() as con:
            if con.execute("SELECT 1 FROM inputs WHERE id=?", (input_id,)).fetchone() is None:
                raise ValueError("Fuente no encontrada")
    from .v3 import backlog
    profile = backlog.profile_for(input_id) if trial is None else None
    eid = "ev-" + uuid.uuid4().hex[:20]
    from contextlib import nullcontext
    with (nullcontext(transaction) if transaction is not None else connect()) as con:
        if transaction is None:
            con.execute("BEGIN IMMEDIATE")
        con.execute("INSERT INTO evaluations VALUES(?,?,?,?,?,?,?,?)",
                    (eid, input_id, priority, "queued", secrets.token_urlsafe(32),
                     "", now(), now()))
        if checks is not None:
            con.execute("INSERT INTO run_checks VALUES(?,?)", (eid,json.dumps(checks)))
        from .control_commands import snapshot
        selected_motors = motors if motors is not None else enabled_motors()
        con.execute("INSERT INTO run_selection VALUES(?,?)", (eid, json.dumps(selected_motors)))
        con.execute("INSERT INTO run_commands VALUES(?,?,?)",
                    (eid, json.dumps(frozen) if frozen is not None else snapshot(con, selected_motors, checks, trial), int(trial is not None)))
        con.execute("INSERT INTO run_labels VALUES(?,?,?)", (eid, source_name.strip(), branch.strip()))
        if repository_id:
            con.execute("INSERT INTO evaluation_context VALUES(?,?)",
                        (eid, repository_id))
        if profile:
            desired = backlog.desired_functions(con, checks or ())
            con.executemany("INSERT INTO coverage_backlog VALUES(?,?,?)",
                            [(eid, group, technology) for group, technology in backlog.missing(*profile, desired)])
        if on_create:
            on_create(con, eid)
    return eid


def public(row: sqlite3.Row) -> dict:
    return {k: row[k] for k in ("id", "input_id", "priority", "state", "note", "created", "updated",
                                "repository_id", "repository", "component", "product", "source_name", "branch")}


def get(eid: str) -> dict | None:
    with connect() as con:
        r = con.execute("SELECT * FROM evaluation_display WHERE id=?", (eid,)).fetchone()
        if r is None:
            return None
        arts = con.execute("SELECT motor,sha256,created FROM artifacts WHERE evaluation_id=?",
                           (eid,)).fetchall()
        result = public(r)
        result["artifacts"] = [dict(a) for a in arts]
        tasks = con.execute("SELECT motor,stage,state,started,finished,detail,exit_code,heartbeat,job,execution_details "
                            "FROM engine_tasks WHERE evaluation_id=? "
                            "ORDER BY motor,started", (eid,)).fetchall()
        selected = con.execute("SELECT motors FROM run_selection WHERE evaluation_id=?", (eid,)).fetchone()
        historical = sorted({task["motor"] for task in tasks} | {art["motor"] for art in arts})
        if selected:
            result["motors"] = json.loads(selected[0])
        elif r["state"] == "succeeded" and historical:
            result["motors"] = historical
        else:
            result["motors"] = enabled_motors()
        row = con.execute("SELECT checks FROM run_checks WHERE evaluation_id=?", (eid,)).fetchone()
        result["checks"] = json.loads(row[0]) if row else None
        result["dependencies"] = {m: CONTRACTS[m]["depends"] for m in result["motors"]}
        result["tasks"] = []
        for task in tasks:
            item = dict(task)
            item["execution_details"] = json.loads(item["execution_details"]) if item["execution_details"] else None
            item["duration_s"] = None
            if item["started"] and item["finished"]:
                item["duration_s"] = round((datetime.fromisoformat(item["finished"]) -
                                            datetime.fromisoformat(item["started"])).total_seconds(), 1)
            result["tasks"].append(item)
        return result


def retry_missing(evaluation):
    """Reejecuta la selección sin evidencia sobre la misma fuente; un hijo por intento."""
    parent = evaluation["id"]
    if evaluation["state"] not in {"partial", "failed", "timed_out", "interrupted"}:
        raise ValueError("La evaluación debe haber terminado con cobertura pendiente.")
    with connect() as con:
        existing = con.execute("SELECT child_id FROM run_retries WHERE parent_id=?", (parent,)).fetchone()
        plan = con.execute("SELECT commands,trial FROM run_commands WHERE evaluation_id=?", (parent,)).fetchone()
    if existing:
        return existing[0]
    if plan and plan["trial"]:
        raise ValueError("Repetí la prueba desde la ficha del control.")
    pending = set(evaluation["motors"]) - {a["motor"] for a in evaluation["artifacts"]}
    if not pending:
        raise ValueError("Todos los motores ya entregaron evidencia.")
    checks = evaluation["checks"]
    selected = [c for c in checks or () if CHECKS[c][1] in pending]
    selection = {"checks": selected} if selected else {"motors": sorted(pending)}
    frozen = json.loads(plan["commands"]) if plan else None

    def link(con, child):
        con.execute("INSERT INTO run_retries VALUES(?,?)", (parent, child))

    try:
        return create(evaluation["input_id"], evaluation["priority"], evaluation["repository_id"],
                      source_name=evaluation["source_name"], branch=evaluation["branch"],
                      frozen=frozen, on_create=link, **selection)
    except sqlite3.IntegrityError:
        with connect() as con:
            existing = con.execute("SELECT child_id FROM run_retries WHERE parent_id=?", (parent,)).fetchone()
        if existing:
            return existing[0]
        raise


def list_evaluations(repository_id: str | None = None) -> list[dict]:
    with connect() as con:
        if repository_id:
            rows = con.execute("SELECT * FROM evaluation_display "
                               "WHERE repository_id=? ORDER BY created DESC LIMIT 100", (repository_id,)).fetchall()
        else:
            rows = con.execute("""SELECT e.*, s.motors AS planned FROM evaluation_display e
            LEFT JOIN run_selection s ON s.evaluation_id=e.id ORDER BY e.created DESC LIMIT 100""").fetchall()
        return [public(x) for x in rows]


def claim() -> dict | None:
    con = connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        r = con.execute(
            "SELECT * FROM evaluations WHERE state='queued' "
            "ORDER BY CASE priority WHEN 'critica' THEN 4 WHEN 'alta' THEN 3 "
            "WHEN 'normal' THEN 2 ELSE 1 END DESC, created ASC LIMIT 1"
        ).fetchone()
        if r:
            con.execute("UPDATE evaluations SET state='running',updated=? WHERE id=?",
                        (now(), r["id"]))
        con.commit()
        if not r:
            return None
        evaluation = dict(r)
        selection = con.execute("SELECT motors FROM run_selection WHERE evaluation_id=?", (r["id"],)).fetchone()
        if selection:
            evaluation["motors"] = json.loads(selection["motors"])
        row = con.execute("SELECT checks FROM run_checks WHERE evaluation_id=?", (r["id"],)).fetchone()
        if row:
            evaluation["checks"] = json.loads(row[0])
        plan = con.execute("SELECT commands FROM run_commands WHERE evaluation_id=?", (r["id"],)).fetchone()
        evaluation["commands"] = json.loads(plan[0]) if plan else {}
        return evaluation
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def set_state(eid: str, state: str, note: str = "") -> None:
    if state not in {"queued", "running", "cancelling", "cancelled",
                     "succeeded", "partial", "failed", "blocked", "timed_out"}:
        raise ValueError("Estado inválido")
    with connect() as con:
        con.execute("UPDATE evaluations SET state=?,note=?,updated=? WHERE id=? "
                    "AND state NOT IN ('cancelled','succeeded','partial','failed','timed_out')",
                    (state, note[:500], now(), eid))


def cancel(eid: str) -> bool:
    with connect() as con:
        cur = con.execute(
            "UPDATE evaluations SET state=CASE WHEN state='queued' THEN 'cancelled' "
            "ELSE 'cancelling' END, updated=? WHERE id=? "
            "AND state IN ('queued','running')", (now(), eid))
        return bool(cur.rowcount)


def state(eid: str) -> str:
    with connect() as con:
        r = con.execute("SELECT state FROM evaluations WHERE id=?", (eid,)).fetchone()
        return r["state"] if r else "missing"


def token(eid: str) -> str:
    with connect() as con:
        r = con.execute("SELECT token FROM evaluations WHERE id=?", (eid,)).fetchone()
        if not r:
            raise ValueError("Evaluación inexistente")
        return str(r["token"])


def authenticated(eid: str, supplied: str) -> bool:
    # La credencial de transferencia deja de ser válida al finalizar la evaluación.
    with connect() as con:
        row = con.execute("SELECT token,state FROM evaluations WHERE id=?", (eid,)).fetchone()
    return bool(row and row["state"] in ("running", "cancelling")
                and hmac.compare_digest(str(row["token"]), supplied))


def open_input(eid: str) -> zipfile.ZipFile:
    """Abre el ZIP de una evaluación leyéndolo desde disco: nunca lo carga entero en memoria."""
    source = input_source(eid)
    validate_zip(source)
    return zipfile.ZipFile(source if isinstance(source, Path) else io.BytesIO(source))


def input_source(eid: str):
    """Ruta del ZIP guardado para una evaluación, o bytes para la demostración."""
    with connect() as con:
        r = con.execute("SELECT input_id FROM evaluations WHERE id=?", (eid,)).fetchone()
    if not r:
        raise ValueError("Evaluación inexistente")
    if r["input_id"] == "demo":
        return input_bytes(eid)
    path = ROOT / "inputs" / (r["input_id"] + ".zip")
    if not path.is_file():
        raise ValueError("Fuente inexistente o vencida")
    return path


def input_bytes(eid: str) -> bytes:
    with connect() as con:
        r = con.execute("SELECT input_id FROM evaluations WHERE id=?", (eid,)).fetchone()
        if not r:
            raise ValueError("Evaluación inexistente")
        src = r["input_id"]
    if src == "demo":
        if not FIXTURE.is_dir():
            raise ValueError("Fixture de demostración ausente")
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for path in sorted(FIXTURE.rglob("*")):
                if path.is_file() and not path.is_symlink():
                    z.write(path, path.relative_to(FIXTURE).as_posix())
        data = out.getvalue()
    else:
        data = (ROOT / "inputs" / (src + ".zip")).read_bytes()
    validate_zip(data)
    return data


def store_result(eid: str, motor: str, raw: bytes) -> str:
    if motor not in MOTORS:
        raise ValueError("Motor desconocido")
    if len(raw) > MAX_RESULT or not raw:
        raise ValueError("Resultado demasiado grande o vacío")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("Resultado inválido")
    if motor == "cdxgen" and (obj.get("bomFormat") != "CycloneDX"
                               or not isinstance(obj.get("components"), list)):
        raise ValueError("SBOM no válido")
    if motor == "semgrep" and (obj.get("version") != "2.1.0"
                                or not isinstance(obj.get("runs"), list)):
        raise ValueError("SARIF no válido")
    if motor in ("trivy", "trivy-fs") and (not isinstance(obj.get("SchemaVersion"), int)
                                           or not isinstance(obj.get("Results") or [], list)):
        raise ValueError("Resultado Trivy no válido")
    from . import extended
    if motor in extended.CATALOG:
        if obj.get("engine") != motor or obj.get("schema") != 1 or not isinstance(obj.get("findings"),list):
            raise ValueError("Resultado de motor adicional inválido")
        if any(not isinstance(f,dict) or not all(isinstance(f.get(k),str) for k in ("rule","message","path","severity"))
               or not isinstance(f.get("line"),int) for f in obj["findings"]):
            raise ValueError("Hallazgo de motor adicional inválido")
    target = ROOT / "results" / eid
    target.mkdir(mode=0o700, exist_ok=True)
    path = target / MOTORS[motor]
    tmp = target / (MOTORS[motor] + ".tmp")
    with tmp.open("wb") as f:
        os.chmod(tmp, 0o600)
        f.write(raw)
    tmp.replace(path)
    sha = hashlib.sha256(raw).hexdigest()
    with connect() as con:
        con.execute("INSERT OR REPLACE INTO artifacts VALUES(?,?,?,?,?)",
                    (eid, motor, sha, MOTORS[motor], now()))
    return sha


def artifact_bytes(eid: str, motor: str) -> bytes:
    if motor not in MOTORS:
        raise ValueError("Motor desconocido")
    with connect() as con:
        record = con.execute(
            "SELECT sha256 FROM artifacts WHERE evaluation_id=? AND motor=?", (eid, motor)
        ).fetchone()
        if not record:
            raise ValueError("Resultado no encontrado")
    raw = (ROOT / "results" / eid / MOTORS[motor]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != record["sha256"]:
        raise ValueError("La huella del artefacto difiere del registro")
    return raw


STAGES = {"prepare", "scan", "collect", "cleanup"}
TASK_STATES = {"running", "succeeded", "failed", "cancelled", "timed_out",
               "missing", "cleanup_failed", "interrupted", "blocked"}


def start_task(eid: str, motor: str, stage: str) -> None:
    if motor not in MOTORS or stage not in STAGES:
        raise ValueError("Motor o etapa desconocidos")
    with connect() as con:
        con.execute("INSERT INTO engine_tasks(evaluation_id,motor,stage,state,started) "
                    "VALUES(?,?,?,'running',?) "
                    "ON CONFLICT(evaluation_id,motor,stage) DO UPDATE SET "
                    "state='running',started=excluded.started,finished=NULL,detail='',execution_details=NULL",
                    (eid, motor, stage, now()))


def record_execution(eid, motor, stage, details):
    with connect() as con:
        con.execute("UPDATE engine_tasks SET execution_details=? WHERE evaluation_id=? AND motor=? AND stage=?",
                    (json.dumps(details), eid, motor, stage))


def heartbeat(eid: str, motor: str, stage: str, job: str | None = None) -> None:
    with connect() as con:
        con.execute("UPDATE engine_tasks SET heartbeat=?,job=coalesce(?,job) "
                    "WHERE evaluation_id=? AND motor=? AND stage=? AND state='running'",
                    (now(), job, eid, motor, stage))


def set_exit_code(eid: str, motor: str, stage: str, code: int | None) -> None:
    if code is None:
        return
    with connect() as con:
        con.execute("UPDATE engine_tasks SET exit_code=? WHERE evaluation_id=? AND motor=? AND stage=?",
                    (int(code), eid, motor, stage))


def finish_task(eid: str, motor: str, stage: str, state: str,
                detail: str = "") -> None:
    if state not in TASK_STATES - {"running"}:
        raise ValueError("Estado de tarea inválido")
    with connect() as con:
        con.execute("UPDATE engine_tasks SET state=?,finished=?,detail=? "
                    "WHERE evaluation_id=? AND motor=? AND stage=?",
                    (state, now(), detail[:200], eid, motor, stage))


def interrupt_tasks() -> None:
    with connect() as con:
        con.execute("UPDATE engine_tasks SET state='interrupted',finished=?,detail=? "
                    "WHERE state='running'",
                    (now(), "Worker reiniciado; se requiere nueva evaluación"))


def dashboard() -> dict:
    """Datos reales del Core; cobertura de dos motores, sin inferir riesgo."""
    with connect() as con:
        rows = con.execute("""SELECT e.*, s.motors AS planned FROM evaluation_display e
            LEFT JOIN run_selection s ON s.evaluation_id=e.id ORDER BY e.created DESC LIMIT 100""").fetchall()
        artifacts = con.execute("SELECT evaluation_id,motor FROM artifacts "
                                "WHERE evaluation_id IN "
                                "(SELECT id FROM evaluations ORDER BY created DESC LIMIT 100)").fetchall()
    mapping: dict[str, set[str]] = {}
    for item in artifacts:
        mapping.setdefault(item["evaluation_id"], set()).add(item["motor"])
    states: dict[str, int] = {}
    for item in rows:
        states[item["state"]] = states.get(item["state"], 0) + 1
    complete = sum(1 for item in rows if item["state"] == "succeeded"
                   and mapping.get(item["id"])
                   and (not item["planned"] or set(json.loads(item["planned"])) <= mapping[item["id"]]))
    return {"window": "ultimas_100", "total": len(rows), "states": states,
            "complete_enabled": complete, "complete_two_engines": complete,
            "capabilities": [{"name": cap, "engines": motors}
                             for cap, motors in coverage_plan().items()],
            "active": sum(states.get(s, 0) for s in ("queued", "running", "cancelling")),
            "engine_count": len(enabled_motors()),
            "engines": enabled_motors(),
            "latest": [public(item) for item in rows[:6]]}


def insights(eid: str) -> dict | None:
    """Extrae evidencia limitada de artefactos v2; no genera informes aprobados."""
    evaluation = get(eid)
    if evaluation is None:
        return None
    result: dict = {
        "id": eid, "state": evaluation["state"],
        "available": [a["motor"] for a in evaluation["artifacts"]],
        "enabled": enabled_motors(),
        "not_evaluated": [name for name in enabled_motors() if name not in
                          {a["motor"] for a in evaluation["artifacts"]}],
        "semgrep": None, "sbom": None, "sca": None, "limitations": [
            "Resultado técnico de una fotografía, no evaluación de riesgo.",
            "Los hallazgos no están normalizados ni validados por SAE.",
            "No se ejecuta el catálogo completo de herramientas."
        ]
    }
    for motor in result["available"]:
        try:
            value = json.loads(artifact_bytes(eid, motor))
        except (OSError, ValueError, json.JSONDecodeError):
            result["limitations"].append("Artefacto " + motor + " ilegible")
            continue
        if motor == "semgrep":
            all_findings = []
            for run in value.get("runs", []):
                if isinstance(run, dict):
                    all_findings.extend(x for x in run.get("results", [])
                                        if isinstance(x, dict))
            findings = []
            for item in all_findings[:80]:
                locations = item.get("locations", [])
                physical = (locations[0].get("physicalLocation", {}) if locations
                            and isinstance(locations[0], dict) else {})
                artifact = physical.get("artifactLocation", {})
                region = physical.get("region", {})
                msg = item.get("message", {})
                findings.append({
                    "rule": str(item.get("ruleId", "Sin regla"))[:140],
                    "level": str(item.get("level", "warning"))[:30],
                    "message": str(msg.get("text", "") if isinstance(msg, dict) else msg)[:500],
                    "path": str(artifact.get("uri", ""))[:300],
                    "line": region.get("startLine")
                })
            result["semgrep"] = {
                "count": len(all_findings), "shown": len(findings),
                "findings": findings, "truncated": len(all_findings) > len(findings)}
        elif motor == "cdxgen":
            comps = [c for c in value.get("components", []) if isinstance(c, dict)]
            result["sbom"] = {
                "count": len(comps), "shown": min(80, len(comps)),
                "components": [{"name": str(c.get("name", ""))[:180],
                                "version": str(c.get("version", ""))[:100],
                                "type": str(c.get("type", ""))[:40]}
                               for c in comps[:80]],
                "truncated": len(comps) > 80,
                "specVersion": str(value.get("specVersion", ""))}
        elif motor == "trivy":
            findings = []
            for group in value.get("Results", []):
                if not isinstance(group, dict):
                    continue
                for vuln in group.get("Vulnerabilities") or []:
                    if isinstance(vuln, dict):
                        findings.append({
                            "id": str(vuln.get("VulnerabilityID", ""))[:80],
                            "severity": str(vuln.get("Severity", "UNKNOWN"))[:25],
                            "package": str(vuln.get("PkgName", ""))[:120],
                            "target": str(group.get("Target", ""))[:220]
                        })
            result["sca"] = {"count": len(findings), "shown": min(80, len(findings)),
                             "vulnerabilities": findings[:80],
                             "truncated": len(findings) > 80}
    return result
