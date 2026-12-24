"""Persistencia local, transaccional y sin dependencias externas."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import time
import stat
import uuid
import zipfile
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

from . import config
from .errores import EntradaInvalida

ROOT = config.DATA
FIXTURE = Path("/opt/omega/fixture")
if not FIXTURE.is_dir():
    FIXTURE = Path(__file__).resolve().parents[1] / "prueba" / "repo-demo"
from . import migraciones
from .engines import CHECKS, CONTRACTS
MOTORS = {name: contract["output"] for name, contract in CONTRACTS.items()}


def enabled_motors() -> list[str]:
    from .engines import enabled_names
    return enabled_names()

PRIORITIES = {"critica": 4, "alta": 3, "normal": 2, "baja": 1}
MAX_ZIP = 600 * 1024 * 1024
MAX_UNZIPPED = 2 * 1024 * 1024 * 1024
MAX_ARCHIVOS_ZIP = 10000
# Tope del total de entradas (directorios incluidos): evita que un ZIP con millones de directorios vacíos consuma memoria.
MAX_ENTRADAS_ZIP = MAX_ARCHIVOS_ZIP * 10
def _dias_retencion() -> int:
    """OMEGA_RETENCION_FUENTES_DIAS, entre 1 y 365. Un valor inválido deja el default de 7 días."""
    texto = os.getenv("OMEGA_RETENCION_FUENTES_DIAS", "").strip()
    return int(texto) if texto.isdecimal() and 1 <= int(texto) <= 365 else 7


RETENCION_DIAS = _dias_retencion()
# Estados en los que una evaluación todavía puede necesitar su ZIP.
ESTADOS_ACTIVOS = ("queued", "running", "cancelling", "interrupted")
# Un tmp-*.part más viejo que esto quedó de una carga interrumpida.
TMP_HUERFANO_SEGUNDOS = 3600
MAX_RESULT = 10 * 1024 * 1024


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class _Conexion(sqlite3.Connection):
    """Al salir del bloque with, además de confirmar o deshacer, cierra la conexión."""

    def __exit__(self, *excepcion):
        try:
            return super().__exit__(*excepcion)
        finally:
            self.close()


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(ROOT / "omega-v2.sqlite3", timeout=30, isolation_level=None, factory=_Conexion)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=30000")
    con.execute("PRAGMA journal_mode=WAL")
    return con


def initialize() -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    for directory in ("inputs", "results"):
        (ROOT / directory).mkdir(mode=0o700, exist_ok=True)
    with connect() as con:
        from .web import variants
        variants.initialize(con)
        con.executescript("""
        CREATE TABLE IF NOT EXISTS evaluation_contracts(
          evaluation_id TEXT PRIMARY KEY, document TEXT NOT NULL, inventory TEXT NOT NULL);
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
        CREATE TABLE IF NOT EXISTS input_versions(input_id TEXT PRIMARY KEY, version TEXT NOT NULL,
            origen TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS input_sources(input_id TEXT PRIMARY KEY, source_type TEXT NOT NULL,
          secret_alias TEXT);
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
        CREATE TABLE IF NOT EXISTS storage_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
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
          exit_code INTEGER, heartbeat TEXT, job TEXT, execution_details TEXT,
          PRIMARY KEY(evaluation_id,motor,stage));
        CREATE TABLE IF NOT EXISTS architecture_revisions(
          repository_id TEXT NOT NULL, revision INTEGER NOT NULL,
          sha256 TEXT NOT NULL, snapshot TEXT NOT NULL, created TEXT NOT NULL,
          PRIMARY KEY(repository_id,revision));
        CREATE INDEX IF NOT EXISTS ix_catalog_parent ON catalog_nodes(parent_id);
        """)
        from .curls import almacen as _curls
        _curls.initialize(con)
        from .curls import evaluacion as _curls_evaluacion
        _curls_evaluacion.initialize(con)
        from . import bases as _bases
        _bases.initialize(con)
        from . import reglas_estado
        reglas_estado.crear_tablas(con)
        migraciones.aplicar(con)


def _zip_file(source):
    return zipfile.ZipFile(source if isinstance(source, Path) else io.BytesIO(source))


def validate_zip(source) -> None:
    """Valida un ZIP en memoria (bytes) o en disco (Path), sin copiarlo completo."""
    size = source.stat().st_size if isinstance(source, Path) else len(source)
    if not size or size > MAX_ZIP:
        raise EntradaInvalida("ZIP vacío o superior al límite de 600 MiB")
    try:
        with _zip_file(source) as z:
            members = z.infolist()
            if len(members) > MAX_ENTRADAS_ZIP:
                raise EntradaInvalida(f"El ZIP tiene {len(members)} entradas; el máximo es {MAX_ENTRADAS_ZIP}")
            archivos = sum(1 for m in members if not m.is_dir())
            if not archivos:
                raise EntradaInvalida("El ZIP está vacío")
            if archivos > MAX_ARCHIVOS_ZIP:
                raise EntradaInvalida(f"El ZIP tiene {archivos} archivos; el máximo es {MAX_ARCHIVOS_ZIP}")
            total, names = 0, set()
            for member in members:
                name = member.filename.replace("\\", "/")
                if name in names:  # al extraer, la segunda copia haría fallar a todos los motores
                    raise EntradaInvalida("ZIP con entradas duplicadas")
                names.add(name)
                p = Path(name)
                parts = p.parts
                if not parts or p.is_absolute() or ".." in parts or ":" in parts[0]:
                    raise EntradaInvalida("Ruta no permitida en ZIP")
                if (member.external_attr >> 16) & 0o170000 == stat.S_IFLNK:
                    raise EntradaInvalida("ZIP con enlaces simbólicos")
                total += member.file_size
                if total > MAX_UNZIPPED:
                    raise EntradaInvalida("Contenido descomprimido demasiado grande")
    except (zipfile.BadZipFile, EOFError) as exc:
        raise EntradaInvalida("Archivo ZIP inválido") from exc


def temp_input() -> Path:
    """Ruta temporal dentro de inputs/, en el mismo volumen que las entradas guardadas."""
    return ROOT / "inputs" / ("tmp-" + uuid.uuid4().hex + ".part")


def store_input(blob: bytes, filename: str = "repositorio.zip") -> str:
    validate_zip(blob)
    prune_inputs()
    input_id = "src-" + uuid.uuid4().hex[:20]
    path = ROOT / "inputs" / (input_id + ".zip")
    with path.open("xb") as f:
        os.chmod(path, 0o600)
        f.write(blob)
    with connect() as con:
        con.execute("INSERT INTO inputs VALUES(?,?,?,?)",
                    (input_id, hashlib.sha256(blob).hexdigest(), filename[:120], now()))
    return input_id


VERSION_VALIDA = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")


def store_version(input_id: str, version: str, origen: str) -> None:
    """Versión que declara el propio código (por ejemplo, el archivo VERSION), para la trazabilidad."""
    if VERSION_VALIDA.fullmatch(version):
        with connect() as con:
            con.execute("INSERT OR REPLACE INTO input_versions VALUES(?,?,?)", (input_id, version, origen[:120]))


def store_file(temp: Path, filename: str = "repositorio.zip") -> str:
    """Mueve un ZIP ya escrito en disco a inputs/ y registra su hash. No lo carga en memoria.

    Cada carga es independiente: no se deduplica por hash. El ZIP vence según RETENCION_DIAS.
    """
    validate_zip(temp)
    prune_inputs()
    digest = hashlib.sha256()
    with temp.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    input_id = "src-" + uuid.uuid4().hex[:20]
    dest = ROOT / "inputs" / (input_id + ".zip")
    os.chmod(temp, 0o600)
    os.replace(temp, dest)
    with connect() as con:
        con.execute("INSERT INTO inputs VALUES(?,?,?,?)",
                    (input_id, digest.hexdigest(), filename[:120], now()))
    return input_id


def purge_input(eid: str) -> bool:
    """Borra el ZIP de una evaluación una vez generados los informes. Conserva el registro."""
    with connect() as con:
        r = con.execute("SELECT input_id FROM evaluations WHERE id=?", (eid,)).fetchone()
    if not r or r["input_id"] == "demo":
        return False
    path = ROOT / "inputs" / (r["input_id"] + ".zip")
    existed = path.is_file()
    path.unlink(missing_ok=True)
    return existed


def _fuentes_en_uso(con) -> set[str]:
    """Entradas que todavía necesita alguien: evaluaciones activas y programaciones de copia fija.

    Una programación con política "branch" descarga el último commit en cada corrida, así que no
    depende del ZIP original; las de "snapshot" repiten la misma copia y sí lo necesitan.
    """
    en_uso = {row["input_id"] for row in con.execute(
        f"SELECT DISTINCT input_id FROM evaluations WHERE state IN ({','.join('?' * len(ESTADOS_ACTIVOS))})",
        ESTADOS_ACTIVOS).fetchall()}
    existe = con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schedules'").fetchone()
    if existe:
        for row in con.execute("SELECT payload FROM schedules WHERE state='active'").fetchall():
            try:
                payload = json.loads(row["payload"])
            except (TypeError, ValueError):
                continue
            if payload.get("source_policy") != "branch" and payload.get("input_id"):
                en_uso.add(payload["input_id"])
    return en_uso


def retention_days() -> int:
    """Días de retención: los que se fijan desde Ajustes; si no hay, OMEGA_RETENCION_FUENTES_DIAS o 7."""
    try:
        with connect() as con:
            row = con.execute("SELECT value FROM storage_settings WHERE key='dias_fuentes'").fetchone()
    except sqlite3.OperationalError:
        row = None
    if row and str(row["value"]).isdecimal() and 1 <= int(row["value"]) <= 365:
        return int(row["value"])
    return RETENCION_DIAS


def set_retention_days(value, actor: str) -> int:
    if not (isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 365):
        raise EntradaInvalida("La retención debe ser un número de días entre 1 y 365")
    with connect() as con:
        con.execute("INSERT OR REPLACE INTO storage_settings VALUES('dias_fuentes', ?)", (str(value),))
    from . import auth
    auth.audit(actor, "ajustes.almacenamiento", f"dias={value}")
    return value


def _vencidas(con, days: int) -> list:
    """ZIP vencidos que nadie está usando: (id, bytes) por cada entrada."""
    cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat()
    en_uso = _fuentes_en_uso(con)
    carpeta = ROOT / "inputs"
    salida = []
    for row in con.execute("SELECT id FROM inputs WHERE created < ?", (cutoff,)).fetchall():
        if row["id"] in en_uso:
            continue
        ruta = carpeta / (row["id"] + ".zip")
        try:
            tamano = ruta.stat().st_size
        except OSError:
            tamano = 0
        salida.append((row["id"], tamano))
    return salida


def storage_report(days: int | None = None) -> dict:
    """Uso del volumen de fuentes y cuánto liberaría la limpieza. No modifica nada."""
    days = days or retention_days()
    carpeta = ROOT / "inputs"
    total = archivos = 0
    for ruta in carpeta.glob("*.zip"):
        try:
            total += ruta.stat().st_size
            archivos += 1
        except OSError:
            pass
    with connect() as con:
        vencidas = _vencidas(con, days)
        en_uso = len(_fuentes_en_uso(con))
    return {
        "dias_retencion": days,
        "archivos": archivos,
        "bytes": total,
        "vencidas_archivos": len(vencidas),
        "vencidas_bytes": sum(tamano for _, tamano in vencidas),
        "en_uso": en_uso,
    }


def prune_inputs(days: int | None = None, *, dry_run: bool = False) -> int:
    """Borra los ZIP vencidos y los tmp-*.part huérfanos. Devuelve la cantidad de ZIP borrados
    (o que se borrarían, con dry_run=True).

    No borra lo que una evaluación activa o una programación de copia fija todavía necesita.
    """
    days = days or retention_days()
    carpeta = ROOT / "inputs"
    if not dry_run:
        limite_tmp = time.time() - TMP_HUERFANO_SEGUNDOS
        for parte in carpeta.glob("tmp-*.part"):
            try:
                if parte.stat().st_mtime < limite_tmp:
                    parte.unlink(missing_ok=True)
            except OSError:
                pass
    with connect() as con:
        vencidas = _vencidas(con, days)
        if not dry_run:
            for input_id, _ in vencidas:
                (carpeta / (input_id + ".zip")).unlink(missing_ok=True)
                con.execute("DELETE FROM inputs WHERE id=?", (input_id,))
    return len(vencidas)


def background(stop) -> None:
    """Hilo del Core: aplica la retención cada hora, sin esperar a que alguien suba un archivo."""
    while not stop.is_set():
        try:
            prune_inputs()
            retry_evaluation_cleanup()
        except Exception as exc:
            print("OMEGA retención:", type(exc).__name__, flush=True)
        stop.wait(3600)


def create(input_id: str, priority: str, repository_id: str | None = None, *, source_name: str = "", branch: str = "", motors=None, checks=None, trial=None, frozen=None, on_create=None, transaction=None) -> str:
    if checks is not None:
        if motors is not None or not isinstance(checks,list) or not checks or any(not isinstance(c,str) or c not in CHECKS for c in checks):
            raise EntradaInvalida("Selección de capacidades inválida")
        checks = sorted(set(checks))
        motors = [CHECKS[c][1] for c in checks]
    if motors is not None:
        available = enabled_motors()
        if not isinstance(motors, list) or not motors or any(not isinstance(m, str) or m not in available for m in motors):
            raise EntradaInvalida("Selección de análisis inválida")
        pending = list(motors)
        selected = set()
        while pending:
            motor = pending.pop()
            if motor in selected:
                continue
            if motor not in available:
                raise EntradaInvalida("Dependencia de motor no disponible")
            selected.add(motor)
            pending.extend(CONTRACTS[motor]["depends"])
        motors = sorted(selected)
    for value in (source_name, branch):
        if not isinstance(value, str) or len(value) > 160 or not all(ch.isprintable() for ch in value):
            raise EntradaInvalida("Nombre de fuente o rama inválido")
    if priority not in PRIORITIES:
        raise EntradaInvalida("Prioridad inválida")
    if repository_id is not None:
        from . import catalog
        if not catalog.lineage(repository_id):
            raise EntradaInvalida("Repositorio de catálogo inexistente")
    if input_id != "demo":
        with connect() as con:
            if con.execute("SELECT 1 FROM inputs WHERE id=?", (input_id,)).fetchone() is None:
                raise EntradaInvalida("Fuente no encontrada")
    from . import source_map
    from .web.informe import contrato
    from .web.informe.endpoints import Endpoint
    inventory = source_map.inventory("", input_id=input_id)
    document, _ = contrato.construir(source_name or input_id, "",
                                    [Endpoint(**ep) for ep in inventory["endpoints"]], [], inventory.get("fields"))
    from .web import backlog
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
        from . import reglas_estado
        reglas_estado.congelar(con, eid)  # foto de los estados de las reglas SAST: el análisis no cambia después
        if repository_id:
            con.execute("INSERT INTO evaluation_context VALUES(?,?)",
                        (eid, repository_id))
        if profile:
            desired = backlog.desired_functions(con, checks or ())
            con.executemany("INSERT INTO coverage_backlog VALUES(?,?,?)",
                            [(eid, group, technology) for group, technology in backlog.missing(*profile, desired)])
        revision = con.execute("SELECT revision FROM input_revisions WHERE input_id=?", (input_id,)).fetchone()
        if revision:
            document["info"]["version"] = revision[0]
        con.execute("INSERT INTO evaluation_contracts VALUES(?,?,?)",
                    (eid, json.dumps(document), json.dumps(inventory)))
        if on_create:
            on_create(con, eid)
    return eid


def list_display() -> list[dict]:
    """Todas las evaluaciones para las pantallas de v3, de la más nueva a la más vieja."""
    with connect() as con:
        rows = con.execute("""SELECT d.*, s.source_type, s.secret_alias FROM evaluation_display d
            LEFT JOIN input_sources s ON s.input_id=d.input_id ORDER BY d.created DESC,d.id DESC""")
        return [{**public(row), "source_type": row["source_type"] or "zip", "secret_alias": row["secret_alias"]}
                for row in rows]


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
        # Función que cumple cada herramienta en esta evaluación: los controles elegidos, o sus capacidades por defecto.
        elegidos = result["checks"]
        result["functions"] = {m: ([CHECKS[c][0] for c in elegidos if c in CHECKS and CHECKS[c][1] == m]
                                   if elegidos is not None else []) or list(CONTRACTS[m]["capabilities"])
                               for m in result["motors"]}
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


def retry_missing(evaluation, motor=None):
    """Un hijo por selección sin evidencia sobre la misma fuente, aun con solicitudes concurrentes."""
    parent = evaluation["id"]
    if evaluation["state"] not in {"partial", "failed", "timed_out", "interrupted"}:
        raise EntradaInvalida("La evaluación debe haber terminado con cobertura pendiente.")
    pending = set(evaluation["motors"]) - {a["motor"] for a in evaluation["artifacts"]}
    if not pending:
        raise EntradaInvalida("Todos los motores ya entregaron evidencia.")
    if motor is not None:
        if not isinstance(motor, str) or motor not in pending:
            raise EntradaInvalida("Seleccioná un motor pendiente de esta evaluación.")
        # Con uno solo, el reintento colectivo y el individual son la misma solicitud.
        if len(pending) > 1:
            parent += ":" + motor
        pending = {motor}
    with connect() as con:
        existing = con.execute("SELECT child_id FROM run_retries WHERE parent_id=?", (parent,)).fetchone()
        plan = con.execute("SELECT commands,trial FROM run_commands WHERE evaluation_id=?", (evaluation["id"],)).fetchone()
    if existing:
        return existing[0]
    if plan and plan["trial"]:
        raise EntradaInvalida("Repetí la prueba desde la ficha del control.")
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
        raise EntradaInvalida("Estado inválido")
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


def delete_evaluation(eid: str, actor: str) -> bool | None:
    """Retira una evaluación terminal y conserva su auditoría y la fuente compartida."""
    if not re.fullmatch(r"ev-[a-f0-9]{20}", eid):
        raise EntradaInvalida("Identificador de evaluación inválido")
    with connect() as con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT state FROM evaluations WHERE id=?", (eid,)).fetchone()
        if row is None:
            if not con.execute("SELECT 1 FROM audit_log WHERE action='evaluacion.borrado' AND resource=?",
                               (eid,)).fetchone():
                return None
        else:
            if row["state"] not in {"succeeded", "partial", "failed", "cancelled", "blocked", "timed_out"}:
                raise EntradaInvalida("Solo se pueden eliminar evaluaciones finalizadas.")
            if con.execute("SELECT 1 FROM report_versions WHERE evaluation_id=?", (eid,)).fetchone():
                raise EntradaInvalida("Esta evaluación tiene versiones de informe archivadas e inmutables.")
            for table in ("evaluation_contracts", "validaciones_dinamicas", "dast_historial",
                          "artifacts", "engine_tasks", "evaluation_context", "run_commands",
                          "run_checks", "run_selection", "run_labels", "coverage_backlog", "defectdojo_scheduled",
                          "curl_resultados", "evaluacion_reglas_estado"):
                con.execute(f"DELETE FROM {table} WHERE evaluation_id=?", (eid,))
            con.execute("DELETE FROM run_retries WHERE parent_id=? OR parent_id LIKE ? OR child_id=?",
                        (eid, eid + ":%", eid))
            con.execute("UPDATE schedules SET last_run=NULL WHERE last_run=?", (eid,))
            con.execute("DELETE FROM evaluations WHERE id=?", (eid,))
            con.execute("INSERT INTO audit_log(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                        (now(), actor, "evaluacion.borrado", eid, row["state"]))
    return remove_evaluation_results(eid)


def remove_evaluation_results(eid: str) -> bool:
    try:
        shutil.rmtree(ROOT / "results" / eid)
    except FileNotFoundError:
        pass
    except OSError as exc:
        print("OMEGA limpieza de evaluación:", eid, type(exc).__name__, flush=True)
        return False
    return True


def retry_evaluation_cleanup() -> None:
    with connect() as con:
        rows = con.execute("SELECT DISTINCT resource FROM audit_log WHERE action='evaluacion.borrado'").fetchall()
    for row in rows:
        eid = row["resource"]
        if re.fullmatch(r"ev-[a-f0-9]{20}", eid) and (ROOT / "results" / eid).exists():
            remove_evaluation_results(eid)


def state(eid: str) -> str:
    with connect() as con:
        r = con.execute("SELECT state FROM evaluations WHERE id=?", (eid,)).fetchone()
        return r["state"] if r else "missing"


def token(eid: str) -> str:
    with connect() as con:
        r = con.execute("SELECT token FROM evaluations WHERE id=?", (eid,)).fetchone()
        if not r:
            raise EntradaInvalida("Evaluación inexistente")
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
        raise EntradaInvalida("Evaluación inexistente")
    if r["input_id"] == "demo":
        return input_bytes(eid)
    path = ROOT / "inputs" / (r["input_id"] + ".zip")
    if not path.is_file():
        raise EntradaInvalida("Fuente inexistente o vencida")
    return path


def input_bytes(eid: str) -> bytes:
    with connect() as con:
        r = con.execute("SELECT input_id FROM evaluations WHERE id=?", (eid,)).fetchone()
        if not r:
            raise EntradaInvalida("Evaluación inexistente")
        src = r["input_id"]
    return source_bytes(src)


def source_bytes(src: str) -> bytes:
    if src == "demo":
        if not FIXTURE.is_dir():
            raise EntradaInvalida("Fixture de demostración ausente")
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
        raise EntradaInvalida("Motor desconocido")
    if len(raw) > MAX_RESULT or not raw:
        raise EntradaInvalida("Resultado demasiado grande o vacío")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise EntradaInvalida("Resultado inválido")
    if motor == "cdxgen" and (obj.get("bomFormat") != "CycloneDX"
                               or not isinstance(obj.get("components"), list)):
        raise EntradaInvalida("SBOM no válido")
    if motor in ("semgrep", "opengrep") and (obj.get("version") != "2.1.0"
                                or not isinstance(obj.get("runs"), list)):
        raise EntradaInvalida("SARIF no válido")
    if motor == "dast":
        from . import validaciones_dinamicas
        if obj.get("version") != 1:
            raise EntradaInvalida("Resultado DAST no válido")
        validaciones_dinamicas.validar(obj)
    if motor in ("trivy", "trivy-fs", "trivy-image") and (not isinstance(obj.get("SchemaVersion"), int)
                                           or not isinstance(obj.get("Results") or [], list)):
        raise EntradaInvalida("Resultado Trivy no válido")
    from . import extended
    if motor in extended.CATALOG and motor != "opengrep":  # Opengrep entrega SARIF, no el formato adicional.
        if obj.get("engine") != motor or obj.get("schema") != 1 or not isinstance(obj.get("findings"),list):
            raise EntradaInvalida("Resultado de motor adicional inválido")
        if any(not isinstance(f,dict) or not all(isinstance(f.get(k),str) for k in ("rule","message","path","severity"))
               or not isinstance(f.get("line"),int) for f in obj["findings"]):
            raise EntradaInvalida("Hallazgo de motor adicional inválido")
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
        con.execute("BEGIN IMMEDIATE")
        con.execute("INSERT OR REPLACE INTO artifacts VALUES(?,?,?,?,?)",
                    (eid, motor, sha, MOTORS[motor], now()))
        if motor == "dast":
            validaciones_dinamicas.registrar(con, eid, obj, "motor", None, sha)
    return sha


def artifact_bytes(eid: str, motor: str) -> bytes:
    if motor not in MOTORS:
        raise EntradaInvalida("Motor desconocido")
    with connect() as con:
        record = con.execute(
            "SELECT sha256 FROM artifacts WHERE evaluation_id=? AND motor=?", (eid, motor)
        ).fetchone()
        if not record:
            raise EntradaInvalida("Resultado no encontrado")
    raw = (ROOT / "results" / eid / MOTORS[motor]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != record["sha256"]:
        raise EntradaInvalida("La huella del artefacto difiere del registro")
    return raw


STAGES = {"prepare", "deps", "scan", "collect", "cleanup"}
TASK_STATES = {"running", "succeeded", "failed", "cancelled", "timed_out",
               "missing", "cleanup_failed", "interrupted", "blocked"}


def start_task(eid: str, motor: str, stage: str) -> None:
    if motor not in MOTORS or stage not in STAGES:
        raise EntradaInvalida("Motor o etapa desconocidos")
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


def record_log(eid: str, motor: str, stage: str, log: str) -> None:
    """Guarda las últimas líneas del registro de la herramienta junto al resto del detalle de ejecución."""
    if not log:
        return
    with connect() as con:
        row = con.execute("SELECT execution_details FROM engine_tasks WHERE evaluation_id=? AND motor=? AND stage=?",
                          (eid, motor, stage)).fetchone()
        details = json.loads(row["execution_details"]) if row and row["execution_details"] else {}
        details["log"] = log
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
        raise EntradaInvalida("Estado de tarea inválido")
    with connect() as con:
        con.execute("UPDATE engine_tasks SET state=?,finished=?,detail=? "
                    "WHERE evaluation_id=? AND motor=? AND stage=?",
                    (state, now(), detail[:300], eid, motor, stage))


def interrupt_tasks() -> None:
    with connect() as con:
        con.execute("UPDATE engine_tasks SET state='interrupted',finished=?,detail=? "
                    "WHERE state='running'",
                    (now(), "Worker reiniciado; se requiere nueva evaluación"))
