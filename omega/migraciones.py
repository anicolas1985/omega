"""Migraciones de la base: cambios de esquema versionados con `PRAGMA user_version`.

Reglas:
- Cada `CREATE TABLE IF NOT EXISTS` de un módulo describe siempre el esquema completo y actual de su
  tabla: una base nueva nace al día sin pasar por las migraciones.
- Todo cambio sobre una tabla que ya puede existir en producción (agregar una columna, un índice o
  mover datos) se agrega también acá, como una migración nueva al final de `MIGRACIONES`, para poner
  al día las bases existentes.
- Una migración publicada no se edita ni se reordena. Debe ser idempotente y tolerar que su tabla
  todavía no exista (en ese caso la crea completa su módulo).

`aplicar()` corre al inicializar la base, en el Core y en el Worker; si ambos arrancan a la vez, el
bloqueo de escritura hace que solo uno aplique cada migración.
"""
from __future__ import annotations

import re
import sqlite3
from typing import Callable

NOMBRE = re.compile(r"^[a-z_][a-z0-9_]*$")


def existe_tabla(con: sqlite3.Connection, tabla: str) -> bool:
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tabla,)).fetchone() is not None


def agregar_columna(con: sqlite3.Connection, tabla: str, columna: str, definicion: str) -> None:
    """Agrega la columna si la tabla existe y todavía no la tiene."""
    if not (NOMBRE.fullmatch(tabla) and NOMBRE.fullmatch(columna)):
        raise ValueError("Nombre de tabla o columna inválido")
    if not existe_tabla(con, tabla):
        return
    if columna not in {fila[1] for fila in con.execute(f"PRAGMA table_info({tabla})")}:
        con.execute(f"ALTER TABLE {tabla} ADD COLUMN {columna} {definicion}")


def _1_engine_tasks_ejecucion(con: sqlite3.Connection) -> None:
    for columna, definicion in (("exit_code", "INTEGER"), ("heartbeat", "TEXT"),
                                ("job", "TEXT"), ("execution_details", "TEXT")):
        agregar_columna(con, "engine_tasks", columna, definicion)


def _2_users_origen(con: sqlite3.Connection) -> None:
    agregar_columna(con, "users", "source", "TEXT NOT NULL DEFAULT 'local'")
    agregar_columna(con, "users", "external_id", "TEXT")


# Tablas del esquema, una por línea en orden alfabético. Cada `CREATE TABLE IF NOT EXISTS` de `omega/`
# debe figurar acá; `tests/test_migraciones.py` falla si aparece una tabla nueva sin registrarla.
TABLAS = frozenset({
    "evaluation_contracts",
    "evaluacion_reglas_estado",
    "alcance_lector",
    "validaciones_dinamicas",
    "architecture_revisions",
    "artifacts",
    "avisos_criticos",
    "storage_settings",
    "audit_log",
    "bases_actualizaciones",
    "catalog_nodes",
    "control_commands",
    "curl_pruebas",
    "curl_resultados",
    "coverage_backlog",
    "dast_historial",
    "defectdojo_config",
    "defectdojo_scheduled",
    "defectdojo_sends",
    "engine_tasks",
    "excepciones_hallazgo",
    "epss",
    "evaluation_context",
    "evaluations",
    "input_revisions",
    "input_sources",
    "input_versions",
    "inputs",
    "intel_status",
    "kev",
    "oidc_config",
    "oidc_pending",
    "portfolio_groups",
    "portfolio_members",
    "product_check_defaults",
    "production_branches",
    "regla_estados",
    "report_versions",
    "run_checks",
    "run_commands",
    "run_labels",
    "run_retries",
    "run_selection",
    "scan_members",
    "scan_profiles",
    "scan_variants",
    "schedules",
    "sessions",
    "settings",
    "users",
    "v3_check_defaults",
    "v3_git_policy",
    "v3_pipeline_tokens",
})


def _3_excepciones_huella(con: sqlite3.Connection) -> None:
    # La tabla se crea al primer uso; en una base nueva ya nace con la columna.
    if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='excepciones'").fetchone():
        columnas = {fila[1] for fila in con.execute("PRAGMA table_info(excepciones)")}
        if "huella" not in columnas:
            con.execute("ALTER TABLE excepciones ADD COLUMN huella TEXT")


def _4_kev_ransomware(con: sqlite3.Connection) -> None:
    agregar_columna(con, "kev", "ransomware", "INTEGER NOT NULL DEFAULT 0")


def _5_excepciones_hallazgo(con: sqlite3.Connection) -> None:
    # Excepciones aprobadas por hallazgo y repositorio. Nombre nuevo: la tabla "excepciones" es la versión anterior.
    con.execute("""CREATE TABLE IF NOT EXISTS excepciones_hallazgo(
        id TEXT PRIMARY KEY,
        repository_id TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        regla TEXT,
        ruta TEXT,
        justificacion TEXT NOT NULL,
        solicitado_por TEXT NOT NULL,
        solicitado_en TEXT NOT NULL,
        aprobado_por TEXT,
        aprobado_en TEXT,
        vence TEXT NOT NULL,
        estado TEXT NOT NULL CHECK(estado IN ('pendiente','activa','revocada')),
        revocado_por TEXT,
        revocado_en TEXT)""")
    con.execute("CREATE INDEX IF NOT EXISTS excepciones_hallazgo_repo "
                "ON excepciones_hallazgo(repository_id, finding_id, estado)")


def _7_validaciones_archivo_linea(con: sqlite3.Connection) -> None:
    # Ubicación del hallazgo para cruzar el veredicto DAST con el hallazgo del informe.
    agregar_columna(con, "validaciones_dinamicas", "archivo", "TEXT")
    agregar_columna(con, "validaciones_dinamicas", "linea", "INTEGER")


def _6_validaciones_dinamicas(con: sqlite3.Connection) -> None:
    # Resultados de la validación dinámica (DAST) por evaluación: validado, descartado o no probado.
    con.execute("""CREATE TABLE IF NOT EXISTS validaciones_dinamicas(
        id TEXT PRIMARY KEY,
        evaluation_id TEXT NOT NULL,
        hallazgo TEXT NOT NULL,
        estado TEXT NOT NULL CHECK(estado IN ('validado','descartado','no_probado')),
        motivo TEXT,
        metodo TEXT,
        ruta TEXT,
        estado_http INTEGER,
        fragmento TEXT,
        imagen TEXT,
        commit_sha TEXT,
        registrado_en TEXT NOT NULL)""")
    con.execute("CREATE INDEX IF NOT EXISTS validaciones_dinamicas_eval "
                "ON validaciones_dinamicas(evaluation_id)")


def _8_historial_dast(con: sqlite3.Connection) -> None:
    # La restricción original de estado sigue siendo válida para lectores anteriores.
    agregar_columna(con, "validaciones_dinamicas", "detalle_estado",
                    "TEXT CHECK(detalle_estado IN ('inconcluso','no_aplicable','error_tecnico'))")
    con.execute("""CREATE TABLE IF NOT EXISTS dast_historial(
        id INTEGER PRIMARY KEY, evaluation_id TEXT NOT NULL, registrado_en TEXT NOT NULL,
        origen TEXT NOT NULL, actor TEXT, sha256 TEXT NOT NULL, resumen TEXT NOT NULL)""")
    con.execute("CREATE INDEX IF NOT EXISTS dast_historial_eval ON dast_historial(evaluation_id,id)")


def _9_users_endurecimiento(con: sqlite3.Connection) -> None:
    agregar_columna(con, "users", "must_change", "INTEGER NOT NULL DEFAULT 0")
    agregar_columna(con, "users", "totp_secret", "TEXT")
    agregar_columna(con, "users", "totp_enabled", "INTEGER NOT NULL DEFAULT 0")
    agregar_columna(con, "users", "totp_last", "INTEGER NOT NULL DEFAULT 0")
    agregar_columna(con, "users", "recovery", "TEXT NOT NULL DEFAULT '[]'")


def _10_curls_verificacion(con: sqlite3.Connection) -> None:
    # Pruebas curl: «bloqueante» y «el error cuenta» llegan al resultado y al informe, y las variables manuales por
    # nodo desaparecen (sus valores pasan a las pruebas que las usaban o quedan en los avisos de la migración).
    agregar_columna(con, "curl_resultados", "bloqueante", "INTEGER NOT NULL DEFAULT 0")
    agregar_columna(con, "curl_resultados", "error_cuenta", "INTEGER NOT NULL DEFAULT 0")
    from .curls import migracion
    migracion.migrar_variables_manuales(con)


def _11_reglas_estado(con: sqlite3.Connection) -> None:
    # Biblioteca de reglas SAST: estados configurados y foto congelada por evaluación. Las evaluaciones anteriores no
    # tienen foto y se analizan con los estados por defecto del catálogo (su veredicto no cambia).
    from . import reglas_estado
    reglas_estado.crear_tablas(con)


# Orden definitivo: la posición de cada migración es su número de versión.
MIGRACIONES: list[tuple[str, Callable[[sqlite3.Connection], None]]] = [
    ("engine_tasks: código de salida, latido, Job y detalle de ejecución", _1_engine_tasks_ejecucion),
    ("users: origen de la cuenta e identificador externo", _2_users_origen),
    ("excepciones: huella de la línea de código del hallazgo", _3_excepciones_huella),
    ("kev: uso conocido en campañas de ransomware", _4_kev_ransomware),
    ("excepciones_hallazgo: excepciones aprobadas con vencimiento", _5_excepciones_hallazgo),
    ("validaciones_dinamicas: resultados DAST por evaluación", _6_validaciones_dinamicas),
    ("validaciones_dinamicas: archivo y línea del hallazgo", _7_validaciones_archivo_linea),
    ("DAST: estados adicionales e historial de resultados", _8_historial_dast),
    ("users: cambio obligatorio de contraseña y verificación en dos pasos (TOTP)", _9_users_endurecimiento),
    ("curls: bloqueante y error que cuenta en los resultados; se eliminan las variables manuales por nodo",
     _10_curls_verificacion),
    ("reglas SAST: estado por regla y categoría, y foto congelada por evaluación", _11_reglas_estado),
]


def version(con: sqlite3.Connection) -> int:
    return con.execute("PRAGMA user_version").fetchone()[0]


def aplicar(con: sqlite3.Connection) -> int:
    """Aplica las migraciones pendientes, cada una en su transacción. Devuelve la versión final."""
    actual = version(con)
    if actual > len(MIGRACIONES):
        # Base migrada por una versión más nueva del código (por ejemplo, tras volver atrás un despliegue).
        # Las migraciones solo agregan, así que el código anterior puede seguir operando.
        print(f"OMEGA datos: la base está en la versión {actual} y este código conoce hasta la "
              f"{len(MIGRACIONES)}; se continúa sin migrar", flush=True)
        return actual
    for numero in range(actual + 1, len(MIGRACIONES) + 1):
        con.execute("BEGIN IMMEDIATE")
        try:
            if version(con) >= numero:  # otro proceso la aplicó mientras se esperaba el bloqueo
                con.execute("ROLLBACK")
                continue
            MIGRACIONES[numero - 1][1](con)
            con.execute(f"PRAGMA user_version={numero}")
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
    return version(con)
