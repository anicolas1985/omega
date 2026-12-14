"""Informes guardados por el circuito editorial SAE, retirado el 28/11/2026.

La aprobación de informes pasó a DefectDojo. La tabla report_versions queda como registro: sus triggers impiden
modificar o borrar el contenido, y el respaldo sigue verificando la huella SHA-256 de cada versión. OMEGA ya no
crea versiones; solo lee la más reciente de una evaluación para servir su informe cuando el archivo analizado ya
se borró.
"""
from __future__ import annotations

import hashlib
import json

from . import data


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


def huella_valida(content: str, sha256: str) -> bool:
    return hashlib.sha256(content.encode()).hexdigest() == sha256


def ultimo_contenido(eid: str, kind: str) -> dict | None:
    """Contenido del informe guardado más reciente, o None si no hay ninguno."""
    with data.connect() as con:
        row = con.execute("SELECT content,sha256 FROM report_versions WHERE evaluation_id=? AND kind=? "
                          "ORDER BY version DESC LIMIT 1", (eid, kind)).fetchone()
    if row is None:
        return None
    if not huella_valida(row["content"], row["sha256"]):
        raise RuntimeError("Huella de informe incorrecta")
    return json.loads(row["content"])
