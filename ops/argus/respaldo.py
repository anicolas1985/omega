"""Snapshot del estado persistente de ARGUS y restauración aislada para validarlo."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import tarfile
import tempfile


def open_readonly(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def evidence_index(database):
    with open_readonly(database) as con:
        if con.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("La base SQLite no pasó la verificación de integridad")
        for table in ("assets", "controls", "executions", "audit"):
            con.execute(f"SELECT 1 FROM {table} LIMIT 1")
        rows = con.execute("SELECT id,evidence_sha256 FROM executions WHERE evidence_sha256 IS NOT NULL")
        evidence = {}
        for eid, digest in rows:
            if not re.fullmatch(r"exe-[a-f0-9]{20}", eid) or not re.fullmatch(r"[a-f0-9]{64}", digest):
                raise ValueError("Referencia de evidencia inválida")
            evidence[f"evidencias/{eid}.json"] = digest
        return evidence


def snapshot(database, work):
    copy = work / "argus.sqlite"
    with open_readonly(database) as src, sqlite3.connect(copy) as dst:
        src.backup(dst)
    evidence = evidence_index(copy)
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz") as archive:
        archive.add(copy, arcname="argus.sqlite", recursive=False)
        for name in evidence:
            path = database.parent / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("Falta un archivo de evidencia referenciado")
            archive.add(path, arcname=name, recursive=False)


def restore(archive_path, destination):
    destination.mkdir(mode=0o700, exist_ok=False)
    with tarfile.open(archive_path, mode="r|gz") as archive:
        seen = set()
        expected = {}
        for entry in archive:
            name = entry.name
            if not entry.isfile() or name in seen or (name != "argus.sqlite" and name not in expected):
                raise ValueError("Entrada inesperada en el respaldo")
            path = destination / name
            path.parent.mkdir(mode=0o700, exist_ok=True)
            with archive.extractfile(entry) as source, path.open("xb") as output:
                shutil.copyfileobj(source, output)
            if name == "argus.sqlite":
                expected = evidence_index(path)
            elif hashlib.sha256(path.read_bytes()).hexdigest() != expected[name]:
                raise ValueError("Huella de evidencia incorrecta")
            seen.add(name)
        if seen != {"argus.sqlite", *expected}:
            raise ValueError("Respaldo incompleto")
    print(f"Restauración ARGUS verificada: integridad SQLite y {len(expected)} archivos de evidencia")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    create = commands.add_parser("snapshot")
    create.add_argument("database", type=Path)
    verify = commands.add_parser("restore")
    verify.add_argument("archive", type=Path)
    verify.add_argument("destination", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "snapshot":
        with tempfile.TemporaryDirectory() as tmp:
            snapshot(args.database, Path(tmp))
    else:
        restore(args.archive, args.destination)
