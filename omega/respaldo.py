"""Respaldo y verificación del estado de OMEGA v2.

`respaldar`: escribe en stdout un tar.gz con una copia consistente de la base (API de backup de
SQLite, válida con escrituras en curso) y los resultados, entradas y evidencias.
`verificar DIR`: comprueba un respaldo ya extraído: integridad SQLite, conteos y huellas de las
versiones de informes congeladas. No modifica nada.
"""
from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import sys
import tarfile
import time
from pathlib import Path

from . import data

INCLUIR = ("results",)
# Las fuentes ZIP solo se incluyen con --con-fuentes: los git se reconstruyen desde el commit.
INCLUIR_FUENTES = ("inputs",)


def _sha256(path: Path) -> str:
    """Huella por partes: las entradas pueden pesar cientos de MiB y esto corre dentro del Core."""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def respaldar(out=None, con_fuentes: bool = False) -> dict:
    out = out or sys.stdout.buffer
    tmp = data.ROOT / ".respaldo.sqlite3"
    tmp.unlink(missing_ok=True)
    src = sqlite3.connect(data.ROOT / "omega-v2.sqlite3")
    dst = sqlite3.connect(tmp)
    with dst:
        src.backup(dst)
    src.close(); dst.close()
    manifest = {"formato": 1, "creado": data.now(), "fuentes": con_fuentes, "archivos": {}}
    try:
        with tarfile.open(fileobj=out, mode="w|gz") as tar:
            def add(path: Path, name: str) -> None:
                digest = _sha256(path)
                manifest["archivos"][name] = digest
                tar.add(path, arcname=name, recursive=False)
            add(tmp, "omega-v2.sqlite3")
            for folder in INCLUIR + (INCLUIR_FUENTES if con_fuentes else ()):
                base = data.ROOT / folder
                if base.is_dir():
                    for path in sorted(base.rglob("*")):
                        if path.is_file() and not path.is_symlink():
                            add(path, folder + "/" + path.relative_to(base).as_posix())
            raw = json.dumps(manifest, ensure_ascii=False, indent=1).encode()
            info = tarfile.TarInfo("MANIFIESTO.json"); info.size = len(raw); info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(raw))
    finally:
        tmp.unlink(missing_ok=True)
    return manifest


def verificar(folder: Path) -> dict:
    manifest = json.loads((folder / "MANIFIESTO.json").read_text())
    malos = [name for name, digest in manifest["archivos"].items()
             if not (folder / name).is_file()
             or _sha256(folder / name) != digest]
    con = sqlite3.connect(f"file:{folder / 'omega-v2.sqlite3'}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    integridad = con.execute("PRAGMA integrity_check").fetchone()[0]
    tablas = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conteos = {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
               for t in ("evaluations", "artifacts", "users", "report_versions", "audit_log", "catalog_nodes")
               if t in tablas}
    informes_alterados = []
    if "report_versions" in tablas:
        for row in con.execute("SELECT id,content,sha256 FROM report_versions"):
            if hashlib.sha256(row["content"].encode()).hexdigest() != row["sha256"]:
                informes_alterados.append(row["id"])
    artefactos_faltantes = []
    if "artifacts" in tablas:
        for row in con.execute("SELECT evaluation_id,filename FROM artifacts"):
            base = folder / "results" / row["evaluation_id"] / row["filename"]
            if not (base.is_file() or base.with_name(base.name + ".gz").is_file()):
                artefactos_faltantes.append(row["evaluation_id"] + "/" + row["filename"])
    con.close()
    resultado = {"integridad_sqlite": integridad, "archivos": len(manifest["archivos"]),
                 "huellas_que_no_coinciden": malos, "conteos": conteos,
                 "informes_con_huella_alterada": informes_alterados,
                 "artefactos_faltantes": artefactos_faltantes[:20]}
    resultado["ok"] = (integridad == "ok" and not malos and not informes_alterados and not artefactos_faltantes)
    return resultado


def main() -> None:
    if sys.argv[1:] in (["respaldar"], ["respaldar", "--con-fuentes"]):
        manifest = respaldar(con_fuentes=sys.argv[-1] == "--con-fuentes")
        print(f"Respaldo: {len(manifest['archivos'])} archivos", file=sys.stderr)
    elif len(sys.argv) == 3 and sys.argv[1] == "verificar":
        resultado = verificar(Path(sys.argv[2]))
        print(json.dumps(resultado, ensure_ascii=False))
        raise SystemExit(0 if resultado["ok"] else 2)
    else:
        raise SystemExit("Uso: python3 -m omega.respaldo respaldar > archivo.tar.gz | verificar DIR")


if __name__ == "__main__":
    main()
