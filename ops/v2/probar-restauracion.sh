#!/usr/bin/env bash
# Restauración de prueba NO destructiva del backup legacy; requiere espacio suficiente.
set -Eeuo pipefail
[[ "$(hostname -s)" == ganimede ]] || exit 2
umask 077
BASE="$HOME/.local/share/omega-backups"
TARGET_BASE="$HOME/.local/share/omega-restore-tests"
mkdir -p "$TARGET_BASE"
chmod 700 "$TARGET_BASE"
BACKUP=""
for archive in "$BASE"/omega-datos-pre-v2-*.tar.gz; do
  [[ -f "$archive" && -f "$archive.sha256" ]] || continue
  if sha256sum -c "$archive.sha256" >/dev/null 2>&1 && gzip -t "$archive"; then
    BACKUP="$archive"
    break
  fi
done
[[ -n "$BACKUP" ]] || { echo "No existe backup histórico verificable" >&2; exit 2; }
RESTORE_DIR="$(mktemp -d "$TARGET_BASE/restore-XXXXXXXX")"
trap 'rm -rf -- "$RESTORE_DIR"' EXIT
echo "== Restauración temporal desde backup verificado, sin tocar PVC histórico =="
python3 - "$BACKUP" "$RESTORE_DIR" <<'PY'
import hashlib
import os
import pathlib
import shutil
import sys
import tarfile
import sqlite3

backup = pathlib.Path(sys.argv[1])
dest = pathlib.Path(sys.argv[2])
with tarfile.open(backup, "r:gz") as tar:
    members = tar.getmembers()
    files = [m for m in members if m.isfile()]
    total = sum(m.size for m in files)
    free = shutil.disk_usage(dest).free
    if free < total + 2 * 1024**3:
        raise SystemExit("Espacio insuficiente para restaurar el contenido sin riesgo")
    for item in members:
        parts = pathlib.PurePosixPath(item.name).parts
        if item.name.startswith("/") or ".." in parts:
            raise SystemExit("Backup contiene ruta inválida")
        if not (item.isfile() or item.isdir()):
            raise SystemExit("Backup contiene enlace o recurso especial; revisar antes de restaurar")
    tar.extractall(dest, filter="data")
    # Validación integral de integridad estructural de los archivos restaurados.
    for member in files:
        path = dest / member.name
        if not path.is_file() or path.stat().st_size != member.size:
            raise SystemExit("Restauración incompleta: tamaños no coinciden")
    # Verificación criptográfica sobre muestra determinista de archivos del archivo original.
    sample = sorted(files, key=lambda x: x.name)[:40] + sorted(files, key=lambda x: x.size, reverse=True)[:10]
    checked = set()
    for item in sample:
        if item.name in checked:
            continue
        checked.add(item.name)
        stream = tar.extractfile(item)
        if stream is None:
            raise SystemExit("No se pudo abrir archivo respaldado")
        h1 = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024*1024), b""):
            h1.update(chunk)
        h2 = hashlib.sha256()
        with (dest/item.name).open("rb") as restored:
            for chunk in iter(lambda: restored.read(1024*1024), b""):
                h2.update(chunk)
        if h1.digest() != h2.digest():
            raise SystemExit("Restauración incompleta: hash diferente")
    # La extracción de SQLite puede contener múltiples bases históricas: probar cada DB identificable.
    checked_db = 0
    for file in dest.rglob("*.sqlite3"):
        con = sqlite3.connect(f"file:{file}?mode=ro", uri=True)
        try:
            if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise SystemExit("SQLite restaurada no supera integridad")
            checked_db += 1
        finally:
            con.close()
    print("Restore aislado OK: archivos=",len(files),
          " tamaño total MiB=",total//(1024**2),
          " archivos SHA-256 comparados=",len(checked),
          " SQLite verificadas=",checked_db)
PY
echo "Restauración verificada y espacio temporal eliminado sin afectar original."
