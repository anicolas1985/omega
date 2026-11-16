"""Baja las bases offline de OSV-Scanner para que el escaneo no dependa de api.osv.dev.

Destino: <carpeta>/osv-scalibr/<ecosistema>/all.zip, que es donde OSV-Scanner 2.7 las busca con --offline cuando
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=<carpeta>. (La documentación todavía dice osv-scanner/: es de versiones
anteriores; la prueba de humo del pipeline lo verifica con el binario real.)

- Solo baja lo que cambió (ETag). Cada archivo se baja aparte, se verifica entero y recién ahí reemplaza al anterior:
  un escaneo nunca ve una base a medio bajar.
- Si un ecosistema no se puede bajar, sigue con los demás y conserva la copia anterior si la hay. Termina en 1
  para que la actualización de bases figure incompleta.
- Un 404 no es una falla: OSV no publica base para ese ecosistema (hoy ConanCenter y Bioconductor). Queda anotado en
  el estado, no corta la actualización, y si OSV la empieza a publicar se baja sola.
- Deja estado.json con el resultado de cada ecosistema.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ORIGEN = "https://osv-vulnerabilities.storage.googleapis.com"
# Los que puede encontrar OSV al escanear el código de un repo (nombres exactos de osv-schema).
# GitHub Actions: workflows del CI. GIT: dependencias que apuntan a un repo de git en los lockfiles.
ECOSISTEMAS = ("npm", "PyPI", "Maven", "Go", "crates.io", "RubyGems", "Packagist", "NuGet", "Pub", "Hex",
               "Hackage", "CRAN", "SwiftURL", "ConanCenter", "Julia", "opam", "GHC", "Bioconductor",
               "GitHub Actions", "GIT")
TIEMPO_MAXIMO = 600


def bajar(ecosistema: str, carpeta: Path) -> dict:
    destino = carpeta / ecosistema / "all.zip"
    marca = destino.with_name("all.zip.etag")
    destino.parent.mkdir(parents=True, exist_ok=True)
    pedido = urllib.request.Request(f"{ORIGEN}/{urllib.parse.quote(ecosistema)}/all.zip",
                                    headers={"User-Agent": "omega-bases"})
    if destino.is_file() and marca.is_file():
        pedido.add_header("If-None-Match", marca.read_text().strip())
    try:
        with urllib.request.urlopen(pedido, timeout=TIEMPO_MAXIMO) as respuesta:
            with tempfile.NamedTemporaryFile(dir=destino.parent, prefix=".bajando-", delete=False) as temporal:
                while bloque := respuesta.read(1 << 20):
                    temporal.write(bloque)
            etag = respuesta.headers.get("ETag", "")
        try:
            with zipfile.ZipFile(temporal.name) as archivo:
                roto = archivo.testzip()
                registros = len(archivo.namelist())
            if roto:
                raise zipfile.BadZipFile(f"entrada dañada: {roto}")
        except zipfile.BadZipFile:
            os.unlink(temporal.name)
            raise
        os.chmod(temporal.name, 0o644)
        os.replace(temporal.name, destino)
        if etag:
            marca.write_text(etag)
        return {"ok": True, "cambio": True, "registros": registros, "bytes": destino.stat().st_size}
    except urllib.error.HTTPError as error:
        if error.code == 304:
            return {"ok": True, "cambio": False, "bytes": destino.stat().st_size}
        if error.code == 404:
            return {"ok": True, "publicada": False, "anterior": destino.is_file(),
                    "nota": "OSV no publica una base para este ecosistema"}
        motivo = f"el servidor respondió {error.code}"
    except (urllib.error.URLError, OSError, zipfile.BadZipFile) as error:
        motivo = str(getattr(error, "reason", error))
    anterior = destino.is_file()
    return {"ok": False, "anterior": anterior, "error": motivo + ("; se sigue usando la copia anterior" if anterior else "")}


def main(argv: list[str]) -> int:
    base = Path(argv[1] if len(argv) > 1 else "/bases/osv")
    carpeta = base / "osv-scalibr"
    resultado = {eco: bajar(eco, carpeta) for eco in ECOSISTEMAS}
    estado = {"revisada": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "ecosistemas": resultado}
    (base / "estado.json").write_text(json.dumps(estado, indent=2, ensure_ascii=False) + "\n")
    malos = {e: r["error"] for e, r in resultado.items() if not r["ok"]}
    for ecosistema, motivo in malos.items():
        print(f"{ecosistema}: {motivo}", file=sys.stderr)
    sin_base = [e for e, r in resultado.items() if r.get("publicada") is False]
    if sin_base:
        print(f"OSV no publica base para: {', '.join(sin_base)}")
    return 1 if malos else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
