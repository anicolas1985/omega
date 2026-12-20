"""Inventario del código fuente de una evaluación: partes, endpoints, destinos e higiene.

La extracción de endpoints y la detección de partes son las mismas que usa el informe
(`v3/informe/endpoints.py` y `v3/informe/estructura.py`); acá solo se recorre el ZIP.
"""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import PurePosixPath

from . import data, flow_evidence
from .web.informe.endpoints import (
    _EXT_CODIGO,
    LIMITE_BYTES_ARCHIVO,
    LIMITE_ENDPOINTS,
    extraer_de_codigo,
    extraer_de_openapi_json,
    extraer_de_openapi_yaml,
)
from .web.informe.estructura import detectar_partes, leer_estructura


def inventory(eid: str, *, input_id: str | None = None) -> dict:
    """Lee el ZIP validado de la evaluación en memoria, sin ejecutar el código."""
    source_file = (data.source_bytes(input_id) if input_id == "demo" else
                   data.ROOT / "inputs" / (input_id + ".zip")) if input_id is not None else data.input_source(eid)
    data.validate_zip(source_file)
    with data._zip_file(source_file) as source:
        files = [f for f in source.infolist() if not f.is_dir()]
        paths = [f.filename for f in files]
        endpoints = []
        destinations = []
        paths_set = {PurePosixPath(name) for name in paths}
        hygiene = []
        for path in sorted(paths_set):
            if "node_modules" in path.parts or "vendor" in path.parts:
                continue
            if path.name == "package.json":
                locks = ("package-lock.json","npm-shrinkwrap.json","pnpm-lock.yaml","yarn.lock","bun.lock","bun.lockb")
                present = [str(path.parent / lock) for lock in locks if path.parent / lock in paths_set]
                hygiene.append((str(path),"Lockfile en el mismo directorio",", ".join(present) or "Sin evidencia en ese directorio"))
            if path.name.lower() in ("security.md","codeowners") or path.name.lower().startswith("readme."):
                hygiene.append((str(path),"Documento presente","Encontrado"))
        cert_paths = [str(path) for path in sorted(paths_set) if path.suffix.lower() in
                      (".pem",".crt",".cer",".key",".p12",".pfx",".jks",".pub")]
        skipped = 0
        for f in files:
            path = PurePosixPath(f.filename)
            if any(p in ("node_modules",".git","vendor",".venv") for p in path.parts):
                continue
            spec = path.suffix.lower() in (".json",".yml",".yaml") and any(
                w in path.name.lower() for w in ("openapi","swagger"))
            if not spec and path.suffix.lower() not in _EXT_CODIGO | {".jsx",".tsx"}:
                continue
            if f.file_size > LIMITE_BYTES_ARCHIVO or len(endpoints) >= LIMITE_ENDPOINTS:
                skipped += 1
                continue
            text = source.read(f).decode("utf-8", errors="replace")
            if path.suffix.lower() in (".js",".mjs",".ts",".jsx",".tsx") and len(destinations) < LIMITE_ENDPOINTS:
                destinations.extend(flow_evidence.browser_destinations(text, f.filename)[:LIMITE_ENDPOINTS-len(destinations)])
            if path.suffix.lower() == ".py" and len(destinations) < LIMITE_ENDPOINTS:
                destinations.extend(flow_evidence.destinations(text, f.filename)[:LIMITE_ENDPOINTS-len(destinations)])
            if spec and path.suffix.lower() == ".json":
                try:
                    parsed = extraer_de_openapi_json(json.loads(text), f.filename)
                except (ValueError, RecursionError):
                    skipped += 1
                    continue
            elif spec:
                parsed = extraer_de_openapi_yaml(text, f.filename)
            else:
                parsed = extraer_de_codigo(text, f.filename)
            free = LIMITE_ENDPOINTS - len(endpoints)
            skipped += int(len(parsed) > free)
            endpoints.extend(parsed[:free])
        layout = leer_estructura(source, paths, endpoints)
    return {"fields": (layout or {}).get("campos", []), "parts": detectar_partes(paths), "endpoints": [asdict(ep) for ep in endpoints],
            "skipped": skipped, "hygiene": hygiene, "destinations": destinations, "crypto_files": cert_paths}
