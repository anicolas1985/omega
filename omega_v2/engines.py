"""Contrato de motores: imagen por digest, capacidades, dependencias del DAG y salida esperada.

Agregar un motor es agregar una entrada en CONTRACTS; Core, Worker, Jobs y la política de
admisión se derivan de acá. Ningún motor descarga bases, reglas ni ejecutables al analizar.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

BASE_IMAGES = {
    "cdxgen": "ghcr.io/anicolas1985/omega-v2-cdxgen@sha256:1ed561952ceeffe1657f02dfd1cc2d05826298b3c150333656b7bfa4bafea631",
    "semgrep": "ghcr.io/anicolas1985/omega-v2-semgrep@sha256:11f450048faa0a609d6e0648b60fc4a2879b18aff2bba22546d4bd47a59120e4",
}
TRIVY_PATTERN = re.compile(r"^ghcr\.io/anicolas1985/omega-v2-trivy-offline@sha256:[0-9a-f]{64}$")
LOCK = Path(__file__).with_name("engine_lock.json")
TRIVY_DB_DIR = "/opt/trivy-cache"
_TRIVY_OFFLINE = ["--skip-db-update", "--skip-java-db-update", "--skip-version-check",
                  "--disable-telemetry", "--cache-dir", TRIVY_DB_DIR, "--cache-backend", "memory",
                  "--format", "json"]

# Capacidades que SAE espera cubrir. Las que ningún motor habilitado aporta se informan
# explícitamente como «sin cobertura»; nunca se infieren.
CAPABILITIES = ("SBOM", "SCA", "SAST", "Secretos", "IaC", "Datos sensibles", "Flujo de datos")

CONTRACTS: dict[str, dict] = {
    "cdxgen": {
        "label": "cdxgen", "capabilities": ["SBOM"], "depends": [], "output": "sbom.cdx.json",
        "command": ["cdxgen", "-r", "--no-install-deps", "-o", "/salida/sbom.cdx.json", "/repo"]},
    "semgrep": {
        "label": "Semgrep", "capabilities": ["SAST"], "depends": [], "output": "semgrep.sarif",
        "command": ["semgrep", "scan", "--config", "/reglas/omega.yml", "--sarif",
                    "--output", "/salida/semgrep.sarif", "--metrics", "off",
                    "--disable-version-check", "--quiet", "/repo"]},
    # Las bases viajan dentro de la imagen y se leen en solo lectura: Trivy abre trivy.db con
    # bbolt ReadOnly y la base Java con SQLite. El caché de artefactos queda en memoria.
    "trivy": {
        "label": "Trivy SCA", "capabilities": ["SCA"], "depends": ["cdxgen"], "output": "trivy.json",
        "command": ["trivy", "sbom", "--offline-scan", *_TRIVY_OFFLINE,
                    "--output", "/salida/trivy.json", "/repo/omega-generated-sbom.cdx.json"]},
    # Secretos (reglas integradas) e IaC (checks embebidos en el binario: --skip-check-update
    # hace que Trivy use los de su propia versión, sin red).
    "trivy-fs": {
        "label": "Trivy secretos e IaC", "capabilities": ["Secretos", "IaC"], "depends": [],
        "output": "trivy-fs.json",
        "command": ["trivy", "fs", "--scanners", "secret,misconfig", "--offline-scan",
                    "--skip-check-update", *_TRIVY_OFFLINE,
                    "--output", "/salida/trivy-fs.json", "/repo"]},
}


def manifest() -> dict:
    try:
        loaded = json.loads(LOCK.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError, OSError):
        return {}
    if loaded.get("schema") != 1:
        return {}
    return loaded


def enabled_images() -> dict[str, str]:
    result = dict(BASE_IMAGES)
    trivy = manifest().get("trivy")
    if isinstance(trivy, dict):
        image = trivy.get("image")
        if isinstance(image, str) and TRIVY_PATTERN.fullmatch(image):
            result["trivy"] = image
            result["trivy-fs"] = image
    return result


def enabled_names() -> list[str]:
    return [name for name in CONTRACTS if name in enabled_images()]


def coverage_plan() -> dict[str, list[str]]:
    """Capacidad → motores habilitados que la aportan (lista vacía = sin cobertura)."""
    enabled = enabled_names()
    return {cap: [m for m in enabled if cap in CONTRACTS[m]["capabilities"]] for cap in CAPABILITIES}
