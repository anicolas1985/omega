"""Contrato de motores: imagen por digest, capacidades, dependencias del DAG y salida esperada.

Agregar un motor es agregar una entrada en CONTRACTS; Core, Worker, Jobs y la política de
admisión se derivan de acá. Ningún motor descarga bases, reglas ni ejecutables al analizar.
"""
from __future__ import annotations

from . import config, extended
from datetime import datetime
from graphlib import TopologicalSorter
import json
import re
from pathlib import Path

CHECKOV_NATIVE_IMAGE = "ghcr.io/bridgecrewio/checkov@sha256:68da9ede242807850ab346b533dc1e4d2b00e15a9e6b4b595654d39c7f2e2566"

# cdxgen corre con la imagen oficial de CycloneDX fijada por digest (v12.8.5, la última versión publicada con tag
# de release). Los Jobs la ejecutan sin red, con sistema de archivos de solo lectura y `--no-install-deps`.
CDXGEN_NATIVE_IMAGE = "ghcr.io/cyclonedx/cdxgen@sha256:bab06a4290a757082fc450a890dd9e0a8e21042401031f08374d340c0d1b0ffd"
CDXGEN_NATIVE_PATTERN = re.compile(r"ghcr\.io/cyclonedx/cdxgen@sha256:[0-9a-f]{64}")
# Semgrep corre con la imagen oficial fijada por digest (variante nonroot, 1.184.0). Sus reglas las escribe el Job de
# transferencia en /salida (omega/transfer.py), porque la imagen oficial no las trae.
SEMGREP_NATIVE_IMAGE = "docker.io/semgrep/semgrep@sha256:f62960e8bc7c3d6bf2f5acebdb8e25add95e1efbc93a479c3ed3d5366619ac24"
SEMGREP_NATIVE_PATTERN = re.compile(r"docker\.io/semgrep/semgrep@sha256:[0-9a-f]{64}")
# Trivy corre con la imagen oficial de Aqua Security fijada por digest (misma que docker.io/aquasec/trivy). Las bases
# se montan en solo lectura y los comandos pasan --cache-dir: no hace falta una imagen propia. Se sigue aceptando
# la imagen propia «trivy-offline» de locks anteriores hasta que se retire.
TRIVY_NATIVE_IMAGE = "ghcr.io/aquasecurity/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
TRIVY_NATIVE_PATTERN = re.compile(r"ghcr\.io/aquasecurity/trivy@sha256:[0-9a-f]{64}")
TRIVY_PATTERN = re.compile(config.patron_imagen("trivy-offline").pattern + "|" + TRIVY_NATIVE_PATTERN.pattern)
DAST_PATTERN = config.patron_imagen("dast")
IMAGE_PATTERN = config.patron_imagen()
LOCK = Path(__file__).with_name("engine_lock.json")
TRIVY_DB_DIR = "/opt/trivy-cache"
_TRIVY_OFFLINE = ["--skip-db-update", "--skip-java-db-update", "--skip-version-check",
                  "--disable-telemetry", "--cache-dir", TRIVY_DB_DIR, "--cache-backend", "memory",
                  "--format", "json"]

# Capacidades que SAE espera cubrir. Las que ningún motor habilitado aporta se informan
# explícitamente como «sin cobertura»; nunca se infieren.
CAPABILITIES = ("SBOM", "SCA", "SAST", "Secretos", "IaC", "Datos sensibles", "Flujo de datos", "Prácticas", "Paquetes sospechosos", "Licencias", "Imagen", "OpenAPI")

CONTRACTS: dict[str, dict] = {
    "cdxgen": {
        "label": "cdxgen", "capabilities": ["SBOM"], "depends": [], "output": "sbom.cdx.json",
        "command": ["cdxgen", "-r", "--no-install-deps", "-o", "/salida/sbom.cdx.json", "/repo"]},
    "semgrep": {
        "label": "Semgrep", "capabilities": ["SAST"], "depends": [], "output": "semgrep.sarif",
        "command": ["semgrep", "scan", "--config", "/salida/reglas_omega.yml", "--sarif",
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
    # Imagen de contenedor exportada con «docker save» dentro de la fuente: sin red ni registry.
    "trivy-image": {
        "label": "Trivy imagen de contenedor", "capabilities": ["Imagen"], "depends": [],
        "output": "trivy-image.json",
        "command": ["trivy", "image", "--input", "/repo/omega-imagen.tar", "--scanners", "vuln",
                    "--offline-scan", *_TRIVY_OFFLINE, "--output", "/salida/trivy-image.json"]},
}

# DAST: valida dinámicamente los hallazgos de Semgrep levantando la app en el pod efímero (correr.py).
# Sin plan o sin app, los hallazgos quedan «no probados»; nunca se descartan por falta de datos.
CONTRACTS["dast"] = {
    "label": "DAST", "capabilities": ["DAST"], "depends": ["semgrep"], "output": "dast.json",
    "command": ["python3", "/opt/omega-dast/correr.py"]}

for name,(label,capability) in extended.CATALOG.items():
    CONTRACTS[name] = {"label":label,"capabilities":[capability],"depends":[],
                       "output":name+".json","command":["/opt/omega-scan",name]}

# Opengrep es un motor propio con su binario como entrypoint (no usa /opt/omega-scan) y salida SARIF.
# Sin dependencias: corre en paralelo con Semgrep. Sin --metrics (Opengrep lo rechaza). --jobs 2 iguala el
# límite de CPU de cada Job (2 en Kubernetes y OMEGA_DOCKER_CPUS por defecto): sin él usa 8 hilos y compite.
# Reglas: flujos propios, OWASP y LLM (informativas, ver docs/seguridad/opengrep-reglas-*.md). Las capacidades no
# cambian: los hallazgos OWASP/LLM entran como SAST y los LLM con la familia «IA / Prompts» (analisis.py).
CONTRACTS["opengrep"].update({
    "capabilities": ["Flujo de datos"], "output": "opengrep.sarif",
    "command": ["opengrep", "scan", "--config", "/reglas/omega-flujos.yml", "--config", "/reglas/owasp",
                "--config", "/reglas/llm", "--config", "/reglas/auth", "--enable-interfile", "--jobs", "2", "--sarif", "--output", "/salida/opengrep.sarif", "--quiet", "/repo"]})


def manifest() -> dict:
    try:
        loaded = json.loads(LOCK.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError, OSError):
        return {}
    if not isinstance(loaded, dict) or loaded.get("schema") != 1:
        return {}
    return loaded


def enabled_images() -> dict[str, str]:
    result = {"cdxgen": CDXGEN_NATIVE_IMAGE, "semgrep": SEMGREP_NATIVE_IMAGE}
    trivy = manifest().get("trivy")
    if isinstance(trivy, dict):
        image = config.registro_imagen(trivy.get("image")) if isinstance(trivy.get("image"), str) else None
        if isinstance(image, str) and TRIVY_PATTERN.fullmatch(image):
            result["trivy"] = image
            result["trivy-fs"] = image
            result["trivy-image"] = image
    dast = manifest().get("dast")
    # El origen declarado de la imagen DAST todavía no acredita el contrato actual.
    # En Docker local no hay salida filtrada a registros para la etapa deps: DAST queda fuera.
    if config.PROFILE != "production" and config.EJECUTOR == "kubernetes" and isinstance(dast, dict):
        image = config.registro_imagen(dast.get("image")) if isinstance(dast.get("image"), str) else None
        if isinstance(image, str) and DAST_PATTERN.fullmatch(image):
            result["dast"] = image
    result.update(extended.images())
    if config.EJECUTOR == "docker":
        result.pop("dotnet", None)  # Su etapa de dependencias necesita salida filtrada a api.nuget.org: solo Kubernetes.
    return result


def enabled_names() -> list[str]:
    images = enabled_images()
    return [name for name in CONTRACTS if name in images]


def coverage_plan() -> dict[str, list[str]]:
    """Capacidad → motores habilitados que la aportan (lista vacía = sin cobertura)."""
    enabled = enabled_names()
    return {cap: [m for m in enabled if cap in CONTRACTS[m]["capabilities"]] for cap in CAPABILITIES}


def release_manifest() -> dict:
    """Valida y exporta las imágenes y recetas de esta versión antes de desplegar."""
    images = enabled_images()
    missing = CONTRACTS.keys() - extended.CATALOG.keys() - images.keys()
    if config.PROFILE == "production" or config.EJECUTOR == "docker":
        missing.discard("dast")
    if missing:
        raise ValueError("Faltan imágenes para los contratos: " + ", ".join(sorted(missing)))
    for name in images:
        contract = CONTRACTS[name]
        if not (IMAGE_PATTERN.fullmatch(images[name]) or (name.startswith("trivy") and TRIVY_NATIVE_PATTERN.fullmatch(images[name])) or (name == "semgrep" and SEMGREP_NATIVE_PATTERN.fullmatch(images[name])) or (name == "cdxgen" and CDXGEN_NATIVE_PATTERN.fullmatch(images[name]))):
            raise ValueError("Imagen sin digest permitido: " + name)
        if set(contract["depends"]) - images.keys():
            raise ValueError("Dependencias sin imagen: " + name)
    tuple(TopologicalSorter({k: v["depends"] for k, v in CONTRACTS.items()}).static_order())
    intelligence = manifest()["trivy"]
    if datetime.fromisoformat(intelligence["created"]).utcoffset() is None:
        raise ValueError("El snapshot requiere fecha y zona horaria")
    if not re.fullmatch(r"(?:docker\.io/aquasec|ghcr\.io/aquasecurity)/trivy@sha256:[0-9a-f]{64}", intelligence["source"]):
        raise ValueError("Origen de Trivy sin digest válido")
    if not str(intelligence.get("update_run", "")).isdigit():
        raise ValueError("Falta la corrida de publicación de las bases")
    return {"schema": 1, "intelligence": intelligence,
            "engines": {name: {**contract, "image": images[name]} for name, contract in CONTRACTS.items() if name in images}}


if __name__ == "__main__":
    print(json.dumps(release_manifest(), indent=2, ensure_ascii=False))

# Identificadores funcionales estables; el worker solo acepta recetas locales.
CHECKS = {
    "sbom": ("Inventario de dependencias (SBOM)", "cdxgen"),
    "cbom": ("Inventario criptográfico (CBOM)", "cdxgen"),
    "licenses": ("Política de licencias", "cdxgen"),
    "sca": ("Vulnerabilidades en dependencias (SCA)", "trivy"),
    "sast": ("Análisis de código (SAST)", "semgrep"),
    "data-rules": ("Datos sensibles y prácticas de seguridad · reglas v1.5.6", "semgrep"),
    "dataflow": ("Flujo de datos · taint de Semgrep (C#)", "semgrep"),
    "secrets": ("Secretos expuestos", "trivy-fs"),
    "iac": ("Configuraciones inseguras (IaC)", "trivy-fs"),
    "image": ("Vulnerabilidades en la imagen de contenedor", "trivy-image"),
}

CHECKS.update({name:(label,name) for name,(label,_) in extended.CATALOG.items()})
CHECKS["dast"] = ("Validación dinámica (DAST)", "dast")

from .web.deteccion import QUE_REVISA

CHECKOV_CHECKS = {"checkov-" + framework.replace("_", "-"): framework for framework in QUE_REVISA}
CHECKS.update({key: ("Checkov · " + QUE_REVISA[framework], "checkov")
               for key, framework in CHECKOV_CHECKS.items()})

def scan_command(motor, checks=None):
    command = list(CONTRACTS[motor]["command"])
    if checks is not None:
        if motor == "checkov" and "checkov" not in checks:
            frameworks = sorted({CHECKOV_CHECKS[key] for key in checks if key in CHECKOV_CHECKS})
            if not frameworks:
                raise ValueError("Seleccioná una capacidad de Checkov")
            return ["checkov", "-d", "/repo", "--soft-fail", "--quiet", "--compact",
                    "--skip-download", "-o", "cli", "-o", "json", "--output-file-path",
                    "/tmp/checkov.txt,/salida/checkov.raw.json", "--framework", ",".join(frameworks)]
        if motor == "cdxgen" and "cbom" in checks:
            command.insert(1, "--include-crypto")
        if motor == "semgrep" and "data-rules" in checks:
            if "sast" in checks or "dataflow" in checks:
                command[2:2] = ["--config", "/salida/reglas_datos.yaml"]
            else:
                command[command.index("--config")+1] = "/salida/reglas_datos.yaml"
        if motor == "semgrep" and "sast" in checks:
            # Opcionales: el perfil de la organización y el taint ruidoso se agregan solo si están activados.
            if config.REGLAS_ORG:
                command[2:2] = ["--config", "/salida/reglas_org.yml"]
            if config.TAINT_RUIDOSO:
                command[2:2] = ["--config", "/salida/reglas_ruidosas.yml"]
        if motor == "trivy-fs":
            selected = [scanner for check, scanner in (("secrets","secret"),("iac","misconfig")) if check in checks]
            if not selected:
                raise ValueError("Trivy FS requiere secretos o IaC")
            command[command.index("--scanners")+1] = ",".join(selected)
    return command

def capabilities_for(motor, checks):
    caps = list(CONTRACTS[motor]["capabilities"])
    if checks is None:
        return caps
    if motor == "checkov" and "checkov" not in checks:
        return list(dict.fromkeys("Secretos" if c == "checkov-secrets" else "IaC"
                                  for c in checks if c in CHECKOV_CHECKS))
    if motor == "semgrep":
        return [cap for check, cap in (("sast","SAST"),("data-rules","Datos sensibles"),
                                                  ("dataflow","Flujo de datos")) if check in checks]
    if motor == "trivy-fs":
        return [cap for check,cap in (("secrets","Secretos"),("iac","IaC")) if check in checks]
    if motor == "cdxgen":
        caps += [cap for check, cap in (("cbom", "CBOM"), ("licenses", "Licencias")) if check in checks]
    return caps
