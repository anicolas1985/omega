"""Pods confiables de transferencia: nunca se ejecutan dentro del Pod del motor."""
from __future__ import annotations

import json
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

from . import config, perfil_org
from .data import MOTORS, MAX_RESULT, MAX_ZIP, validate_zip

CORE = config.CORE_URL
WORK = Path("/work")
TOKEN = Path("/run/omega/token")
IMAGEN = "omega-imagen.tar"
# Misma disposición en el repositorio y en la imagen del backend (/opt/omega/motores/semgrep).
REGLAS_SEMGREP = Path(__file__).resolve().parent.parent / "motores" / "semgrep"


def request(method: str, path: str, body: bytes | None = None) -> bytes:
    secret = TOKEN.read_text().strip()
    req = urllib.request.Request(CORE + path, data=body, method=method,
        headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read(MAX_ZIP + 1)


def download(path: str, dest: Path) -> None:
    """Baja la entrada por partes a disco; el ZIP nunca ocupa memoria completo."""
    secret = TOKEN.read_text().strip()
    req = urllib.request.Request(CORE + path, method="GET", headers={"Authorization": "Bearer " + secret})
    with urllib.request.urlopen(req, timeout=600) as resp, dest.open("xb") as out:
        total = 0
        while chunk := resp.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_ZIP:
                raise ValueError("ZIP superior al límite de 600 MiB")
            out.write(chunk)


def prepare(eid: str, motor: str) -> None:
    if motor not in MOTORS:
        raise ValueError("Motor desconocido")
    archive = WORK / "input.zip"
    download("/internal/input/" + eid, archive)
    validate_zip(archive)
    repo = WORK / "repo"
    repo.mkdir(parents=True, exist_ok=False)
    (WORK / "out").mkdir(parents=True, exist_ok=False)
    if motor == "semgrep":
        # Semgrep corre con su imagen oficial: las reglas de OMEGA viajan en el volumen, no en la imagen.
        for destino, origen in (("reglas_omega.yml", "reglas.yml"), ("reglas_ruidosas.yml", "reglas-ruidosas.yml")):
            (WORK / "out" / destino).write_bytes((REGLAS_SEMGREP / origen).read_bytes())
        (WORK / "out" / "reglas_datos.yaml").write_bytes(Path(__file__).with_name("reglas_datos.yaml").read_bytes())
        # Siempre existe: con el perfil validado, o sin reglas si falta o es inválido.
        (WORK / "out" / "reglas_org.yml").write_bytes(perfil_org.preparar(config.REGLAS_ORG))
    with zipfile.ZipFile(archive) as z:
        members = z.infolist()
        if motor == "trivy-image":
            # Solo se extrae la imagen (docker save): el resto del código no hace falta y ocuparía el PVC.
            members = [m for m in members if not m.is_dir() and Path(m.filename.replace("\\", "/")).name == IMAGEN]
            if len(members) != 1:
                raise ValueError("La fuente debe traer un único " + IMAGEN + " (docker save) para escanear la imagen")
        for member in members:
            path = repo / (IMAGEN if motor == "trivy-image" else member.filename.replace("\\", "/"))
            if member.is_dir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with z.open(member) as src, path.open("xb") as dst:
                    while chunk := src.read(1024 * 1024):
                        dst.write(chunk)
    if motor == "trivy-image" and not tarfile.is_tarfile(repo / IMAGEN):
        raise ValueError(IMAGEN + " no es un archivo tar")
    if motor == "trivy":
        sbom = request("GET", "/internal/artifact/" + eid + "/cdxgen")
        manifest = json.loads(sbom)
        if manifest.get("bomFormat") != "CycloneDX" or not isinstance(manifest.get("components"), list):
            raise ValueError("SBOM generado inválido para Trivy")
        (repo / "omega-generated-sbom.cdx.json").write_bytes(sbom)
    if motor == "dast":
        # El motor DAST arma su plan desde los hallazgos de Semgrep: se entrega junto al código, solo lectura.
        sarif = request("GET", "/internal/artifact/" + eid + "/semgrep")
        informe = json.loads(sarif)
        if informe.get("version") != "2.1.0" or not isinstance(informe.get("runs"), list):
            raise ValueError("SARIF de Semgrep inválido para DAST")
        (repo / "omega-semgrep.sarif").write_bytes(sarif)
    # Permitir lectura del repositorio con usuario no privilegiado; nunca escribir en él.
    for path in repo.rglob("*"):
        if path.is_dir():
            path.chmod(0o550)
        else:
            path.chmod(0o440)
    repo.chmod(0o550)
    archive.unlink()
    (WORK / "out").chmod(0o770)
    print("Fuente preparada para motor offline")


def checkov_artifact(payload):
    reports = payload if isinstance(payload, list) else [payload]
    if not reports:
        raise ValueError("Checkov sin evidencia")
    findings = []
    severities = {"CRITICAL":"critica", "HIGH":"alta", "MEDIUM":"media", "LOW":"baja"}
    for report in reports:
        results = report["results"]
        if results.get("parsing_errors"):
            raise ValueError("Checkov informó errores al interpretar la fuente")
        for finding in results["failed_checks"]:
            findings.append(dict(rule=finding["check_id"], message=finding["check_name"],
                                 framework=report["check_type"],
                                 severity=severities.get(str(finding.get("severity")).upper(), "info"),
                                 path=finding["file_path"].lstrip("/"), line=(finding.get("file_line_range") or [0])[0]))
    return {"engine":"checkov", "schema":1, "findings":findings,
            "frameworks":[report["check_type"] for report in reports]}


def collect(eid: str, motor: str) -> None:
    if motor not in MOTORS:
        raise ValueError("Motor no autorizado")
    path = WORK / "out" / MOTORS[motor]
    native = WORK / "out" / "checkov.raw.json"
    if motor == "checkov" and native.exists():
        if native.is_symlink() or not native.is_file() or native.stat().st_size > MAX_RESULT:
            raise ValueError("Informe Checkov inválido")
        raw = json.dumps(checkov_artifact(json.loads(native.read_bytes()))).encode()
        request("POST", "/internal/result/" + eid + "/checkov", raw)
        return
    if not path.is_file() or path.stat().st_size > MAX_RESULT:
        raise ValueError("Resultado ausente o demasiado grande")
    raw = path.read_bytes()
    request("POST", "/internal/result/" + eid + "/" + motor, raw)
    print("Resultado entregado al Core")


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("Uso: prepare EID MOTOR | collect EID MOTOR")
    if sys.argv[1] == "prepare" and len(sys.argv) == 4:
        prepare(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "collect" and len(sys.argv) == 4:
        collect(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit("Acción inválida")


if __name__ == "__main__":
    main()
