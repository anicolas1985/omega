#!/usr/bin/env python3
"""Ejecuta una receta local de la distribución OMEGA contra una fuente de solo lectura."""
from dataclasses import replace
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, "/opt/secops/app")
sys.path.insert(0, "/opt/omega-nuget")
sys.path.insert(0, "/opt/omega-openapi")

GROUPS = {"grype":"sca","osv":"sca","checkov":"iac","bearer":"flujo","presidio":"datos",
          "scorecard":"practicas","zizmor":"practicas","guarddog":"malicioso","nuget":"malicioso",
          "gitleaks":"secretos","trufflehog":"secretos","spectral":"openapi","dotnet":"sca"}

MAX_SECRET_FINDINGS = 10_000


def _ruta_repositorio(value):
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    path = PurePosixPath(value.replace("\\", "/"))
    if path.is_absolute():
        if not path.is_relative_to("/repo"):
            return None
        path = path.relative_to("/repo")
    if ".." in path.parts or not path.parts or path == PurePosixPath("."):
        return None
    return path.as_posix()


def _rule(value, fallback):
    value = value if isinstance(value, str) else fallback
    value = re.sub(r"[^A-Za-z0-9_.-]", "_", value)[:120].strip("._-")
    return value or fallback


def normalizar_gitleaks(item):
    """Devuelve solo metadatos de ubicación; nunca copia Secret/Match/Description."""
    path = _ruta_repositorio(item.get("File"))
    if path is None:
        return None
    try:
        line = max(0, min(int(item.get("StartLine") or 0), 2**31 - 1))
    except (TypeError, ValueError, OverflowError):
        line = 0
    return {"rule": "gitleaks/" + _rule(item.get("RuleID"), "secreto"),
            "message": "Secreto potencial detectado por Gitleaks", "severity": "media",
            "path": path, "line": line}


def normalizar_trufflehog(item):
    """Reduce el JSONL de TruffleHog a nombre de detector y ubicación del archivo."""
    metadata = item.get("SourceMetadata")
    data = metadata.get("Data") if isinstance(metadata, dict) else None
    filesystem = data.get("Filesystem") if isinstance(data, dict) else None
    filesystem = filesystem if isinstance(filesystem, dict) else {}
    path = _ruta_repositorio(filesystem.get("file"))
    if path is None:
        return None
    try:
        line = max(0, min(int(filesystem.get("line") or 0), 2**31 - 1))
    except (TypeError, ValueError, OverflowError):
        line = 0
    detector = _rule(item.get("DetectorName"), "secreto")
    return {"rule": "trufflehog/" + detector, "message": "Secreto potencial detectado por TruffleHog",
            "severity": "alta" if item.get("Verified") is True else "media", "path": path, "line": line}


BINARIOS = Path("/opt/omega-offline")
REPO = Path("/repo")


def raiz_git(repo):
    """Carpeta con .git en la raíz del ZIP o dentro de su única carpeta raíz (como bajan GitHub y GitLab)."""
    if not repo.is_dir():
        return None
    for candidate in (repo, *sorted(p for p in repo.iterdir() if p.is_dir() and not p.is_symlink())):
        git = candidate / ".git"
        if git.is_dir() and not git.is_symlink():
            return candidate
    return None


def historial_gitleaks(binary, config, temporary):
    """Recorre todos los commits con «gitleaks git». Devuelve (hallazgos, estado del historial)."""
    root = raiz_git(REPO)
    if root is None:
        return [], "sin_git"
    if shutil.which("git") is None:
        return [], "sin_binario_git"
    raw_path = Path(temporary) / "gitleaks-git-raw.json"
    # El repositorio es de solo lectura y de otro dueño para git: safe.directory evita el rechazo.
    env = dict(os.environ, HOME=str(temporary), GIT_CONFIG_COUNT="1",
               GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*")
    command = [str(binary), "git", "--no-banner", "--redact=100", "--config", str(config),
               "--gitleaks-ignore-path", str(temporary), "--ignore-gitleaks-allow",
               "--log-opts=--all", "--report-format", "json", "--report-path", str(raw_path), str(root)]
    completed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=False, env=env)
    if completed.returncode not in {0, 1} or not raw_path.is_file():
        raise RuntimeError("Falló el escaneo del historial de Git con gitleaks")
    prefix = PurePosixPath(*root.relative_to(REPO).parts)
    raw = json.loads(raw_path.read_bytes() or b"[]")
    findings = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("File"), str):
            continue
        result = normalizar_gitleaks({**item, "File": (prefix / item["File"]).as_posix()})
        commit = item.get("Commit")
        if result is not None and isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit):
            result.update(commit=commit, message="Secreto potencial en el historial de Git (Gitleaks)")
            findings.append(result)
    return findings, "completo"


def correr_motor_secretos(engine, temporary):
    """Corre binarios fijados en la imagen sin red y conserva solo hallazgos saneados."""
    binary = BINARIOS / engine / engine
    if not binary.is_file():
        raise RuntimeError("No está disponible el binario fijado de " + engine)
    raw_path = Path(temporary) / (engine + "-raw.json")
    if engine == "gitleaks":
        # Reglas propias de OMEGA: el .gitleaks.toml, el .gitleaksignore y los «gitleaks:allow» del repositorio
        # escaneado no pueden ocultar hallazgos.
        config = Path(temporary) / "gitleaks.toml"
        config.write_text("[extend]\nuseDefault = true\n")
        command = [str(binary), "dir", "--no-banner", "--redact=100", "--config", str(config),
                   "--gitleaks-ignore-path", str(temporary), "--ignore-gitleaks-allow",
                   "--report-format", "json", "--report-path", str(raw_path), "/repo"]
    elif engine == "trufflehog":
        command = [str(binary), "filesystem", "--no-update", "--no-verification", "--json", "/repo"]
    else:
        raise ValueError("Motor de secretos desconocido")
    with raw_path.open("wb") if engine == "trufflehog" else open(os.devnull, "wb") as stdout:
        completed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=stdout,
                                   stderr=subprocess.DEVNULL, check=False)
    accepted_codes = {0, 1} if engine == "gitleaks" else {0, 183}
    if completed.returncode not in accepted_codes or not raw_path.is_file():
        raise RuntimeError("Falló el escaneo local de " + engine)
    normalizer = normalizar_gitleaks if engine == "gitleaks" else normalizar_trufflehog
    if engine == "gitleaks":
        raw = json.loads(raw_path.read_bytes() or b"[]")
        records = raw if isinstance(raw, list) else []
        findings = [result for item in records if isinstance(item, dict)
                    if (result := normalizer(item)) is not None]
    else:
        findings = []
        with raw_path.open(encoding="utf-8", errors="replace") as source:
            for line in source:
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict):
                    result = normalizer(item)
                    if result is not None:
                        findings.append(result)
    artifact = {"engine": engine, "schema": 1}
    if engine == "gitleaks":
        history, artifact["history"] = historial_gitleaks(binary, config, temporary)
        findings += history
    truncated = len(findings) > MAX_SECRET_FINDINGS
    return {**artifact, "findings": findings[:MAX_SECRET_FINDINGS], "truncated": truncated}


def correr_nuget():
    """Motor experimental en Python puro: no usa el escáner histórico ni sus carriles."""
    import nuget
    hallazgos, truncado = nuget.escanear(Path("/repo"))
    artifact = {"engine":"nuget","schema":1,"findings":hallazgos,"truncated":truncado}
    (Path("/salida")/"nuget.json").write_text(json.dumps(artifact,ensure_ascii=False))


def main(engine, stage="scan"):
    if engine != Path("/opt/omega-engine").read_text().strip() or engine not in GROUPS:
        raise ValueError("La receta no corresponde a la imagen")
    if stage not in ("scan", "deps") or (stage == "deps" and engine != "dotnet"):
        raise ValueError("Etapa no autorizada")
    if engine == "dotnet":
        import dotnet
        if stage == "deps":
            return dotnet.deps(Path("/opt/omega-dotnet/sdk/dotnet"), Path("/repo"), Path("/deps"))
        artifact = dotnet.scan(Path("/repo"), Path("/deps"))
        (Path("/salida") / "dotnet.json").write_text(json.dumps(artifact, ensure_ascii=False))
        return
    if engine == "nuget":
        return correr_nuget()
    if engine == "spectral":
        import openapi
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            artifact = openapi.correr_spectral(BINARIOS / "spectral" / "spectral", Path("/repo"), Path(temporary))
        (Path("/salida") / "spectral.json").write_text(json.dumps(artifact, ensure_ascii=False))
        return
    if engine in {"gitleaks", "trufflehog"}:
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            artifact = correr_motor_secretos(engine, temporary)
            (Path("/salida") / (engine + ".json")).write_text(json.dumps(artifact, ensure_ascii=False))
        return
    from escaner import carriles, deteccion, ejecucion, normalizar  # Importación diferida: nuget no la necesita.
    repo = Path("/repo")
    profile, _ = deteccion.detectar_repo(repo)
    with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
        out = Path(temporary)
        ctx = carriles.Contexto(repo,out,out/"unused",780,False, frozenset({GROUPS[engine]}))
        lanes, skipped = carriles.planificar(ctx,profile)
        requested = "presidio-pii" if engine == "presidio" else engine
        lane = next((r for r in lanes if r.nombre == requested),None)
        if lane is None:
            raise ValueError("Motor no aplicable al repositorio")
        env = dict(os.environ, GRYPE_DB_AUTO_UPDATE="false", GRYPE_CHECK_FOR_APP_UPDATE="false",
                   GRYPE_DB_CACHE_DIR="/opt/omega-offline/grype",
                   OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="/opt/omega-offline/osv")
        context = ejecucion.crear_entorno(None,env,out,False)
        def execute(task):
            if engine == "bearer":
                task = replace(task, argv=(*task.argv, "--disable-default-rules", "--external-rule-dir", "/opt/omega-bearer-rules"))
            result = ejecucion.ejecutar_carril(task,context)
            if result.estado != "ok" or not task.salida.is_file():
                if os.getenv("OMEGA_FIXTURE_DIAGNOSTICS") == "1":
                    log = out / (task.nombre + ".log")
                    if log.is_file():
                        print(log.read_bytes()[-3500:].decode(errors="replace"), file=sys.stderr)
                raise RuntimeError("No se obtuvo evidencia completa de "+task.nombre)
            return json.loads(task.salida.read_bytes())
        raw = execute(lane)
        handlers = {"grype":normalizar.desde_grype,"osv":normalizar.desde_osv,
                    "zizmor":normalizar.desde_zizmor,"guarddog":normalizar.desde_guarddog,
                    "bearer":normalizar.desde_bearer}
        results = []
        if engine in handlers:
            results = handlers[engine](raw,str(repo))
        elif engine == "checkov":
            results = normalizar.desde_sarif(raw,str(repo),"checkov","iac")
        findings = [dict(rule=h.regla,message=h.titulo,severity=h.severidad,path=h.archivo,line=h.linea,
                         package=h.paquete,installed=h.version,fixed=h.version_corregida,cve=h.cve) for h in results]
        artifact = {"engine":engine,"schema":1,"findings":findings}
        if engine == "bearer":
            artifact["dataflow"] = execute(carriles.carril_bearer_dataflow(ctx))
        if engine == "presidio":
            artifact["truncated"] = bool(raw["truncado"])
            for item in raw["resultados"]:
                findings.append(dict(rule="presidio/"+item["entidad"],message="Posible "+item["entidad"],
                                     severity="media",path=item["archivo"],line=item["linea"]))
        if engine == "scorecard":
            artifact["scorecard"] = raw
            for check in raw["checks"]:
                if 0 <= check["score"] < 10:
                    findings.append(dict(rule=check["name"],message=check["reason"],severity="info",path="",line=0))
        (Path("/salida")/(engine+".json")).write_text(json.dumps(artifact,ensure_ascii=False))


if __name__ == "__main__":
    main(*sys.argv[1:3])
