#!/usr/bin/env python3
"""Imita a cada herramienta según el nombre con que se la invoca (enlace simbólico en bin/)."""
import json
import os
import sys
from pathlib import Path

nombre = Path(sys.argv[0]).name
args = sys.argv[1:]
bin_dir = Path(sys.argv[0]).parent
print(f"uid={os.getuid()} token={'GH_TOKEN' in os.environ}", file=sys.stderr)


def valor(flag, por_defecto=None):
    return args[args.index(flag) + 1] if flag in args else por_defecto


def escribir(ruta, datos):
    Path(ruta).parent.mkdir(parents=True, exist_ok=True)
    Path(ruta).write_text(json.dumps(datos))


def sarif(resultados, reglas=()):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": nombre, "rules": list(reglas)}}, "results": resultados}]}


def resultado(regla, archivo, linea, nivel, mensaje):
    return {"ruleId": regla, "level": nivel, "message": {"text": mensaje},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": archivo}, "region": {"startLine": linea,
                                                                                               "snippet": {"text": "NO-COPIAR"}}}}]}


repo = args[-1] if args else ""

if nombre == "cdxgen":
    unificado = valor("-o", "").endswith("bom_unificado.cdx.json")
    if unificado and (bin_dir / "falla_unificado").exists():
        sys.exit(1)
    componentes = [
        {"bom-ref": "pkg:npm/express@4.17.1", "name": "express", "version": "4.17.1", "type": "library"},
        {"bom-ref": "pkg:npm/lodash@4.17.20", "name": "lodash", "version": "4.17.20", "type": "library"},
        {"bom-ref": "pkg:npm/pg@8.0.0", "name": "pg", "version": "8.0.0", "type": "library"},
    ]
    if "--include-crypto" in args:
        componentes.append({"bom-ref": "crypto/algorithm/sha-1", "name": "SHA-1", "type": "cryptographic-asset"})
    escribir(valor("-o"), {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "pkg:npm/demo@1.0.0", "name": "demo"}},
        "components": componentes,
        "dependencies": [{"ref": "pkg:npm/demo@1.0.0", "dependsOn": ["pkg:npm/express@4.17.1", "pkg:npm/pg@8.0.0"]},
                         {"ref": "pkg:npm/express@4.17.1", "dependsOn": ["pkg:npm/lodash@4.17.20"]}],
    })
elif nombre == "trivy" and args[0] == "version":
    print(json.dumps({"Version": "0.57.0", "VulnerabilityDB": {"UpdatedAt": "2026-11-13T06:00:00.123456789Z"}}))
elif nombre == "trivy" and args[0] == "sbom":
    escribir(valor("--output"), {"Results": [{"Target": "sbom.cdx.json", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.20", "FixedVersion": "4.17.21",
         "Severity": "HIGH", "Title": "Command injection <script>alert(1)</script>"}]}]})
elif nombre == "trivy" and args[0] == "fs":
    escribir(valor("--output"), {"Results": [
        {"Target": f"{repo}/config.js", "Secrets": [{"RuleID": "aws-access-key-id", "Title": "AWS Access Key", "Severity": "CRITICAL",
                                                     "StartLine": 3, "Match": "AKIASECRETOQUENOSEDEBECOPIAR"}]},
        {"Target": "Dockerfile", "Misconfigurations": [{"AVDID": "AVD-DS-0002", "Title": "Image user should not be root",
                                                       "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 1}}]}]})
elif nombre == "grype" and args[:2] == ["db", "status"]:
    print(json.dumps({"built": "2026-11-12T01:00:00Z"}))
elif nombre == "grype":
    escribir(valor("--file"), {"matches": [
        {"vulnerability": {"id": "GHSA-35jh-r3h4-6jhm", "severity": "High", "fix": {"versions": ["4.17.21"]}},
         "relatedVulnerabilities": [{"id": "CVE-2021-23337"}],
         "artifact": {"name": "lodash", "version": "4.17.20", "locations": [{"path": "/package-lock.json"}]}},
        {"vulnerability": {"id": "CVE-2024-99999", "severity": "Critical", "fix": {"versions": []}},
         "artifact": {"name": "pg", "version": "8.0.0", "locations": [{"path": "/package-lock.json"}]}}]})
elif nombre == "osv-scanner":
    print(json.dumps({"results": [{"source": {"path": f"{repo}/package-lock.json"}, "packages": [{
        "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
        "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "summary": "Command Injection in lodash <script>alert(1)</script>",
                             "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}],
        "groups": [{"ids": ["GHSA-35jh-r3h4-6jhm"], "aliases": ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"], "max_severity": "7.2"}]}]}]}))
    sys.exit(1)
elif nombre == "checkov":
    carpeta = Path(valor("--output-file-path"))
    escribir(carpeta / "results_sarif.sarif", sarif([
        resultado("CKV_DOCKER_3", "Dockerfile", 1, "error", "Ensure that a user for the container has been created"),
        resultado("CKV_SECRET_2", "config.js", 3, "error", "AWS Access Key")]))
elif nombre == "semgrep":
    if any("reglas_datos" in a for a in args):
        datos = sarif([resultado("reglas.log-datos-sensibles", "app.js", 10, "warning", "Log con datos sensibles")])
    else:
        datos = sarif([resultado("javascript.express.security.audit.xss.direct-response-write", "app.js", 5, "error",
                                 "Escritura directa en la respuesta")],
                      [{"id": "javascript.express.security.audit.xss.direct-response-write", "properties": {"security-severity": 6.1}}])
    escribir(valor("--output"), datos)
elif nombre == "bearer" and "--report" in args:
    escribir(valor("--output"), {
        "data_types": [{"name": "Email Address", "detectors": [{"name": "javascript", "locations": [{"filename": "app.js", "line_number": 10}]}]}],
        "components": [{"name": "Stripe", "type": "external_service", "locations": [{"filename": "app.js", "line_number": 2}]}]})
elif nombre == "bearer":
    escribir(valor("--output"), {"high": [{"id": "javascript_lang_logger_leak", "title": "Leakage of sensitive data in logger",
                                          "filename": "app.js", "line_number": 10, "snippet": "NO-COPIAR", "code_extract": "NO-COPIAR"}]})
elif nombre == "scorecard":
    # Como el real: el token no hace falta en modo local y no debe llegar a la herramienta.
    print(json.dumps({"score": 4.5, "checks": [
        {"name": "Dangerous-Workflow", "score": 0, "reason": "dangerous workflow patterns detected",
         "details": ["Warn: script injection with untrusted input ' github.event.pull_request.title ': .github/workflows/x.yml:12"]},
        {"name": "Security-Policy", "score": 10, "reason": "security policy file detected", "details": ["Info: SECURITY.md:1"]},
        {"name": "Packaging", "score": -1, "reason": "packaging workflow not detected", "details": None}]}))
    print(f"token={bool(os.environ.get('GITHUB_TOKEN') or os.environ.get('GITHUB_AUTH_TOKEN'))}", file=sys.stderr)
elif nombre == "zizmor":
    # Como el real con --format sarif: severidad y confianza en las propiedades de cada resultado.
    assert "--offline" in args, "zizmor tiene que correr sin consultar la API de GitHub"
    print(json.dumps({"runs": [{"tool": {"driver": {"name": "zizmor"}}, "results": [
        {"ruleId": "zizmor/template-injection", "level": "error", "message": {"text": "code injection via template expansion"},
         "properties": {"zizmor/severity": "High", "zizmor/confidence": "High"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/ci.yml"}, "region": {"startLine": 12}}}]},
        {"ruleId": "zizmor/artipacked", "level": "note", "message": {"text": "does not set persist-credentials: false"},
         "properties": {"zizmor/severity": "Medium", "zizmor/confidence": "Low"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/ci.yml"}, "region": {"startLine": 8}}}]}]}]}))
elif nombre == "guarddog":
    # Como el real con "scan" sobre una carpeta: reglas de amenaza y de capacidad; el código no se copia al informe.
    assert args[1] == "scan" and "verify" not in args, "GuardDog no debe bajar las dependencias del repo"
    print(json.dumps({"package": args[2], "errors": {}, "results": {
        "threat-process-download-exec": [{"location": "app/install.py:3", "code": "NO-COPIAR", "match": "NO-COPIAR",
                                          "message": "Detects downloading and executing a remote payload"}],
        "capability-network-outbound": [{"location": "app/reportes.py:23", "code": "x", "message": "Detects outbound requests"}],
        "threat-network-exfiltration": {}},
        "risks": [{"threat_rule": "threat-process-download-exec", "severity": "high"}]}))
elif nombre == "presidio-pii":
    escribir(valor("--output"), {"herramienta": "Presidio", "archivos_revisados": 1,
                                 "truncado": False, "resultados": []})
elif nombre == "npm":
    Path("package-lock.json").write_text(json.dumps({"lockfileVersion": 3}))
else:
    print(f"herramienta falsa sin comportamiento para {nombre} {args}", file=sys.stderr)
    sys.exit(3)
