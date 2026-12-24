#!/usr/bin/env python3
"""Cliente CI de OMEGA. Ver docs/PIPELINE_OMEGA.md."""
import argparse
import contextlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

# Contrato de la especificación v1 (§6): 0 pasa, 1 error técnico o evaluación incompleta, 2 violación de política.
PASA, ERROR_TECNICO, VIOLACION = 0, 1, 2


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, base):
        url = urlsplit(base)
        if url.username or url.password or url.query or url.fragment or not url.hostname:
            raise ValueError("URL de OMEGA inválida")
        if url.scheme != "https" and not (url.scheme == "http" and url.hostname in {"127.0.0.1", "::1", "localhost"}):
            raise ValueError("Usá HTTPS o un túnel local")
        self.base = base.rstrip("/")
        self.http = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, path, body=None):
        headers = {"X-OMEGA-CSRF": "1"}
        if isinstance(body, bytes):
            headers["Content-Type"] = "application/zip"
        elif body is not None:
            body = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, body, headers)
        with self.http.open(req, timeout=30) as response:
            return json.load(response)


POLITICAS = Path(os.environ.get("OMEGA_POLITICAS", Path(__file__).resolve().parents[2] / "policies"))


def manifest(report, eid, threshold, only_new=False):
    """manifest.run.json: lo que el gate OPA evalúa (especificación v1, §5 y §6)."""
    return {"kind": "run", "run_id": eid, "state": report["state"], "coverage": report["status"],
            "sourceType": report.get("source_type"), "secretAliasUsed": report.get("secret_alias_used"),
            "fail_on": threshold, "only_new": only_new, "previous_evaluation": bool(report.get("previous_evaluation")),
            "findings": [{k: f[k] for k in ("severity", "rule", "excepcion", "nuevo", "bloqueante", "regla_bloqueante", "sin_ejecutar", "path")
                          if f.get(k) is not None and (k != "path" or f.get("bloqueante"))}
                         for f in report["findings"]]}


def opa_deny(entrada):
    """Motivos de rechazo de policies/omega_gate.rego. OSError si OPA falta o falla: error técnico, nunca aprobado."""
    r = subprocess.run([os.environ.get("OMEGA_OPA", "opa"), "eval", "--stdin-input", "--format", "json",
                        "--data", str(POLITICAS), "data.omega.gate.deny"],
                       input=json.dumps(entrada), capture_output=True, text=True, timeout=30, check=False)
    if r.returncode != 0:
        raise OSError("OPA no pudo evaluar la política: " + r.stderr.strip()[-300:])
    # Sin `result` la política no se cargó (OPA devuelve `{}` con código 0): error técnico, nunca aprobado.
    try:
        return sorted(json.loads(r.stdout)["result"][0]["expressions"][0]["value"])
    except (ValueError, KeyError, IndexError, TypeError):
        raise OSError("OPA no devolvió resultado: la política no está cargada o la salida no es válida") from None


def gate(report, threshold, only_new=False, eid="ev-local"):
    if report["state"] != "succeeded" or report["status"] != "completa":
        return ERROR_TECNICO
    if not threshold:
        print("Aviso: sin --fail-on no se bloquea por severidad; el paso solo informa los hallazgos.",
              file=sys.stderr, flush=True)
    entrada = manifest(report, eid, threshold, only_new)
    Path(os.environ.get("RUNNER_TEMP", "."), "manifest.run.json").write_text(json.dumps(entrada, indent=2))
    motivos = opa_deny(entrada)
    for motivo in motivos:
        print("Gate OPA: " + motivo, file=sys.stderr)
    return VIOLACION if motivos else PASA


def evaluate(client, args):
    eid = args.resume
    if not eid:
        if not args.check:
            raise ValueError("Indicá al menos un --check")
        with args.zip.open("rb") as source:
            payload = source.read(20 * 1024 * 1024 + 1)
        if len(payload) > 20 * 1024 * 1024:
            raise ValueError("ZIP mayor a 20 MiB")
        prepared = client.call("/api/v3/inspect", payload)
        missing = set(args.check) - {c["id"] for c in prepared["checks"]}
        if missing:
            raise ValueError("Controles no aplicables: " + ", ".join(sorted(missing)))
        eid = client.call("/api/evaluations", {
            "input_id": prepared["input_id"], "priority": "normal", "checks": args.check,
            "source_name": args.zip.name, "branch": args.branch, "repository_id": args.repository_id,
        })["id"]
    if not re.fullmatch(r"ev-[0-9a-f]{20}", eid):
        raise ValueError("ID de evaluación inválido")
    if output := os.getenv("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as stream:
            print("evaluation-id=" + eid, file=stream)
    print("Evaluación: " + eid, file=sys.stderr, flush=True)
    path = "/api/evaluations/" + eid
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        state = client.call(path)["state"]
        if state not in {"queued", "running", "cancelling"}:
            if state in {"partial", "succeeded"}:
                normalized = path + "/normalized"
                if args.baseline_branch:
                    normalized += "?baseline_branch=" + quote(args.baseline_branch, safe="")
                report = client.call(normalized)
                if args.only_new and not report.get("previous_evaluation"):
                    print("Aviso: sin evaluación base previa; el umbral evalúa todos los hallazgos.",
                          file=sys.stderr, flush=True)
                result = gate(report, args.fail_on, only_new=args.only_new, eid=eid)
                summary = {"id": eid, "state": state, "coverage": report["status"],
                           "findings": report["findings_count"], "exit_code": result}
                if args.only_new or args.baseline_branch:
                    summary["new_findings"] = report.get("new_findings", 0)
                    summary["previous_evaluation"] = bool(report.get("previous_evaluation"))
                print(json.dumps(summary))
                return result
            print(json.dumps({"id": eid, "state": state, "exit_code": ERROR_TECNICO}))
            return ERROR_TECNICO
        time.sleep(min(3, max(0, deadline - time.monotonic())))
    raise TimeoutError("Tiempo de espera agotado. Se puede continuar con --resume " + eid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--zip", type=Path)
    mode.add_argument("--resume")
    parser.add_argument("--check", action="append")
    parser.add_argument("--branch", default="")
    parser.add_argument("--baseline-branch")
    parser.add_argument("--only-new", action="store_true")
    parser.add_argument("--repository-id")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--fail-on", choices=["critica", "alta", "media", "baja"])
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout debe ser positivo")
    if args.only_new and not (args.baseline_branch or "").strip():
        # Sin rama base la comparación cae en la última evaluación del repositorio, que al reintentar un PR es la suya.
        print("Error técnico de OMEGA: --only-new exige --baseline-branch (la rama contra la que se comparan los hallazgos nuevos)",
              file=sys.stderr)
        return ERROR_TECNICO
    try:
        client = Client(os.environ["OMEGA_URL"])
        client.call("/api/session", {"username": os.environ["OMEGA_USER"], "password": os.environ["OMEGA_PASSWORD"]})
        try:
            return evaluate(client, args)
        finally:
            with contextlib.suppress(OSError, ValueError):
                client.call("/api/session/logout", {})
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print("Error técnico de OMEGA: " + str(exc), file=sys.stderr)
        return ERROR_TECNICO


if __name__ == "__main__":
    sys.exit(main())
