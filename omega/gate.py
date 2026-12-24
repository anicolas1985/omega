"""Gate de políticas con OPA (especificación v1, §6): policies/omega_gate.rego.

evaluar(entrada) devuelve los motivos de rechazo (lista vacía = pasa). Si OPA no está o falla, lanza ErrorGate:
quien llama lo trata como error técnico (código 1), nunca como aprobado.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

POLITICAS = Path(os.environ.get("OMEGA_POLITICAS", Path(__file__).resolve().parents[1] / "policies"))
OPA = os.environ.get("OMEGA_OPA", "opa")
PASA, ERROR_TECNICO, VIOLACION = 0, 1, 2


class ErrorGate(RuntimeError):
    """OPA no está disponible o no pudo evaluar la política."""


def evaluar(entrada: dict) -> list[str]:
    try:
        r = subprocess.run([OPA, "eval", "--stdin-input", "--format", "json", "--data", str(POLITICAS),
                            "data.omega.gate.deny"], input=json.dumps(entrada), capture_output=True,
                           text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ErrorGate("No se pudo ejecutar OPA: " + type(exc).__name__) from None
    if r.returncode != 0:
        raise ErrorGate("OPA no pudo evaluar la política: " + (r.stderr.strip().splitlines() or ["sin detalle"])[-1][:300])
    return _motivos(r.stdout)


def _motivos(salida: str) -> list[str]:
    """Lee la salida de `opa eval`. Sin `result` la política no se cargó (OPA devuelve `{}` con código 0): error técnico."""
    try:
        valor = json.loads(salida)["result"][0]["expressions"][0]["value"]
        return sorted(valor)
    except (ValueError, KeyError, IndexError, TypeError):
        raise ErrorGate("OPA no devolvió resultado: la política no está cargada o la salida no es válida") from None


def manifiesto(report: dict, eid: str, umbral: str, only_new: bool = False) -> dict:
    """manifest.run.json (§5 y §6); el mismo que arma ops/omega/omega-ci.py, que corre sin este paquete."""
    return {"kind": "run", "run_id": eid, "state": report["state"], "coverage": report["status"],
            "sourceType": report.get("source_type"), "secretAliasUsed": report.get("secret_alias_used"),
            "fail_on": umbral, "only_new": only_new, "previous_evaluation": bool(report.get("previous_evaluation")),
            "findings": [{k: f[k] for k in ("severity", "rule", "excepcion", "nuevo", "bloqueante", "regla_bloqueante", "sin_ejecutar", "path")
                          if f.get(k) is not None and (k != "path" or f.get("bloqueante"))}
                         for f in report["findings"]]}


def decision(report: dict, eid: str, umbral: str) -> dict:
    """Resultado del gate para mostrar: incompleto o falla de OPA = error técnico (1), nunca aprobado."""
    if report["state"] != "succeeded" or report["status"] != "completa":
        return {"exit_code": ERROR_TECNICO, "deny": ["Evaluación incompleta: no hay evidencia para aprobar"]}
    try:
        motivos = evaluar(manifiesto(report, eid, umbral))
    except ErrorGate as exc:
        return {"exit_code": ERROR_TECNICO, "deny": [str(exc)]}
    return {"exit_code": codigo(motivos), "deny": motivos}


def codigo(motivos: list[str]) -> int:
    return VIOLACION if motivos else PASA
