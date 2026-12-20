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
    resultado = json.loads(r.stdout).get("result") or [{"expressions": [{"value": []}]}]
    return sorted(resultado[0]["expressions"][0]["value"])


def codigo(motivos: list[str]) -> int:
    return VIOLACION if motivos else PASA
