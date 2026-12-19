"""Política de licencias sobre el SBOM de cdxgen: sin motor nuevo, sin red."""
from __future__ import annotations

import re

from . import config


def licencias(component: dict) -> list[str]:
    """Identificadores o expresiones SPDX declarados por un componente CycloneDX."""
    result = []
    for item in component.get("licenses") or []:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("expression"), str):
            result.append(item["expression"])
        lic = item.get("license")
        if isinstance(lic, dict):
            value = lic.get("id") or lic.get("name")
            if isinstance(value, str) and value.strip():
                result.append(value.strip())
    return result


def _prohibida(spdx: str, prohibidas) -> bool:
    spdx = spdx.strip("() ").upper()
    return any(spdx == p or spdx.startswith(p + "-") for p in prohibidas)


def viola(expresion: str, prohibidas=None) -> bool:
    """«A OR B» viola solo si todas las alternativas están prohibidas; «A AND B» si alguna lo está."""
    prohibidas = config.LICENCIAS_PROHIBIDAS if prohibidas is None else prohibidas
    alternativas = re.split(r"\s+OR\s+", expresion, flags=re.IGNORECASE)
    return bool(prohibidas) and all(
        any(_prohibida(re.split(r"\s+WITH\s+", parte, flags=re.IGNORECASE)[0], prohibidas)
            for parte in re.split(r"\s+AND\s+", alt, flags=re.IGNORECASE))
        for alt in alternativas)


def evaluar(sbom: dict, prohibidas=None) -> tuple[list[dict], int]:
    """(infracciones, componentes sin licencia declarada). Cada infracción: paquete, versión y licencia."""
    infracciones, sin_licencia = [], 0
    for component in sbom.get("components") or []:
        if not isinstance(component, dict) or component.get("type") not in (None, "library", "framework", "application"):
            continue
        declared = licencias(component)
        if not declared:
            sin_licencia += 1
            continue
        for expresion in declared:
            if viola(expresion, prohibidas):
                infracciones.append({"package": str(component.get("name") or "")[:160],
                                     "installed": str(component.get("version") or "")[:100],
                                     "license": expresion[:200], "purl": str(component.get("purl") or "")[:300]})
                break
    return infracciones, sin_licencia
