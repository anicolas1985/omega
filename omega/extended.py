"""Motores de la distribución histórica que se activan por digest verificado."""
from pathlib import Path
import json
import re

CATALOG = {
    "grype": ("Grype", "SCA"), "osv": ("OSV-Scanner", "SCA"),
    "checkov": ("Checkov", "IaC"), "bearer": ("Bearer y Dataflow", "Flujo de datos"),
    "presidio": ("Microsoft Presidio", "Datos sensibles"),
    "scorecard": ("OpenSSF Scorecard", "Prácticas"), "zizmor": ("zizmor", "Prácticas"),
    "guarddog": ("GuardDog", "Paquetes sospechosos")
}
LOCK = Path(__file__).with_name("extended_lock.json")

def images():
    values = json.loads(LOCK.read_text())
    if not isinstance(values,dict):
        raise ValueError("Lock adicional inválido")
    for name,image in values.items():
        if name not in CATALOG or not isinstance(image,str) or not re.fullmatch(
                "ghcr.io/anicolas1985/omega-v2-".replace(".","\\.")+name+r"@sha256:[a-f0-9]{64}",image):
            raise ValueError("Digest no válido para "+name)
    return values

LANGUAGES = {
    "semgrep": {"python", "javascript", "typescript", "java"},
    "guarddog": {"python", "golang", "ruby", "typescript", "javascript"},
    "bearer": {"python", "golang", "ruby", "typescript", "javascript", "java", "php"},
}

def applicable(name,profile):
    if name == "checkov":
        return bool(profile.marcos_iac)
    if name == "zizmor":
        return "github_actions" in profile.marcos_iac
    if name in LANGUAGES:
        return bool(LANGUAGES[name].intersection(profile.lenguajes))
    return True
