"""Motores de la distribución histórica que se activan por digest verificado."""
from pathlib import Path
import json
import re

from . import config

CATALOG = {
    "grype": ("Grype", "SCA"), "osv": ("OSV-Scanner", "SCA"),
    "checkov": ("Checkov", "IaC"), "bearer": ("Bearer y Dataflow", "Flujo de datos"),
    "presidio": ("Microsoft Presidio", "Datos sensibles"),
    "scorecard": ("OpenSSF Scorecard", "Prácticas"), "zizmor": ("zizmor", "Prácticas"),
    "guarddog": ("GuardDog", "Paquetes sospechosos"),
    "nuget": ("Paquetes NuGet sospechosos (experimental)", "Paquetes sospechosos"),
    # Flujos de datos entre archivos (taint interfile). Motor propio, separado de Semgrep y en paralelo con él;
    # su salida es SARIF y su comando lo fija omega/engines.py.
    "opengrep": ("Flujo de datos entre archivos · Opengrep", "Flujo de datos"),
    "gitleaks": ("Gitleaks", "Secretos"), "trufflehog": ("TruffleHog", "Secretos"),
    # openapi (especificación v1, §7): sin especificación en el repositorio queda «skipped» y la evaluación sigue.
    "spectral": ("Spectral (OpenAPI)", "OpenAPI"),
    # csharp (§7): restaura en la etapa de dependencias (salida solo a api.nuget.org) y consulta los avisos de NuGet.
    "dotnet": (".NET · dotnet list package --vulnerable", "SCA"),
}
LOCK = Path(__file__).with_name("extended_lock.json")

def images():
    values = json.loads(LOCK.read_text())
    if not isinstance(values,dict):
        raise ValueError("Lock adicional inválido")
    for name,image in values.items():
        if name not in CATALOG or not isinstance(image,str):
            raise ValueError("Digest no válido para "+name)
        image = config.registro_imagen(image)
        values[name] = image
        if not config.patron_imagen(re.escape(name)).fullmatch(image):
            raise ValueError("Digest no válido para "+name)
    return values

LANGUAGES = {
    # Los lenguajes de motores/semgrep/reglas.yml.
    "semgrep": {"python", "javascript", "typescript", "java", "csharp", "golang", "kotlin", "php", "ruby"},
    # Los lenguajes de omega-flujos.yml (motores/opengrep/reglas-flujos.yml).
    "opengrep": {"python", "javascript", "typescript", "java", "csharp"},
    "guarddog": {"python", "golang", "ruby", "typescript", "javascript"},
    "nuget": {"csharp"},
    "dotnet": {"csharp"},
    "bearer": {"python", "golang", "ruby", "typescript", "javascript", "java", "php"},
}

# DAST solo sabe arrancar aplicaciones Node, Java, Python y ASP.NET Core (omega/dast_rutas.py y
# motores/dast/correr.py): no se ofrece en repositorios que solo tengan otros lenguajes.
DAST_LANGUAGES = frozenset({"python", "javascript", "typescript", "java", "csharp"})

# Idiomas propios de un control cuando difieren de los de su motor: el taint de Semgrep
# cuenta como "Flujo de datos" solo en C#, sin cambiar la cobertura de los demás lenguajes.
CHECK_LANGUAGES = {"dataflow": {"csharp"}}

def check_languages(check, motor):
    """Lenguajes que cubre un control: los propios si los tiene, si no los de su motor."""
    return CHECK_LANGUAGES.get(check) or LANGUAGES.get(motor, set())

def applicable(name,profile):
    if name == "checkov":
        return bool(profile.marcos_iac)
    if name == "zizmor":
        return "github_actions" in profile.marcos_iac
    if name in LANGUAGES:
        return bool(LANGUAGES[name].intersection(profile.lenguajes))
    return True
