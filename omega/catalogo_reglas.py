"""Catálogo de reglas SAST de OMEGA, generado desde los YAML de los motores.

El Core no parsea los ~30 mil renglones de reglas en tiempo de ejecución: lee `omega/catalogo_reglas.json`, que se
genera desde `motores/opengrep/reglas-*/*.yml`, `motores/opengrep/reglas-flujos.yml`, `motores/semgrep/reglas.yml` y
`motores/semgrep/reglas-ruidosas.yml`. Es JSON y no YAML a propósito: carga rápido, no exige PyYAML en la imagen del
Core y `omega/` ya viaja completo en el Dockerfile. El orden es determinista (por id) y no lleva fechas.

Como programa (`python3 -m omega.catalogo_reglas`, necesita PyYAML solo para generar):
    (sin argumentos)  escribe omega/catalogo_reglas.json
    --verificar       falla si el archivo versionado no coincide con lo generado
tests/test_catalogo_reglas.py falla si un YAML cambia sin regenerar el catálogo.

Metadatos faltantes dan `null` (o lista vacía), nunca error. `estado_defecto` es `omega_estado` (las reglas nuevas de
Opengrep son `informativa`) y `null` en las heredadas (Semgrep y flujos), que hoy se comportan como bloqueantes por su
severidad y siguen igual mientras nadie las cambie.
"""
from __future__ import annotations

import functools
import json
import pathlib
import re
import sys

RAIZ = pathlib.Path(__file__).resolve().parent.parent
ARCHIVO = pathlib.Path(__file__).with_name("catalogo_reglas.json")
COMANDO = "python3 -m omega.catalogo_reglas"
VERSION = 1
LARGO_MENSAJE = 160
ESTADOS = ("bloqueante", "informativa", "deshabilitada")
SEVERIDADES = ("critica", "alta", "media", "baja")
CODIGO = re.compile(r"^(A\d{2}|LLM\d{2}):\d{4}")

# OWASP Top 10 2021 (los textos de la edición vienen en el metadata de las reglas LLM; el Top 10 solo trae el código).
NOMBRES_TOP10 = {
    "A01:2021": "Broken Access Control", "A02:2021": "Cryptographic Failures", "A03:2021": "Injection",
    "A04:2021": "Insecure Design", "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components", "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures", "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
}


def archivos() -> list[pathlib.Path]:
    motores = RAIZ / "motores"
    return sorted([*(motores / "opengrep").glob("reglas-*/*.yml"), motores / "opengrep" / "reglas-flujos.yml",
                   motores / "semgrep" / "reglas.yml", motores / "semgrep" / "reglas-ruidosas.yml"])


def _lista(valor: object) -> list[str]:
    if valor is None:
        return []
    return [str(v) for v in (valor if isinstance(valor, list) else [valor])]


def _codigos_owasp(valor: object, nombres: dict) -> tuple[list[str], list[str]]:
    """Códigos del Top 10 y de LLM de un `metadata.owasp` («A03:2021» o «LLM01:2025 Prompt Injection»)."""
    top10, llm = [], []
    for texto in _lista(valor):
        m = CODIGO.match(texto.strip())
        if not m:
            continue
        codigo = texto.strip()[:m.end()]
        resto = texto.strip()[m.end():].strip()
        if resto:
            nombres.setdefault(codigo, resto)
        (llm if m.group(1).startswith("LLM") else top10).append(codigo)
    return sorted(set(top10)), sorted(set(llm))


def _cwe(valor: object) -> list[str]:
    return sorted({m for texto in _lista(valor) for m in re.findall(r"CWE-\d+", texto)})


def _texto(valor: object) -> str | None:
    return str(valor) if valor not in (None, "") else None


def generar() -> dict:
    import yaml
    reglas, nombres = {}, dict(NOMBRES_TOP10)
    for archivo in archivos():
        ruidosa = archivo.name == "reglas-ruidosas.yml"
        motor = "semgrep" if "semgrep" in archivo.parts else "opengrep"
        for r in (yaml.safe_load(archivo.read_text(encoding="utf-8")) or {}).get("rules") or []:
            if r["id"] in reglas:
                raise ValueError(f"Id de regla repetido: {r['id']} ({archivo.relative_to(RAIZ)})")
            meta = r.get("metadata") if isinstance(r.get("metadata"), dict) else {}
            top10, llm = _codigos_owasp(meta.get("owasp"), nombres)
            lenguaje = _lista(meta.get("lenguaje")) or _lista(r.get("languages"))
            confianza = _texto(meta.get("omega_confianza") or meta.get("confidence"))
            fuente = _texto(meta.get("omega_fuente"))
            reglas[r["id"]] = {
                "id": r["id"],
                "mensaje": " ".join(str(r.get("message") or "").split())[:LARGO_MENSAJE],
                "motor": motor,
                "fuente": fuente.split("@")[0] if fuente else "omega-propias",
                "lenguaje": lenguaje,
                "owasp": top10,
                "owasp_llm": llm,
                "cwe": _cwe(meta.get("cwe")),
                "severidad_original": _texto(r.get("severity")),
                "confianza": confianza.upper() if confianza else None,
                "taint": bool(meta["omega_taint"]) if "omega_taint" in meta else r.get("mode") == "taint",
                "estado_defecto": _texto(meta.get("omega_estado")),
                "omega_severidad": _texto(meta.get("omega_severidad")),
                "ruidosa": ruidosa,
            }
    usados = {c for r in reglas.values() for c in (*r["owasp"], *r["owasp_llm"])}
    return {"version": VERSION,
            "categorias": [{"codigo": c, "nombre": nombres.get(c)} for c in sorted(usados)],
            "reglas": [reglas[i] for i in sorted(reglas)]}


def texto(catalogo: dict) -> str:
    return json.dumps(catalogo, ensure_ascii=False, indent=1, sort_keys=False) + "\n"


@functools.lru_cache(maxsize=1)
def cargar() -> dict:
    """Catálogo versionado, con índices por id. Solo lectura: no lo modifiques."""
    catalogo = json.loads(ARCHIVO.read_text(encoding="utf-8"))
    catalogo["por_id"] = {r["id"]: r for r in catalogo["reglas"]}
    return catalogo


# Prefijos que los motores agregan al id de las reglas de OMEGA según la ruta del archivo de reglas dentro de la
# imagen (Semgrep y Opengrep convierten el directorio en puntos y descartan el nombre del archivo; verificado con
# Opengrep): `/reglas/omega-flujos.yml` da «reglas.», `/reglas/owasp`, `/reglas/llm` y `/reglas/auth` dan
# «reglas.owasp.», «reglas.llm.» y «reglas.auth.», y los archivos que el Core escribe en `/salida` (Semgrep:
# reglas_omega.yml, reglas_datos.yaml, reglas_org.yml, reglas_ruidosas.yml) dan «salida.». Cualquier otro prefijo o
# sufijo es de una regla ajena y no hereda el estado.
PREFIJOS_MOTOR = ("", "reglas.", "reglas.owasp.", "reglas.llm.", "reglas.auth.", "salida.")


def regla_de(rule_id: str) -> dict | None:
    """Regla del catálogo para un `ruleId` del SARIF: el id exacto o precedido por un prefijo conocido de OMEGA."""
    por_id = cargar()["por_id"]
    rule_id = str(rule_id)
    for prefijo in PREFIJOS_MOTOR:
        if rule_id.startswith(prefijo) and rule_id[len(prefijo):] in por_id:
            return por_id[rule_id[len(prefijo):]]
    return None


def main(argumentos: list[str]) -> int:
    orden = argumentos[0] if argumentos else ""
    if orden == "":
        ARCHIVO.write_text(texto(generar()), encoding="utf-8")
        return 0
    if orden == "--verificar":
        if not ARCHIVO.is_file() or ARCHIVO.read_text(encoding="utf-8") != texto(generar()):
            print(f"{ARCHIVO.relative_to(RAIZ)} está desactualizado. Regeneralo con: {COMANDO}", file=sys.stderr)
            return 1
        return 0
    print(f"Uso: {COMANDO} [--verificar]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
