#!/usr/bin/env python3
"""Genera las reglas OWASP de Opengrep a partir de opengrep/opengrep-rules (commit y SHA-256 fijos).

Uso:  python3 motores/opengrep/reglas-owasp/generar.py [--origen DIR_EXTRAIDO] [--validar]

- Sin --origen baja el tarball del commit (solo en la maquina de quien regenera; en runtime no hay red).
- Solo conserva reglas C#, Java, JS/TS y Python con categoria OWASP Top 10 2021 A01, A02, A03, A05, A07, A08 o A10,
  mas path traversal (CWE-22/23/36) y open redirect (CWE-601).
- Excluye reglas con licencia propietaria (Semgrep Rules License), archivos de prueba y reglas que Opengrep no parsea.
- Normaliza la metadata y deja las reglas en modo informativo (severidad INFO) hasta calibrarlas.
- Requiere PyYAML (ya presente en tests/CI). Salida determinista: un .yml por lenguaje junto a este script
  y MANIFIESTO.sha256 con el SHA-256 de cada .yml (lo verifica tests/test_opengrep_reglas_owasp.py).
"""
import argparse
import hashlib
import io
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

import yaml

COMMIT = "f1d2b562b414783763fd02a6ed2736eaed622efa"
SHA256 = "9a5f1cd5c625418cc1c776120123e2d4371df9bb66e099426b17c3488e13619d"
URL = f"https://codeload.github.com/opengrep/opengrep-rules/tar.gz/{COMMIT}"
FUENTE = f"opengrep-rules@{COMMIT[:12]}"
PREFIJO = "ogr"  # los ids propios son omega-*: el prefijo evita colisiones con ellos y con reglas.yml
LENGUAJES = ("csharp", "java", "javascript", "typescript", "python")
ALIAS = {"csharp": "csharp", "c#": "csharp", "cs": "csharp", "java": "java", "javascript": "javascript",
         "js": "javascript", "typescript": "typescript", "ts": "typescript", "python": "python", "python2": "python",
         "python3": "python", "py": "python"}
OWASP = {"A01", "A02", "A03", "A05", "A07", "A08", "A10"}
CWE_EXTRA = {"CWE-22", "CWE-23", "CWE-36", "CWE-601"}
SEVERIDADES = {"ERROR": "alta", "WARNING": "media", "INFO": "baja"}
# Reglas que Opengrep 2.2.0 no acepta (se detectan con --validar). Se listan para que la salida sea reproducible sin binario.
NO_PARSEAN: set[str] = set()
DESTINO = Path(__file__).resolve().parent
MANIFIESTO = "MANIFIESTO.sha256"


def bajar() -> Path:
    datos = urllib.request.urlopen(URL, timeout=120).read()  # noqa: S310 (URL https fija)
    if hashlib.sha256(datos).hexdigest() != SHA256:
        sys.exit("SHA-256 del tarball distinto al fijado: no se usa")
    tmp = Path(tempfile.mkdtemp(prefix="ogr-"))
    with tarfile.open(fileobj=io.BytesIO(datos)) as tf:
        tf.extractall(tmp, filter="data")
    return next(tmp.iterdir())


def propietaria(texto: str, regla: dict) -> bool:
    lic = str((regla.get("metadata") or {}).get("license") or "")
    return bool(re.search(r"proprietary|semgrep rules license", texto + lic, re.I))


def _lista(valor) -> list:
    return valor if isinstance(valor, list) else [] if valor is None else [valor]


def categorias(meta: dict) -> tuple[list, list]:
    owasp = sorted({m.group(0) for v in _lista(meta.get("owasp")) for m in [re.match(r"A\d\d:2021", str(v))] if m})
    cwe = sorted({m.group(0) for v in _lista(meta.get("cwe")) for m in [re.match(r"CWE-\d+", str(v))] if m},
                 key=lambda c: int(c[4:]))
    return owasp, cwe


def conservar(owasp: list, cwe: list) -> bool:
    return any(o[:3] in OWASP for o in owasp) or bool(CWE_EXTRA & set(cwe))


def normalizar(regla: dict, lenguaje: str, owasp: list, cwe: list) -> dict:
    meta = regla.get("metadata") or {}
    sev = str(regla.get("severity", "WARNING")).upper()
    nueva = {
        "id": regla["id"], "languages": regla["languages"], "severity": "INFO",
        "message": " ".join(str(regla.get("message", "")).split()),
    }
    for clave in ("mode", "options", "pattern-sources", "pattern-propagators", "pattern-sanitizers", "pattern-sinks",
                  "pattern", "patterns", "pattern-either", "pattern-regex", "metavariable-regex", "fix", "paths"):
        if clave in regla:
            nueva[clave] = regla[clave]
    nueva["metadata"] = {
        "category": "security", "cwe": cwe, "owasp": owasp, "lenguaje": lenguaje,
        "omega_severidad": SEVERIDADES.get(sev, "media"), "omega_confianza": str(meta.get("confidence", "MEDIUM")).upper(),
        "omega_fuente": FUENTE, "omega_estado": "informativa",
        "omega_taint": regla.get("mode") == "taint", "technology": _lista(meta.get("technology")),
        "references": [str(r) for r in _lista(meta.get("references"))][:3],
    }
    return nueva


def recolectar(raiz: Path) -> tuple[dict, dict]:
    reglas: dict[str, list] = {l: [] for l in LENGUAJES}
    stats = {"propietarias": [], "no_owasp": 0, "total": 0}
    for lenguaje in LENGUAJES:
        for ruta in sorted((raiz / lenguaje).rglob("*.y*ml")):
            texto = ruta.read_text(encoding="utf-8")
            doc = yaml.safe_load(texto)
            if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list) or ".test." in ruta.name:
                continue
            for regla in doc["rules"]:
                stats["total"] += 1
                if propietaria(texto, regla):
                    stats["propietarias"].append(str(ruta.relative_to(raiz)))
                    continue
                owasp, cwe = categorias(regla.get("metadata") or {})
                if not conservar(owasp, cwe):
                    stats["no_owasp"] += 1
                    continue
                if not {str(x).lower() for x in _lista(regla.get("languages"))} <= ALIAS.keys():
                    stats["otro_lenguaje"] = stats.get("otro_lenguaje", 0) + 1  # generic, regex, yaml, kotlin...
                    continue
                regla["languages"] = sorted({ALIAS[str(x).lower()] for x in regla["languages"]})
                if f"{lenguaje}/{regla['id']}" in NO_PARSEAN or str(ruta.relative_to(raiz)) in NO_PARSEAN:
                    continue
                reglas[lenguaje].append((str(ruta.relative_to(raiz)), normalizar(regla, lenguaje, owasp, cwe)))
    return reglas, stats


def ids_unicos(reglas: dict) -> None:
    vistos: dict[str, int] = {}
    for lenguaje, items in reglas.items():
        for _, r in items:
            base = f"{PREFIJO}-{lenguaje}-{r['id']}"
            vistos[base] = vistos.get(base, 0) + 1
            r["id"] = base if vistos[base] == 1 else f"{base}-{vistos[base]}"


def validar(reglas: dict, binario: str) -> list:
    """Devuelve las rutas de origen cuyo archivo de reglas Opengrep rechaza."""
    malas = []
    with tempfile.TemporaryDirectory() as tmp:
        for lenguaje, items in reglas.items():
            for i, (origen, r) in enumerate(items):
                f = Path(tmp) / f"{lenguaje}-{i}.yml"
                f.write_text(yaml.safe_dump({"rules": [r]}, sort_keys=False, allow_unicode=True))
                p = subprocess.run([binario, "scan", "--validate", "--config", str(f)], capture_output=True, text=True)
                if p.returncode != 0:
                    malas.append((f"{lenguaje}/{r['id']}", origen, (p.stderr or p.stdout).strip().splitlines()[-1:]))
    return malas


class _Dumper(yaml.SafeDumper):
    pass


def _str(d, v):
    return d.represent_scalar("tag:yaml.org,2002:str", v, style="|" if "\n" in v else None)


_Dumper.add_representer(str, _str)

CABECERA = ("# Generado por motores/opengrep/reglas-owasp/generar.py. NO editar a mano.\n"
            f"# Fuente: {FUENTE} (LGPL-2.1 con Commons Clause, uso interno; ver NOTICE). Modo informativo hasta calibrar.\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--origen", type=Path)
    ap.add_argument("--validar", action="store_true", help="comprueba cada regla con el binario de Opengrep")
    ap.add_argument("--binario", default="opengrep")
    ap.add_argument("--destino", type=Path, default=DESTINO, help="directorio de salida (por defecto, junto al script)")
    args = ap.parse_args()
    raiz = args.origen or bajar()
    reglas, stats = recolectar(raiz)
    if args.validar:
        malas = validar(reglas, args.binario)
        for m in malas:
            print("NO PARSEA", *m, file=sys.stderr)
        if malas:
            sys.exit(1)
    ids_unicos(reglas)
    destino = args.destino
    destino.mkdir(parents=True, exist_ok=True)
    for ruta in destino.glob("*.yml"):
        ruta.unlink()
    for lenguaje, items in reglas.items():
        cuerpo = yaml.dump({"rules": [r for _, r in items]}, Dumper=_Dumper, sort_keys=False, allow_unicode=True,
                           width=120)
        (destino / f"{lenguaje}.yml").write_text(CABECERA + cuerpo, encoding="utf-8")
        print(lenguaje, len(items))
    lineas = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in sorted(destino.glob("*.yml"))]
    (destino / MANIFIESTO).write_text("".join(lineas), encoding="utf-8")
    print("propietarias excluidas:", sorted(set(stats["propietarias"])), "| sin categoria objetivo:", stats["no_owasp"],
          "| otro lenguaje:", stats.get("otro_lenguaje", 0))


if __name__ == "__main__":
    main()
