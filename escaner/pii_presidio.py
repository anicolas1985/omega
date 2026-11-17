#!/opt/secops/venv/presidio/bin/python
"""PII en archivos de texto con Presidio, sin persistir ni imprimir valores personales.

Salida: tipo de entidad, ruta relativa, línea y score. Detección != exposición.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import re
import sys

EXTENSIONES = {".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".json", ".csv", ".txt", ".md",
               ".xml", ".yaml", ".yml", ".properties", ".sql", ".html", ".log", ".env"}
EXCLUIR = {".git", ".privado", "node_modules", ".venv", "venv", "dist", "build",
           "vendor", "__pycache__", ".next", "coverage"}
MAX_ARCHIVO = 250_000
MAX_TOTAL = 50_000_000
MAX_RESULTADOS = 5000
ENTIDADES = ["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "AR_CUIT", "AR_CBU", "AR_DNI"]


def configurar():
    # EmailRecognizer usa tldextract, que por defecto intenta descargar la PSL.
    # Forzar el snapshot incluido en la dependencia, sin consultas HTTP.
    # Debe hacerse ANTES de importar Presidio/tldextract (requiere tldextract >=5.4).
    os.environ["TLDEXTRACT_PUBLIC_SUFFIX_LIST_URLS"] = ""
    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    nlp = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    }).create_engine()
    registro = RecognizerRegistry(supported_languages=["en"])
    registro.load_predefined_recognizers()
    patrones = [
        ("AR_DNI", r"\b\d{7,8}\b", ["dni", "documento", "identidad"], .25),
        ("AR_CUIT", r"\b\d{2}[- ]?\d{8}[- ]?\d\b", ["cuit", "cuil"], .35),
        ("AR_CBU", r"\b\d{22}\b", ["cbu", "cuenta bancaria"], .35),
    ]
    for nombre, expresion, contexto, puntaje in patrones:
        registro.add_recognizer(PatternRecognizer(
            supported_entity=nombre,
            patterns=[Pattern(name=nombre, regex=expresion, score=puntaje)],
            context=contexto, supported_language="en",
        ))
    return AnalyzerEngine(registry=registro, nlp_engine=nlp, supported_languages=["en"])


def cuit_valido(valor: str) -> bool:
    dig = re.sub(r"\D", "", valor)
    if len(dig) != 11:
        return False
    pesos = (5, 4, 3, 2, 7, 6, 5, 4, 3, 2)
    verif = (11 - sum(int(d) * p for d, p in zip(dig[:10], pesos)) % 11) % 11
    return verif == int(dig[10])


def cbu_valido(valor: str) -> bool:
    if len(valor) != 22 or not valor.isdigit():
        return False
    p1 = (7, 1, 3, 9, 7, 1, 3)
    p2 = (3, 9, 7, 1, 3, 9, 7, 1, 3, 9, 7, 1, 3)
    return ((10 - sum(int(d)*p for d,p in zip(valor[:7], p1)) % 10) % 10 == int(valor[7])
            and (10 - sum(int(d)*p for d,p in zip(valor[8:21], p2)) % 10) % 10 == int(valor[21]))


def archivos(root: Path, estado: dict | None = None):
    total = 0
    if estado is None:
        estado = {"omitidos": 0}
    estado.setdefault("omitidos", 0)
    for path in sorted(root.rglob("*")):
        if any(part in EXCLUIR for part in path.relative_to(root).parts):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        if path.suffix.lower() not in EXTENSIONES and path.name != ".env":
            continue
        size = path.stat().st_size
        if size > MAX_ARCHIVO or total + size > MAX_TOTAL:
            estado["omitidos"] += 1
            continue
        total += size
        yield path


def escanear(root: Path, engine) -> dict:
    encontrados = []
    examinados = 0
    estado = {"omitidos": 0}
    for path in archivos(root, estado):
        examinados += 1
        for linea, texto in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if len(texto) > 4000:
                continue
            resultados = engine.analyze(text=texto, language="en", entities=ENTIDADES, score_threshold=.25)
            for r in resultados:
                valor = texto[r.start:r.end]
                if r.entity_type == "AR_CUIT" and not cuit_valido(valor):
                    continue
                if r.entity_type == "AR_CBU" and not cbu_valido(valor):
                    continue
                # DNI con patrón genérico solamente se mantiene si hay contexto explícito.
                if r.entity_type == "AR_DNI" and not re.search(r"\b(dni|documento|identidad)\b", texto, re.I):
                    continue
                encontrados.append({
                    "entidad": r.entity_type,
                    "archivo": path.relative_to(root).as_posix(),
                    "linea": linea,
                    "score": round(float(r.score), 3),
                })
                if len(encontrados) >= MAX_RESULTADOS:
                    return {"herramienta": "Presidio", "archivos_revisados": examinados,
                            "omitidos": estado["omitidos"],
                            "truncado": True, "resultados": encontrados}
    return {"herramienta": "Presidio", "archivos_revisados": examinados,
            "omitidos": estado["omitidos"], "truncado": bool(estado["omitidos"]), "resultados": encontrados}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("repo", type=Path)
    p.add_argument("--output", required=True, type=Path)
    a = p.parse_args()
    root = a.repo.resolve()
    if not root.is_dir():
        p.error("Repositorio inexistente")
    resultado = escanear(root, configurar())
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(resultado, ensure_ascii=False), encoding="utf-8")
    print(f"Presidio: {resultado['archivos_revisados']} archivos, {len(resultado['resultados'])} posibles PII (sin valores).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
