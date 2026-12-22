"""Motor DAST: arma el plan desde el SARIF de Semgrep, arranca la app del repositorio y ejecuta el arnés.

Entradas (solo lectura): /repo (código de la evaluación) y /repo/omega-semgrep.sarif (entregado por la
etapa de preparación). Salida: /salida/dast.json. Sin plan o sin app, los hallazgos quedan «no probados».
"""
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import arnes
import schemathesis_omega
import dotnet_dast
from omega import dast_plan, dast_rutas, dependencias

REPO = Path(os.environ.get("DAST_REPO", "/repo"))
SARIF = REPO / "omega-semgrep.sarif"
SALIDA = Path(os.environ.get("DAST_SALIDA", "/salida/dast.json"))
PLAN = Path(os.environ.get("DAST_PLAN_TMP", "/tmp/plan.json"))
# Volumen compartido con la etapa de dependencias (subPath deps): lo escribe «deps», lo lee el scan.
DEPS = Path(os.environ.get("DAST_DEPS", "/deps"))
ESTADO_DEPS = DEPS / "estado.json"
APP = Path("/tmp/app")
PUERTO = int(os.environ.get("DAST_PUERTO", "8080"))
EXTENSIONES = {".js", ".jsx", ".ts", ".tsx", ".py", ".java", ".cs"}
MAX_BYTES = 512_000


def archivos_fuente(raiz: Path = REPO):
    for ruta in sorted(raiz.rglob("*")):
        if ruta.is_file() and not ruta.is_symlink() and ruta.suffix in EXTENSIONES \
                and ruta.stat().st_size <= MAX_BYTES:
            yield ruta.relative_to(raiz).as_posix()


def _relativa(uri: str, raiz: Path) -> str:
    uri = (uri or "").replace("\\", "/")
    prefijo = str(raiz).rstrip("/") + "/"
    if uri.startswith(prefijo):
        uri = uri[len(prefijo):]
    return uri.lstrip("/")


def hallazgos_desde_sarif(doc: dict, raiz: Path = REPO) -> list[dict]:
    hallazgos = []
    for run in doc.get("runs", []):
        for n, res in enumerate(run.get("results", [])):
            fisica = ((res.get("locations") or [{}])[0]).get("physicalLocation", {})
            hallazgos.append({
                "id": f"{res.get('ruleId', 'regla')}#{n}",
                "rule": res.get("ruleId", ""),
                "path": _relativa(fisica.get("artifactLocation", {}).get("uri", ""), raiz),
                "line": fisica.get("region", {}).get("startLine"),
            })
    return hallazgos


def plan_desde_repo(raiz: Path, doc_sarif: dict | None):
    """(plan, stack) a partir del código y de los hallazgos de Semgrep."""
    fuentes = {rel: (raiz / rel).read_text(encoding="utf-8", errors="replace") for rel in archivos_fuente(raiz)}
    # El stack se detecta sobre todos los archivos (package.json, pom.xml…), no solo sobre el código fuente.
    todos = [p.relative_to(raiz).as_posix() for p in raiz.rglob("*") if p.is_file() and not p.is_symlink()]
    stack = "dotnet" if dotnet_dast.web_project(raiz) else dast_rutas.detectar_stack(todos)
    rutas, contratos = dast_rutas.mapa_de_rutas(fuentes)
    hallazgos = hallazgos_desde_sarif(doc_sarif, raiz) if doc_sarif else []

    def leer_linea(archivo, linea):
        texto = fuentes.get(archivo)
        if texto is None or not isinstance(linea, int) or linea < 1:
            return ""
        lineas = texto.splitlines()
        return lineas[linea - 1] if linea <= len(lineas) else ""

    return dast_plan.construir(hallazgos, leer_linea, rutas, contratos), stack


def arrancar(stack: str | None):
    """Copia el repositorio (solo lectura en origen) y arranca la app con el comando del stack."""
    comando = json.loads(os.environ["OMEGA_DAST_ARRANQUE"]) if os.environ.get("OMEGA_DAST_ARRANQUE") \
        else dast_rutas.arranque_sugerido(stack)
    if not comando and stack != "dotnet":
        return None
    shutil.rmtree(APP, ignore_errors=True)
    shutil.copytree(REPO, APP, symlinks=False, ignore_dangling_symlinks=True)
    if (DEPS / "node_modules").is_dir():
        # Dependencias instaladas por la etapa previa (solo lectura, sin red).
        (APP / "node_modules").symlink_to(DEPS / "node_modules")
    # PYTHONUNBUFFERED: que el log llegue a /tmp/app.log en el momento en que la app lo escribe.
    entorno = {**os.environ, "PORT": str(PUERTO), "HOME": "/tmp", "PYTHONUNBUFFERED": "1"}
    if not comando and stack == "dotnet":
        proyecto = dotnet_dast.web_project(APP)
        if proyecto is None:
            raise RuntimeError("se requiere un único proyecto web ASP.NET Core")
        comando = dotnet_dast.prepare_run(APP, proyecto, DEPS, PUERTO, entorno)
    registro = open("/tmp/app.log", "w", encoding="utf-8")
    return subprocess.Popen(comando, cwd=APP, env=entorno, stdout=registro, stderr=registro,
                            start_new_session=True)


def documento_sin_app(plan: dict, motivo_general: str = "sin aplicación para validar") -> dict:
    resultados = [{"hallazgo": s["hallazgo"], "estado": "no_probado", "motivo": s["sin_plan"],
                   "archivo": s.get("archivo"), "linea": s.get("linea")} for s in plan["sin_plan"]]
    resultados += [{"hallazgo": c["hallazgo"], "estado": "no_probado", "motivo": motivo_general,
                    "archivo": c.get("archivo"), "linea": c.get("linea")} for c in plan["hallazgos"]]
    return {"version": 1, "sellado": True, "resultados": resultados,
            "resumen": {e: sum(r["estado"] == e for r in resultados) for e in arnes.ESTADOS}}


def instalar_dependencias() -> int:
    """Etapa deps: instala las dependencias fijadas del repositorio en /deps y deja el resultado en estado.json.

    npm ci sin scripts o descarga de paquetes NuGet fijados, sin ejecutar MSBuild con red.
    Termina con código 0: el scan lee el estado y
    marca los hallazgos como «no probados» si no hubo instalación.
    """
    archivos = [p.relative_to(REPO).as_posix() for p in REPO.rglob("*") if p.is_file() and not p.is_symlink()]
    requisitos = REPO / "requirements.txt"
    texto = requisitos.read_text(encoding="utf-8", errors="replace") if requisitos.is_file() else None
    if dotnet_dast.web_project(REPO):
        DEPS.mkdir(parents=True, exist_ok=True)
        try:
            dotnet_dast.download_feed(REPO, DEPS / "nuget-feed")
            estado = {"estado": "instalado", "gestor": "nuget"}
        except (OSError, ValueError, KeyError, TypeError):
            estado = {"estado": "fallido", "gestor": "nuget", "motivo": "no se pudo verificar el feed NuGet fijado"}
        ESTADO_DEPS.write_text(json.dumps(estado), encoding="utf-8")
        return 0
    plan = dependencias.plan_dependencias(archivos, texto)
    if "sin_plan" not in plan and plan["gestor"] != "npm":
        plan = {"sin_plan": f"gestor {plan['gestor']} aún no soportado en la etapa de dependencias"}
    DEPS.mkdir(parents=True, exist_ok=True)
    if "sin_plan" in plan:
        ESTADO_DEPS.write_text(json.dumps({"estado": "sin_plan", "motivo": plan["sin_plan"]},
                                          ensure_ascii=False), encoding="utf-8")
        return 0
    for nombre in ("package.json", "package-lock.json"):
        shutil.copyfile(REPO / nombre, DEPS / nombre)
    try:
        proc = subprocess.run(plan["comando"], cwd=DEPS, capture_output=True, text=True, timeout=780,
                              env={**os.environ, "HOME": "/tmp", "npm_config_cache": "/tmp/npm"})
        codigo, error = proc.returncode, (proc.stderr or "")[-800:]
    except subprocess.TimeoutExpired:
        codigo, error = -1, "tiempo agotado instalando dependencias"
    estado = {"estado": "instalado" if codigo == 0 else "fallido", "gestor": plan["gestor"],
              "motivo": None if codigo == 0 else error}
    ESTADO_DEPS.write_text(json.dumps(estado, ensure_ascii=False), encoding="utf-8")
    return 0


def estado_dependencias() -> dict | None:
    return json.loads(ESTADO_DEPS.read_text(encoding="utf-8")) if ESTADO_DEPS.is_file() else None


def agregar_schemathesis(resultado: dict) -> None:
    """Suma el resultado de schemathesis al documento DAST ya escrito."""
    doc = json.loads(SALIDA.read_text(encoding="utf-8"))
    doc["schemathesis"] = resultado
    SALIDA.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")


def correr() -> int:
    doc_sarif = json.loads(SARIF.read_text(encoding="utf-8")) if SARIF.is_file() else None
    plan, stack = plan_desde_repo(REPO, doc_sarif)
    PLAN.write_text(json.dumps({"hallazgos": plan["hallazgos"], "sin_plan": plan["sin_plan"]},
                               ensure_ascii=False), encoding="utf-8")
    dep = estado_dependencias()
    hay_spec = bool(schemathesis_omega.openapi.especificaciones(REPO))
    if (not plan["hallazgos"] and not hay_spec) or (dep and dep.get("estado") == "fallido"):
        # Nada que ejecutar, o la app no tiene dependencias instaladas: no se arranca; los motivos quedan en el documento.
        motivo = "sin aplicación para validar"
        if dep and dep.get("estado") == "fallido":
            motivo = "dependencias no instaladas: " + (dep.get("motivo") or "error de instalación")
        SALIDA.parent.mkdir(parents=True, exist_ok=True)
        SALIDA.write_text(json.dumps(documento_sin_app(plan, motivo), ensure_ascii=False, indent=2),
                          encoding="utf-8")
        agregar_schemathesis({"skipped": motivo if hay_spec else schemathesis_omega.openapi.SIN_SPEC, "findings": []})
        return 0
    try:
        proceso = arrancar(stack)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        motivo = str(error) if isinstance(error, RuntimeError) else "no se pudo iniciar la aplicación"
        SALIDA.parent.mkdir(parents=True, exist_ok=True)
        SALIDA.write_text(json.dumps(documento_sin_app(plan, motivo), ensure_ascii=False), encoding="utf-8")
        agregar_schemathesis({"skipped": motivo, "findings": []})
        return 0
    os.environ["DAST_PLAN"] = str(PLAN)
    os.environ["DAST_SALIDA"] = str(SALIDA)
    os.environ.setdefault("DAST_BASE_URL", f"http://127.0.0.1:{PUERTO}")
    try:
        codigo = arnes.main()
        # La red ya se verificó sellada en el arnés; sin app que responda, schemathesis queda sin resultado.
        if codigo == 0 and arnes.esperar_app(os.environ["DAST_BASE_URL"], 5):
            agregar_schemathesis(schemathesis_omega.correr(REPO, os.environ["DAST_BASE_URL"], Path("/tmp")))
        else:
            agregar_schemathesis({"skipped": "la aplicación no respondió o la red no estaba sellada", "findings": []})
        return codigo
    finally:
        if proceso is not None:
            try:
                os.killpg(proceso.pid, signal.SIGTERM)
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(instalar_dependencias() if sys.argv[1:] == ["deps"] else correr())
