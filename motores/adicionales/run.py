#!/usr/bin/env python3
"""Ejecuta una receta local de la distribución OMEGA contra una fuente de solo lectura."""
from dataclasses import replace
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, "/opt/secops/app")
sys.path.insert(0, "/opt/omega-nuget")

GROUPS = {"grype":"sca","osv":"sca","checkov":"iac","bearer":"flujo","presidio":"datos",
          "scorecard":"practicas","zizmor":"practicas","guarddog":"malicioso","nuget":"malicioso"}


def correr_nuget():
    """Motor experimental en Python puro: no usa el escáner histórico ni sus carriles."""
    import nuget
    hallazgos, truncado = nuget.escanear(Path("/repo"))
    artifact = {"engine":"nuget","schema":1,"findings":hallazgos,"truncated":truncado}
    (Path("/salida")/"nuget.json").write_text(json.dumps(artifact,ensure_ascii=False))


def main(engine):
    if engine != Path("/opt/omega-engine").read_text().strip() or engine not in GROUPS:
        raise ValueError("La receta no corresponde a la imagen")
    if engine == "nuget":
        return correr_nuget()
    from escaner import carriles, deteccion, ejecucion, normalizar  # Importación diferida: nuget no la necesita.
    repo = Path("/repo")
    profile, _ = deteccion.detectar_repo(repo)
    with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
        out = Path(temporary)
        ctx = carriles.Contexto(repo,out,out/"unused",780,False, frozenset({GROUPS[engine]}))
        lanes, skipped = carriles.planificar(ctx,profile)
        requested = "presidio-pii" if engine == "presidio" else engine
        lane = next((r for r in lanes if r.nombre == requested),None)
        if lane is None:
            raise ValueError("Motor no aplicable al repositorio")
        env = dict(os.environ,GRYPE_DB_CACHE_DIR="/opt/omega-offline/grype",
                   OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="/opt/omega-offline/osv")
        context = ejecucion.crear_entorno(None,env,out,False)
        def execute(task):
            if engine == "bearer":
                task = replace(task, argv=(*task.argv, "--disable-default-rules", "--external-rule-dir", "/opt/omega-bearer-rules"))
            result = ejecucion.ejecutar_carril(task,context)
            if result.estado != "ok" or not task.salida.is_file():
                if os.getenv("OMEGA_FIXTURE_DIAGNOSTICS") == "1":
                    log = out / (task.nombre + ".log")
                    if log.is_file():
                        print(log.read_bytes()[-3500:].decode(errors="replace"), file=sys.stderr)
                raise RuntimeError("No se obtuvo evidencia completa de "+task.nombre)
            return json.loads(task.salida.read_bytes())
        raw = execute(lane)
        handlers = {"grype":normalizar.desde_grype,"osv":normalizar.desde_osv,
                    "zizmor":normalizar.desde_zizmor,"guarddog":normalizar.desde_guarddog,
                    "bearer":normalizar.desde_bearer}
        results = []
        if engine in handlers:
            results = handlers[engine](raw,str(repo))
        elif engine == "checkov":
            results = normalizar.desde_sarif(raw,str(repo),"checkov","iac")
        findings = [dict(rule=h.regla,message=h.titulo,severity=h.severidad,path=h.archivo,line=h.linea,
                         package=h.paquete,installed=h.version,fixed=h.version_corregida,cve=h.cve) for h in results]
        artifact = {"engine":engine,"schema":1,"findings":findings}
        if engine == "bearer":
            artifact["dataflow"] = execute(carriles.carril_bearer_dataflow(ctx))
        if engine == "presidio":
            artifact["truncated"] = bool(raw["truncado"])
            for item in raw["resultados"]:
                findings.append(dict(rule="presidio/"+item["entidad"],message="Posible "+item["entidad"],
                                     severity="media",path=item["archivo"],line=item["linea"]))
        if engine == "scorecard":
            artifact["scorecard"] = raw
            for check in raw["checks"]:
                if 0 <= check["score"] < 10:
                    findings.append(dict(rule=check["name"],message=check["reason"],severity="info",path="",line=0))
        (Path("/salida")/(engine+".json")).write_text(json.dumps(artifact,ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1])
