"""Entrada aislada del worker PoC OMEGA v2 (no activar desde la UI v1)."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import uuid
from dataclasses import asdict
from pathlib import Path

from .planificador_v2 import Evento, Plan, Tarea, ejecutar_plan
from .runner_k8s_v2 import KubeAPI, RunnerKubernetes, leer_manifest, utc, valido

DEMO = Path("/opt/omega-v2/fixture")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Worker aislado para pruebas de OMEGA v2")
    p.add_argument("--repo", default="demo")
    p.add_argument("--evaluacion", default=None)
    p.add_argument("--datos", type=Path, default=Path("/datos"))
    p.add_argument("--release", type=Path, default=Path("/opt/omega-v2/release.json"))
    p.add_argument("--paralelo", type=int, default=2)
    p.add_argument("--preparar-demo", action="store_true")
    args = p.parse_args(argv)
    os.umask(0o077)
    try:
        repo = valido(args.repo)
        evaluacion = valido(args.evaluacion or ("poc-" + uuid.uuid4().hex[:16]))
        if args.paralelo not in (1, 2):
            raise ValueError("la PoC limita el paralelismo a 1 o 2")
        datos = args.datos.resolve(strict=True)
        if not datos.is_dir() or datos.is_symlink():
            raise ValueError("directorio de datos inválido")
        if args.preparar_demo:
            if repo != "demo" or not DEMO.is_dir():
                raise ValueError("solo se permite instalar el fixture demo")
            target = datos / "repos" / repo
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(DEMO, target, symlinks=False)
        ruta_repo = datos / "repos" / repo
        if not ruta_repo.is_dir() or ruta_repo.is_symlink():
            raise ValueError("repositorio no encontrado en el PVC")
        evaluaciones = datos / "evaluaciones"
        evaluaciones.mkdir(parents=True, exist_ok=True)
        dest = evaluaciones / evaluacion
        dest.mkdir(mode=0o700, exist_ok=False)
        # El archivo de cancelación lo creará exclusivamente el controlador
        # autorizado; la UX de solo lectura no puede modificar el PVC.
        def cancelado() -> bool:
            return (dest / "cancelacion.solicitada").is_file()

        imagenes = leer_manifest(args.release)
        runner = RunnerKubernetes(KubeAPI(), datos, imagenes)
        tareas = [
            Tarea("cdxgen", "cdxgen", produce=("sbom",), prioridad=100),
            Tarea("semgrep", "semgrep", produce=("semgrep-sarif",), prioridad=70),
            Tarea("trivy-sca", "trivy", consume=("sbom",),
                  produce=("trivy-sca-json",), bases=("trivy-db",), prioridad=20),
        ]
        bases = frozenset({"trivy-db"}) if (datos / "bases" / "trivy" / "db").is_dir() else frozenset()
        plan = Plan(tareas)

        with (dest / "eventos.jsonl").open("a", encoding="utf-8") as archivo:
            def evento(e: Evento) -> None:
                archivo.write(json.dumps(asdict(e), sort_keys=True) + "\n")
                archivo.flush()

            resultado = ejecutar_plan(
                plan, lambda tarea, insumos: runner.ejecutar(
                    tarea, insumos, evaluacion=evaluacion, repo=repo, cancelado=cancelado),
                paralelo=args.paralelo, bases_disponibles=bases, evento=evento,
                cancelado=cancelado,
            )

        resumen = {
            "evaluacion": evaluacion, "repositorio": repo, "instante_utc": utc(),
            "release": imagenes, "modo": "POC_NO_EQUIVALENTE_A_V1",
            "cobertura": "PARCIAL: solo cdxgen, Semgrep offline mínimo y Trivy SCA",
            "estados": {k: asdict(v) for k, v in resultado.items()},
        }
        temporal = dest / "resumen.json.tmp"
        temporal.write_text(json.dumps(resumen, indent=2, sort_keys=True), encoding="utf-8")
        temporal.replace(dest / "resumen.json")
        print(json.dumps({"evaluacion": evaluacion, "estados": {k: v.estado for k, v in resultado.items()}}))
        return 0 if all(v.estado == "succeeded" for v in resultado.values()) else 3
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError):
        # Nunca imprimir rutas internas, tokens ni trazas del entorno.
        print("OMEGA v2 PoC: preflight o ejecución fallida. Revisar permisos, almacenamiento y release.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
