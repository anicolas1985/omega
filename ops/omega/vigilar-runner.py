"""Falla si algún job para el runner propio `omega` lleva más de N minutos en cola (runner caído o colgado).

Uso: GH_TOKEN=... python3 ops/omega/vigilar-runner.py <owner/repo> [minutos]   (por defecto 30)
"""
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone

ETIQUETA = "omega"


def gh(ruta):
    return json.loads(subprocess.run(["gh", "api", ruta], check=True, capture_output=True, text=True).stdout)


def trabados(repo, minutos, consultar=gh, ahora=None):
    """(workflow, job, minutos en cola) de los jobs del runner propio en cola hace más de `minutos`."""
    ahora = ahora or datetime.now(timezone.utc)
    limite = ahora - timedelta(minutes=minutos)
    salida = []
    for corrida in consultar(f"repos/{repo}/actions/runs?status=queued&per_page=100")["workflow_runs"]:
        jobs = consultar(f"repos/{repo}/actions/runs/{corrida['id']}/attempts/{corrida['run_attempt']}/jobs?per_page=100")
        for job in jobs["jobs"]:
            creado = datetime.fromisoformat(job["created_at"].replace("Z", "+00:00"))
            if job["status"] == "queued" and ETIQUETA in job["labels"] and creado < limite:
                salida.append((corrida["name"], job["name"], int((ahora - creado).total_seconds() // 60)))
    return salida


def main(argv):
    repo, minutos = argv[0], int(argv[1]) if len(argv) > 1 else 30
    encontrados = trabados(repo, minutos)
    for workflow, job, espera in encontrados:
        print(f"::error::{workflow} / {job}: {espera} min en cola esperando el runner propio `{ETIQUETA}`. "
              "Ver docs/RUNNER_OMEGA.md")
    if not encontrados:
        print(f"Sin jobs del runner `{ETIQUETA}` en cola hace más de {minutos} min.")
    return 1 if encontrados else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
