"""Retiro único de las ramas de OMEGA revisadas en diciembre de 2026."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
PLAN = ".github/omega-consolidacion/ramas.tsv"
HUELLA = "72acb9e4b6f70fcd535cca9a132a0d493e34375dc0bd5950d16e85bea5538fb6"
REPO = "anicolas1985/omega"
RAMA_PR = "codex/consolidar-ramas-omega"


def git(*args):
    return subprocess.check_output(["git", *args], text=True, cwd=ROOT).strip()


def leer():
    contenido = (ROOT / PLAN).read_bytes()
    if hashlib.sha256(contenido).hexdigest() != HUELLA:
        raise ValueError("El inventario no coincide con el revisado")
    return [tuple(linea.split("\t")) for linea in contenido.decode().splitlines()]


def aplicar(plan, abiertas):
    refs = {ref: sha for sha, ref in (linea.split() for linea in git(
        "ls-remote", "--refs", "origin").splitlines())}
    leases, cambios = [], []
    for accion, nombre, sha in plan:
        rama = "refs/heads/" + nombre
        if nombre == "main" or nombre in abiertas or refs.get(rama) != sha:
            raise ValueError(f"Rama protegida, usada en otra PR, ausente o modificada: {nombre}")
        if not re.fullmatch("[a-f0-9]{40}", sha):
            raise ValueError("SHA inválido")
        if accion == "etiquetar":
            tag = "refs/tags/" + nombre
            if tag in refs:
                raise ValueError("Ya existe " + tag)
            leases.append("--force-with-lease=" + tag + ":")
            cambios.append(sha + ":" + tag)
        elif accion != "retirar":
            raise ValueError("Acción desconocida")
        leases.append("--force-with-lease=" + rama + ":" + sha)
        cambios.append(":" + rama)
    # Un único push. Un cambio concurrente o una regla que impida borrar cancela el lote entero.
    git("push", "--atomic", *leases, "origin", *cambios)


def api(ruta):
    paginas = subprocess.check_output(["gh", "api", "--paginate", "--slurp",
                                       f"repos/{REPO}/{ruta}"], text=True, cwd=ROOT)
    return [pr for pagina in json.loads(paginas) for pr in pagina]


def main():
    if (os.environ.get("GITHUB_EVENT_NAME") != "push" or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GITHUB_REPOSITORY", "").lower() != REPO):
        raise SystemExit("Se requiere la integración en main de OMEGA")
    sha = os.environ["GITHUB_SHA"]
    antes = os.environ["ANTES"]
    if not re.fullmatch("[a-f0-9]{40}", antes) or git("rev-parse", "HEAD") != sha:
        raise SystemExit("Revisión inesperada")
    if git("log", "-1", "--format=%H", antes, "--", PLAN):
        raise SystemExit("El plan ya existía antes de este push")
    candidatas = [pr for pr in api(f"commits/{sha}/pulls")
                  if pr.get("merged_at") and pr["merge_commit_sha"] == sha
                  and pr["base"]["ref"] == "main" and pr["head"]["ref"] == RAMA_PR
                  and (pr["head"].get("repo") or {}).get("full_name", "").lower() == REPO]
    if len(candidatas) != 1:
        raise SystemExit("No se pudo verificar la PR de consolidación fusionada")
    plan = leer()
    # GitHub puede haber retirado la rama de la propia PR al fusionarla.
    if git("ls-remote", "--heads", "origin", "refs/heads/" + RAMA_PR):
        plan.append(("retirar", RAMA_PR, candidatas[0]["head"]["sha"]))
    abiertas = set()
    for pr in api("pulls?state=open&per_page=100"):
        abiertas.add(pr["base"]["ref"])
        if (pr["head"].get("repo") or {}).get("full_name", "").lower() == REPO:
            abiertas.add(pr["head"]["ref"])
    aplicar(plan, abiertas)
    etiquetas = sum(accion == "etiquetar" for accion, _, _ in plan)
    print(f"Se retiraron {len(plan)} ramas y se conservaron {etiquetas} etiquetas históricas.")


if __name__ == "__main__":
    main()
