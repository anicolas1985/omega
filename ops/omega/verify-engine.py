"""Ejecuta el contrato registrado contra la fixture del repositorio en un contenedor offline."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from omega import data, engines


def offline_mount(name, current=Path("/var/lib/omega/bases/current")):
    # trivy-image no trae base: como en el clúster (kube.py), usa la de Trivy montada en su cache.
    base, destino = {"grype": ("grype", "/opt/omega-offline/grype"), "osv": ("osv", "/opt/omega-offline/osv"),
                     "trivy-image": ("trivy", engines.TRIVY_DB_DIR)}.get(name, (None, None))
    if not base or not (current.exists() or current.is_symlink()):
        return []
    source = (current / base).resolve(strict=True)
    return ["--mount", f"type=bind,src={source},dst={destino},readonly"]


# Imagen mínima fijada por digest: trivy-image analiza su «docker save» (la fuente trae omega-imagen.tar).
IMAGEN_PRUEBA = "docker.io/library/busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"


def fuente(name, root):
    if name != "trivy-image":
        return Path("prueba/repo-demo").resolve(strict=True)
    repo = root / "repo"
    repo.mkdir()
    subprocess.run(["docker", "pull", "--quiet", IMAGEN_PRUEBA], check=True, timeout=300)
    subprocess.run(["docker", "save", "--output", str(repo / "omega-imagen.tar"), IMAGEN_PRUEBA], check=True, timeout=300)
    (repo / "omega-imagen.tar").chmod(0o644)
    repo.chmod(0o755)
    return repo


def verify(name):
    contract = engines.release_manifest()["engines"][name]
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        out = root / "out"
        out.mkdir()
        out.chmod(0o777)
        source = fuente(name, root)
        executable, *args = contract["command"]
        subprocess.run(["docker", "run", "--rm", "--network=none", "--user=10001:10001",
                        "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                        "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777,size=512m",
                        "-e", "HOME=/tmp", "-e", "TMPDIR=/tmp", "-e", "SEMGREP_SEND_METRICS=off",
                        "-v", f"{source}:/repo:ro", "-v", f"{out}:/salida",
                        *offline_mount(name), "--entrypoint", executable, contract["image"], *args], check=True, timeout=900)
        artifact = out / contract["output"]
        if artifact.is_symlink() or not artifact.is_file() or artifact.stat().st_size > data.MAX_RESULT:
            raise ValueError("Artefacto inválido de " + name)
        data.ROOT = root / "data"
        data.initialize()
        raw = artifact.read_bytes()
        digest = data.store_result("fixture", name, raw)
        result = json.loads(raw)
        if name == "bearer" and "dataflow" not in result:
            raise ValueError("Falta evidencia de flujo de datos")
        if name == "presidio" and not isinstance(result.get("truncated"), bool):
            raise ValueError("Falta el indicador de truncamiento")
        if name == "trivy-image" and (result.get("ArtifactType") != "container_image" or not isinstance(result.get("SchemaVersion"), int)):
            raise ValueError("trivy-image no analizó la imagen exportada")
        if name == "scorecard" and not isinstance(result.get("scorecard", {}).get("checks"), list):
            raise ValueError("Falta la evidencia de prácticas")

        if summary := os.getenv("GITHUB_STEP_SUMMARY"):
            with open(summary, "a", encoding="utf-8") as stream:
                print(f"**{name}** · {', '.join(contract['capabilities'])}\n", file=stream)
                print(f"Imagen `{contract['image']}`\n", file=stream)
                print(f"Artefacto `{contract['output']}` · SHA-256 `{digest}`", file=stream)


if __name__ == "__main__":
    if sys.argv[1:] == ["--matrix"]:
        # trivy y trivy-fs tienen fixtures con aserciones específicas en omega-v2-cleanbreak.
        print(json.dumps([m for m in engines.release_manifest()["engines"] if m not in {"trivy", "trivy-fs"}]))
    else:
        verify(sys.argv[1])
