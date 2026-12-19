"""Ejecuta el contrato registrado contra la fixture del repositorio en un contenedor offline."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from omega import data, engines


def offline_mount(name, current=Path("/var/lib/omega/bases/current")):
    if name not in ("grype", "osv") or not (current.exists() or current.is_symlink()):
        return []
    source = (current / name).resolve(strict=True)
    return ["--mount", f"type=bind,src={source},dst=/opt/omega-offline/{name},readonly"]


def verify(name):
    contract = engines.release_manifest()["engines"][name]
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        out = root / "out"
        out.mkdir()
        out.chmod(0o777)
        source = Path("prueba/repo-demo").resolve(strict=True)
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
        if name == "scorecard" and not isinstance(result.get("scorecard", {}).get("checks"), list):
            raise ValueError("Falta la evidencia de prácticas")

        if summary := os.getenv("GITHUB_STEP_SUMMARY"):
            with open(summary, "a", encoding="utf-8") as stream:
                print(f"**{name}** · {', '.join(contract['capabilities'])}\n", file=stream)
                print(f"Imagen `{contract['image']}`\n", file=stream)
                print(f"Artefacto `{contract['output']}` · SHA-256 `{digest}`", file=stream)


if __name__ == "__main__":
    if sys.argv[1:] == ["--matrix"]:
        # Los dos modos de Trivy tienen fixtures con aserciones específicas en omega-v2-cleanbreak.
        # shortcut: trivy-image no tiene fixture (pide un docker save); sumarlo cuando haya una imagen chica de prueba.
        print(json.dumps([m for m in engines.release_manifest()["engines"] if m not in {"trivy", "trivy-fs", "trivy-image"}]))
    else:
        verify(sys.argv[1])
