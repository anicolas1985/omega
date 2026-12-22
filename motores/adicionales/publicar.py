"""Construye, prueba offline, publica y registra los motores seleccionados por digest."""
import argparse
import json
import os
from pathlib import Path
import re
import random
import string
import shutil
import subprocess
import tempfile
import sys
import fcntl
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from omega import config
from omega.extended import CATALOG, LOCK


OFFICIAL = {
    "grype": "docker.io/anchore/grype@sha256:6a36234da13f9faa327306ac0b3dab3405cfa2b4eb20c8f904125a8707863913",
    "osv": "ghcr.io/google/osv-scanner@sha256:4f3b7e2c64b9d38a5febc5a7e4a3dfef1d1362f726dea7a2ef4762b46469fcd0",
    "zizmor": "ghcr.io/zizmorcore/zizmor@sha256:3014cc8f68f663935f69b3c3e0e41f5ce102b268d97db13db0f62208747f860d",
    "checkov": "ghcr.io/bridgecrewio/checkov@sha256:bfe9d70bb7f044aba49bd99675813445f106dee6072da583f51008cb667f3a63",
    "gitleaks": "ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
    "trufflehog": "ghcr.io/trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452",
}


SECRET_ENGINES = {"gitleaks", "trufflehog"}
SCANNER_BINARIES = {"grype": "/grype", "osv": "/osv-scanner", "zizmor": "/usr/bin/zizmor"}


def empujar(tag,intentos=3,espera=5):
    """GHCR puede responder `unknown blob` cuando la matriz sube capas en paralelo: reintentar el mismo tag."""
    for intento in range(1,intentos+1):
        try:
            return subprocess.run(["docker","push",tag],check=True)
        except subprocess.CalledProcessError:
            if intento==intentos:
                raise
            time.sleep(espera*intento)


def publish(name,base,snapshots,fixture,verify_only=False):
    source=ROOT/"motores/adicionales"
    prefix=config.REGISTRY+"/omega-v2-"+name
    with tempfile.TemporaryDirectory() as tmp:
        ctx=Path(tmp)/"build"
        ctx.mkdir()
        for file in ("run.py","bearer_rules.py","nuget.py","nuget_populares.txt","openapi.py","dotnet.py"):
            shutil.copy(source/file,ctx/file)
        # Un motor con Dockerfile propio (Dockerfile.<motor>) lo usa; el resto, el común.
        propio=source/("Dockerfile."+name)
        if name in SECRET_ENGINES:
            propio = source/"Dockerfile.secretos"
        elif name in SCANNER_BINARIES:
            propio = source/"Dockerfile.scanner"
        shutil.copy(propio if propio.is_file() else source/"Dockerfile",ctx/"Dockerfile")
        assets=snapshots/name
        if name in ("osv","grype","spectral") and not assets.is_dir():
            raise ValueError("Falta snapshot offline para "+name)
        mounts = []
        if name in ("osv", "grype"):
            mounts = ["--mount", f"type=bind,src={assets.resolve(strict=True)},dst=/opt/omega-offline/{name},readonly"]
            (ctx/"snapshot").mkdir()
        elif name in OFFICIAL:
            (ctx/"snapshot").mkdir()
        elif assets.is_dir():
            shutil.copytree(assets,ctx/"snapshot"/name)
        else:
            (ctx/"snapshot").mkdir()
        output=Path(tmp)/"output"
        output.mkdir(mode=0o777)
        output.chmod(0o777)
        tag=prefix+":candidate-"+os.urandom(6).hex()
        subprocess.run(["docker","build","--build-arg","TOOLS_IMAGE="+base,"--build-arg","SCANNER_IMAGE="+OFFICIAL.get(name,base),"--build-arg","ENGINE="+name,"--build-arg","SCANNER_BINARY="+SCANNER_BINARIES.get(name,""),
                        "-t",tag,str(ctx)],check=True)
        if name in ("gitleaks", "trufflehog"):
            # Datos sintéticos reproducibles, nunca credenciales reales ni validación contra proveedores.
            fixture = Path(tmp) / "secrets"
            fixture.mkdir()
            rng = random.Random(543)
            access = "AKIA" + "".join((rng.choice(string.ascii_uppercase + string.digits) for _ in range(16)))
            secret = "".join((rng.choice(string.ascii_letters + string.digits) for _ in range(40)))
            token = "ghp_" + "".join((rng.choice(string.ascii_letters + string.digits) for _ in range(36)))
            (fixture / "example.py").write_text(
                f'AWS_ACCESS_KEY_ID = "{access}"\nAWS_SECRET_ACCESS_KEY = "{secret}"\nGITHUB_TOKEN = "{token}"\n'
            )
        seguro=["--read-only","--user","10001:10001","--cap-drop","ALL","--security-opt","no-new-privileges",
                "--tmpfs","/tmp:rw,mode=1777","-e","OMEGA_FIXTURE_DIAGNOSTICS","-v",str(fixture)+":/repo:ro"]
        if name=="dotnet":
            # Etapa de dependencias con red (en el clúster, solo api.nuget.org); el scan después corre sin red.
            deps=Path(tmp)/"deps"
            deps.mkdir(mode=0o777)
            deps.chmod(0o777)
            subprocess.run(["docker","run","--rm",*seguro,"-v",str(deps)+":/deps",tag,name,"deps"],check=True)
            mounts=[*mounts,"-v",str(deps)+":/deps:ro"]
        subprocess.run(["docker","run","--rm","--network","none",*seguro,
                        *mounts,"-v",str(output)+":/salida",tag,name],check=True)
        if name=="dotnet":
            # Lo restaurado queda a nombre del usuario 10001 y en parte de solo lectura: se borra con ese usuario.
            subprocess.run(["docker","run","--rm","--user","10001:10001","-v",str(deps)+":/deps","--entrypoint","sh",
                            tag,"-c","find /deps -mindepth 1 -type d -exec chmod u+w {} + && rm -rf /deps/src /deps/nuget /deps/dotnet-raw.json"],check=True)
        artifact=json.loads((output/(name+".json")).read_bytes())
        if artifact.get("engine")!=name or not isinstance(artifact.get("findings"),list):
            raise ValueError("El smoke no produjo un artefacto válido")
        if name in SECRET_ENGINES:
            expected = {"gitleaks": {"gitleaks/aws-access-token", "gitleaks/github-pat"},
                        "trufflehog": {"trufflehog/AWS", "trufflehog/Github"}}[name]
            found = {f["rule"] for f in artifact["findings"] if f["path"] == "example.py"}
            if not expected <= found:
                raise ValueError("Detectores ausentes en " + name + ": " + str(expected - found))
        if name in ("dotnet","spectral") and not artifact["findings"]:
            raise ValueError("El smoke de "+name+" no reportó hallazgos sobre su fixture")
        if verify_only:
            return None
        empujar(tag)
        refs=json.loads(subprocess.check_output(["docker","image","inspect","--format","{{json .RepoDigests}}",tag]))
        ref=next(x for x in refs if re.fullmatch(re.escape(prefix)+r"@sha256:[a-f0-9]{64}",x))
        # El lock guarda el placeholder; config.registro_imagen lo relocaliza al registro vigente.
        return config.DEFAULT_REGISTRY+ref[len(config.REGISTRY):]


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base",default="")
    parser.add_argument("--verify-only",action="store_true")
    parser.add_argument("--snapshots",type=Path,required=True)
    parser.add_argument("--fixture",type=Path,required=True)
    parser.add_argument("engines",choices=list(CATALOG),nargs="+")
    args=parser.parse_args()
    if set(args.engines) - SECRET_ENGINES and not re.fullmatch(re.escape(config.REGISTRY)+r"/omega@sha256:[a-f0-9]{64}",args.base):
        parser.error("Base histórica OMEGA fijada por digest requerida")
    updates={name:publish(name,args.base,args.snapshots,args.fixture.resolve(strict=True),args.verify_only) for name in args.engines}
    if args.verify_only:
        sys.exit(0)
    # Bloqueo del directorio (Linux) para conservar actualizaciones paralelas del lock.
    directory=os.open(LOCK.parent,os.O_RDONLY)
    try:
        fcntl.flock(directory,fcntl.LOCK_EX)
        values=json.loads(LOCK.read_text())
        values.update(updates)
        with tempfile.NamedTemporaryFile(mode="w",dir=LOCK.parent,delete=False) as f:
            json.dump(values,f,sort_keys=True,indent=2);f.write("\n")
        os.chmod(f.name,0o644)
        os.replace(f.name,LOCK)
    finally:
        os.close(directory)
