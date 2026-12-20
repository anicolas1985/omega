"""Construye, prueba offline, publica y registra los motores seleccionados por digest."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import sys
import fcntl

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from omega import config
from omega.extended import CATALOG, LOCK


def publish(name,base,snapshots,fixture):
    source=ROOT/"motores/adicionales"
    prefix=config.REGISTRY+"/omega-v2-"+name
    with tempfile.TemporaryDirectory() as tmp:
        ctx=Path(tmp)/"build"
        ctx.mkdir()
        for file in ("run.py","bearer_rules.py","nuget.py","nuget_populares.txt","openapi.py","dotnet.py"):
            shutil.copy(source/file,ctx/file)
        # Un motor con Dockerfile propio (Dockerfile.<motor>) lo usa; el resto, el común.
        propio=source/("Dockerfile."+name)
        shutil.copy(propio if propio.is_file() else source/"Dockerfile",ctx/"Dockerfile")
        assets=snapshots/name
        if name in ("osv","grype","gitleaks","trufflehog","spectral") and not assets.is_dir():
            raise ValueError("Falta snapshot offline para "+name)
        mounts = []
        if name in ("osv", "grype"):
            mounts = ["--mount", f"type=bind,src={assets.resolve(strict=True)},dst=/opt/omega-offline/{name},readonly"]
            (ctx/"snapshot").mkdir()
        elif assets.is_dir():
            shutil.copytree(assets,ctx/"snapshot"/name)
        else:
            (ctx/"snapshot").mkdir()
        output=Path(tmp)/"output"
        output.mkdir(mode=0o777)
        output.chmod(0o777)
        tag=prefix+":candidate-"+os.urandom(6).hex()
        subprocess.run(["docker","build","--build-arg","TOOLS_IMAGE="+base,"--build-arg","ENGINE="+name,
                        "-t",tag,str(ctx)],check=True)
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
        if name in ("dotnet","spectral") and not artifact["findings"]:
            raise ValueError("El smoke de "+name+" no reportó hallazgos sobre su fixture")
        subprocess.run(["docker","push",tag],check=True)
        refs=json.loads(subprocess.check_output(["docker","image","inspect","--format","{{json .RepoDigests}}",tag]))
        ref=next(x for x in refs if re.fullmatch(re.escape(prefix)+r"@sha256:[a-f0-9]{64}",x))
        # El lock guarda el placeholder; config.registro_imagen lo relocaliza al registro vigente.
        return config.DEFAULT_REGISTRY+ref[len(config.REGISTRY):]


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base",required=True)
    parser.add_argument("--snapshots",type=Path,required=True)
    parser.add_argument("--fixture",type=Path,required=True)
    parser.add_argument("engines",choices=list(CATALOG),nargs="+")
    args=parser.parse_args()
    if not re.fullmatch(re.escape(config.REGISTRY)+r"/omega@sha256:[a-f0-9]{64}",args.base):
        parser.error("Base histórica OMEGA fijada por digest requerida")
    updates={name:publish(name,args.base,args.snapshots,args.fixture.resolve(strict=True)) for name in args.engines}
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
