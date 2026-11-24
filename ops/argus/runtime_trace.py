"""Contrasta un contrato exportado por OMEGA con un contenedor observado en Kubernetes."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from collect_host import NoRedirect
import urllib.request
from urllib.parse import urlsplit
import ssl


def run(cmd):
    return json.loads(subprocess.check_output(cmd,timeout=50))


def reconcile(cfg, contract):
    ns = cfg["namespace"]
    pod = run(["kubectl","--context",cfg["context"],"-n",ns,"get","pod",cfg["pod"],"-o","json"])
    if pod["metadata"]["namespace"]!=ns:
        raise ValueError("Namespace inesperado")
    status = next((c for c in pod["status"].get("containerStatuses",[]) if c["name"]==cfg["container"]),{})
    image = status.get("imageID","").removeprefix("docker-pullable://")
    digest=repo=revision=None
    if "running" in status.get("state",{}) and re.fullmatch(r"[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}",image):
        digest=image.rsplit("@",1)[1]
        # Sólo consultar el registro configurado; la evidencia sin labels conserva estado indeterminado.
        if image.rsplit("@",1)[0]==cfg["image_repository"]:
            meta=run(["skopeo","inspect","--config","docker://"+image])
            labels=(meta.get("config") or {}).get("Labels") or {}
            repo=labels.get("org.opencontainers.image.source")
            revision=labels.get("org.opencontainers.image.revision")
    actual=dict(environment=cfg["environment"],namespace=ns,workload=pod["metadata"]["name"],
                container=cfg["container"],pod_uid=pod["metadata"]["uid"],image_digest=digest,
                repository=repo,revision=revision)
    url=urlsplit(cfg["argus_url"])
    if url.scheme!="https" and not(url.scheme=="http" and url.hostname in ("127.0.0.1","localhost","::1")):
        raise ValueError("ARGUS requiere HTTPS o túnel local")
    key=Path(cfg["token_file"])
    if key.stat().st_mode & 0o077:
        raise ValueError("El archivo de token debe tener permisos 0600")
    req=urllib.request.Request(cfg["argus_url"].rstrip("/")+"/api/v1/runtime-traces",
        data=json.dumps({"contract":contract,"runtime":actual,"execution":cfg["execution"]}).encode(),
        headers={"Authorization":"Bearer "+key.read_text().strip(),"Content-Type":"application/json"})
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cfg.get("ca_file"))))
    with opener.open(req,timeout=20) as resp:
        return json.load(resp)

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config",type=Path)
    parser.add_argument("contract",type=Path)
    args=parser.parse_args()
    result=reconcile(json.loads(args.config.read_text()),json.loads(args.contract.read_text()))
    print(result["status"],result["sha256"])
