"""Ejecuta el ciclo ACME de un nombre previamente configurado en el host titular."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
from urllib.parse import urlsplit


def command(cfg, action):
    host=cfg["host"]
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]+",host):
        raise ValueError("Nombre DNS inválido")
    root=Path(cfg["state_dir"])
    endpoint=urlsplit(cfg["acme_directory"])
    if not root.is_absolute() or endpoint.scheme!="https" or not endpoint.hostname or endpoint.username or endpoint.password:
        raise ValueError("Directorio ACME HTTPS y ruta de estado absoluta requeridos")
    pem=root/"config"/"live"/host/"cert.pem"
    argv=["certbot",{"issue":"certonly","renew":"renew","revoke":"revoke"}[action],
          "--non-interactive","--server",cfg["acme_directory"],"--config-dir",str(root/"config"),
          "--work-dir",str(root/"work"),"--logs-dir",str(root/"logs")]
    if action=="issue":
        webroot=Path(cfg["webroot"]).resolve(strict=True)
        if not webroot.is_dir():
            raise ValueError("Webroot de desafío inválido")
        argv += ["--agree-tos","--email",cfg["contact"],"--webroot","-w",str(webroot),
                 "--cert-name",host,"-d",host,"--keep-until-expiring"]
    elif action=="renew":
        if not pem.is_file():
            raise ValueError("No hay certificado administrado para renovar")
        argv += ["--cert-name",host]
    else:
        current=hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.read_text())).hexdigest()
        if current != cfg.get("revoke_sha256"):
            raise ValueError("La huella no coincide con el certificado a revocar")
        argv += ["--cert-path",str(pem),"--no-delete-after-revoke"]
    return argv,pem


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config",type=Path)
    parser.add_argument("action",choices=("issue","renew","revoke"))
    args=parser.parse_args()
    cfg=json.loads(args.config.read_text())
    argv,pem=command(cfg,args.action)
    env=os.environ.copy()
    if cfg.get("ca_file"):
        env["REQUESTS_CA_BUNDLE"]=str(Path(cfg["ca_file"]).resolve(strict=True))
    subprocess.run(argv,check=True,timeout=600,env=env)
    print(json.dumps({"host":cfg["host"],"operation":args.action,
        "sha256":hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.read_text())).hexdigest()}))
