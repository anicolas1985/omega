"""Perfiles locales de instalación. Guardar un perfil no activa un servicio externo."""
import json
import re
from urllib.parse import urlsplit
import integrations

HOST = ("host", "Hostname", "host")
COLLECTOR = [("argus_url", "URL de ARGUS", "url"), ("token_file", "Ruta del archivo de credencial", "path"),
             ("ca_file", "Ruta de CA de confianza (opcional)", "path")]
FIELDS = {
    "openscap": [HOST, ("profile","Perfil XCCDF","id"), ("datastream","Ruta del datastream SCAP","path"),
                 ("timeout","Tiempo límite en segundos","seconds"), *COLLECTOR],
    "tls": [HOST, ("port","Puerto TLS","port"), *COLLECTOR],
    "podman": [HOST, *COLLECTOR],
    "akamai": [HOST, ("profile","ID de configuración AppSec","number"), ("edgerc","Ruta del archivo .edgerc","path"),
               ("section","Sección EdgeGrid","id"), *COLLECTOR],
    "acme": [HOST, ("acme_directory","URL del directorio ACME","url"), ("adcs_host","Servidor AD CS","host"),
             ("template","Plantilla AD CS","id"), ("allowed_domain","Dominio permitido","host"),
             ("contact","Email de contacto ACME","email"), ("webroot","Ruta webroot del desafío","path"),
             ("state_dir","Directorio de estado de Certbot","path"), ("ca_file","Ruta del certificado de CA","path")],
    "entra": [("ARGUS_ENTRA_TENANT","Tenant ID","guid"), ("ARGUS_ENTRA_SPA_ID","ID de la aplicación SPA","guid"),
              ("ARGUS_ENTRA_API_ID","ID de la API","guid"), ("ARGUS_ENTRA_REDIRECT","URL de retorno HTTPS","url")],
    "docker-bench": [HOST, ("baseline","Versión de la referencia CIS","id"), ("report_dir","Directorio de informes","path")],
}


def save(con, obj):
    if not isinstance(obj, dict):
        raise ValueError("Perfil inválido")
    kind, name, values = obj.get("kind"), obj.get("name"), obj.get("values")
    if not isinstance(kind,str) or kind not in FIELDS or not isinstance(name,str) or not re.fullmatch(r"[\w .-]{1,80}",name) or not name.strip():
        raise ValueError("Ingresá herramienta y nombre del perfil")
    allowed = {key: typ for key, _, typ in FIELDS[kind]}
    if not isinstance(values,dict) or values.keys()-allowed.keys():
        raise ValueError("Campos de perfil inválidos")
    clean = {}
    for key, value in values.items():
        if value == "":
            continue
        if not isinstance(value,str) or not value.isprintable() or len(value)>400:
            raise ValueError("Valor inválido en "+key)
        typ = allowed[key]
        if typ == "url":
            u = urlsplit(value)
            valid = bool(u.hostname and (u.scheme=="https" or (key=="argus_url" and u.scheme=="http" and u.hostname in ("localhost","127.0.0.1","::1"))) and not (u.username or u.password or u.query or u.fragment))
        elif typ in ("port","seconds","number"):
            valid = re.fullmatch(r"[1-9][0-9]{0,17}",value) and int(value) <= {"port":65535,"seconds":86400,"number":10**18-1}[typ]
        elif typ=="host":
            valid = integrations.HOST.fullmatch(value)
        elif typ=="path":
            valid = value.startswith("/") and ".." not in value.split("/")
        elif typ=="guid":
            valid = re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",value)
        elif typ=="email":
            valid = re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",value)
        else:
            valid = integrations.PROFILE.fullmatch(value)
        if not valid:
            raise ValueError("Revisá el campo "+key)
        clean[key] = value
    name = name.strip()
    row = con.execute("SELECT revision FROM setup_profiles WHERE kind=? AND name=?", (kind,name)).fetchone()
    revision = row[0] if row else 0
    if obj.get("revision") != revision:
        raise ValueError("El perfil cambió. Actualizá antes de guardar.")
    con.execute("""INSERT INTO setup_profiles VALUES(?,?,?,?) ON CONFLICT(kind,name)
        DO UPDATE SET params=excluded.params, revision=excluded.revision""", (kind,name,json.dumps(clean),revision+1))
    return {"kind":kind,"name":name,"values":clean,"revision":revision+1}
