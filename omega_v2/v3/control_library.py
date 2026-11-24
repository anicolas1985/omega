"""Capacidades ejecutables y selección inicial para nuevos escaneos."""
import json
from .. import data, engines
INFO = {
    "sbom":("Dependencias","Inventaría componentes y versiones en CycloneDX."),
    "sca":("Dependencias","Compara el SBOM con la base offline de vulnerabilidades de Trivy. Incluye la generación de SBOM."),
    "cbom":("Criptografía","Busca activos criptográficos que cdxgen puede reconocer en la tecnología analizada."),
    "sast":("Código y datos","Aplica reglas locales de código para JavaScript, TypeScript y Python."),
    "data-rules":("Código y datos","Ocho reglas de v1.5.6 para PAN, CBU, registros sensibles, tokens, HTTP, debug y CORS."),
    "secrets":("Secretos e infraestructura","Busca credenciales y otros secretos en archivos."),
    "iac":("Secretos e infraestructura","Revisa configuraciones de infraestructura compatibles con Trivy."),
}
INFO.update({name:(cap,label) for name,(label,cap) in engines.extended.CATALOG.items()})

def controls(defaults=None):
    with data.connect() as con:
        con.execute("CREATE TABLE IF NOT EXISTS v3_check_defaults (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        if defaults is not None:
            if not isinstance(defaults,list) or any(not isinstance(k,str) or k not in INFO for k in defaults):
                raise ValueError("Selección de controles inválida")
            con.execute("INSERT OR REPLACE INTO v3_check_defaults VALUES(1,?)",(json.dumps(sorted(set(defaults))),))
        row=con.execute("SELECT value FROM v3_check_defaults WHERE id=1").fetchone()
    chosen=set(json.loads(row[0])) if row else set(INFO)
    return [{"id":k,"label":engines.CHECKS[k][0],"motor":engines.CHECKS[k][1],"group":group,"description":description,"default":k in chosen}
            for k,(group,description) in INFO.items() if engines.CHECKS[k][1] in engines.enabled_names()]
