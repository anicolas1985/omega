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
        from ..control_commands import settings, descriptor
        configured = settings(con)
    chosen=set(json.loads(row[0])) if row else set(INFO)
    return [{"id":k,"label":engines.CHECKS[k][0],"motor":engines.CHECKS[k][1],"group":group,"description":description,"default":k in chosen, **descriptor(k, configured.get(k,""))}
            for k,(group,description) in INFO.items() if engines.CHECKS[k][1] in engines.enabled_names()]


# Plantillas internas de las imágenes históricas. El lanzador resuelve los marcadores por fuente.
INNER = {
    "grype": ["grype dir:/repo -o json --file {temporal}/grype.json -q"],
    "osv": ["osv-scanner scan source -r --offline --format json /repo"],
    "zizmor": ["zizmor --offline --format sarif --no-progress /repo"],
    "checkov": ["checkov -d /repo -o sarif --output-file-path {temporal}/checkov --soft-fail --quiet --compact --skip-download --framework {marcos}"],
    "guarddog": ["guarddog {ecosistema} scan /repo --output-format json"],
    "presidio": ["presidio-pii /repo --output {temporal}/presidio-pii.json"],
    "scorecard": ["scorecard --local /repo --checks Binary-Artifacts,Dangerous-Workflow,Dependency-Update-Tool,License,Packaging,Pinned-Dependencies,SAST,Security-Policy,Token-Permissions --format json --show-details"],
    "bearer": ["bearer scan /repo " + mode + "--format json --output {temporal}/" + output +
               ".json --quiet --disable-version-check --exit-code 0 --skip-path node_modules,vendor --disable-default-rules --external-rule-dir /opt/omega-bearer-rules"
               for mode, output in (("", "bearer"), ("--report dataflow ", "bearer-dataflow"))],
}


def recipes():
    from itertools import combinations
    from ..control_commands import settings, configured_command
    import shlex
    with data.connect() as con:
        configured = settings(con)
    from ..kube import job_spec, execution_details
    result = {}
    for motor, image in engines.enabled_images().items():
        ids = [key for key, (_, name) in engines.CHECKS.items() if name == motor]
        variants = {}
        for size in range(1, len(ids) + 1):
            for selection in combinations(ids, size):
                job = job_spec("ev-preview", motor, "scan", image, "", selection)
                detail = execution_details(job)
                override = configured_command(motor, selection, configured)
                variants[",".join(sorted(selection))] = shlex.join(override) if override else detail["command"]
        result[motor] = {"checks": ids, "variants": variants, "details": detail,
                         "output": engines.CONTRACTS[motor]["output"],
                         "inner": INNER.get(motor, [])}
    return result
