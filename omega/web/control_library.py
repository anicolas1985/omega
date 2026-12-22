"""Capacidades ejecutables y selección inicial para nuevos escaneos."""
import json
from .. import data, engines
from ..errores import EntradaInvalida
INFO = {
    "sbom":("SBOM","Inventaría componentes y versiones en CycloneDX."),
    "sca":("SCA","Compara el SBOM con la base offline de vulnerabilidades de Trivy. Incluye la generación de SBOM."),
    "cbom":("CBOM","Busca activos criptográficos que cdxgen puede reconocer en la tecnología analizada."),
    "sast":("SAST","Aplica reglas locales de código para JavaScript, TypeScript, Python, Java, Spring y C# (ASP.NET Core)."),
    "data-rules":("Datos sensibles","Ocho reglas de v1.5.6 para PAN, CBU, registros sensibles, tokens, HTTP, debug y CORS."),
    "dataflow":("Flujo de datos","Reglas de taint de Semgrep para C#: siguen el dato de la solicitud HTTP hasta SQL, comandos, archivos, redirecciones, respuestas, peticiones salientes y logs. El análisis es intra-función: cobertura parcial, no cruza métodos ni archivos."),
    "licenses":("Licencias","Marca componentes del SBOM con licencias prohibidas por la política (OMEGA_LICENCIAS_PROHIBIDAS)."),
    "secrets":("Secretos","Busca credenciales y otros secretos en archivos."),
    "iac":("IaC","Revisa configuraciones de infraestructura compatibles con Trivy."),
    "image":("Imagen","Busca vulnerabilidades en los paquetes de la imagen de contenedor exportada con docker save (omega-imagen.tar)."),
    "dast":("Validación dinámica","Control experimental para hallazgos de reflexión de Semgrep. Requiere revisión y está deshabilitado en producción."),
}
INFO.update({name:(cap,label) for name,(label,cap) in engines.extended.CATALOG.items()})

from .deteccion import QUE_REVISA

INFO.pop("checkov")
for key, framework in engines.CHECKOV_CHECKS.items():
    INFO[key] = ("Secretos" if framework == "secrets" else "IaC", QUE_REVISA[framework])

TECHNOLOGIES = {
    "sbom": ["npm", "Maven", "Go", "Cargo", "Python"],
    "cbom": ["Código fuente", "Manifiestos"], "licenses": ["CycloneDX"],
    "sca": ["CycloneDX"], "grype": ["Paquetes", "Manifiestos"],
    "osv": ["Manifiestos", "Lockfiles"], "data-rules": ["Texto"],
    "secrets": ["Archivos"], "iac": ["Dockerfile", "Kubernetes", "Terraform"],
    "image": ["Imagen OCI/Docker"],
    "presidio": ["Texto"], "zizmor": ["GitHub Actions"], "scorecard": ["Git"],
    "gitleaks": ["Archivos"], "trufflehog": ["Archivos"], "spectral": ["OpenAPI 3.x", "Swagger 2.0"],
    "dotnet": [".csproj", ".fsproj", ".vbproj"],
    "dast": ["Aplicaciones web (Node, Python, Java, ASP.NET Core)"],
}

def technologies(check):
    if check in engines.CHECKOV_CHECKS:
        return [QUE_REVISA[engines.CHECKOV_CHECKS[check]]]
    if check in TECHNOLOGIES:
        return TECHNOLOGIES[check]
    return sorted(engines.extended.check_languages(check, engines.CHECKS[check][1]))

def applicability(check):
    if check in engines.CHECKOV_CHECKS:
        return QUE_REVISA[engines.CHECKOV_CHECKS[check]]
    motor = engines.CHECKS[check][1]
    if motor in engines.extended.LANGUAGES and check != "data-rules":
        return ", ".join(sorted(engines.extended.check_languages(check, motor)))
    if check == "checkov":
        return ", ".join(value for key, value in QUE_REVISA.items() if key != "secrets")
    return {
        "sbom":"Código reconocido o manifiestos como package.json, pom.xml, go.mod, Cargo.toml o requirements.txt",
        "cbom":"Repositorios con código reconocido o manifiestos. El inventario depende del analizador de cdxgen.",
        "licenses":"Licencias declaradas en el SBOM de cdxgen; sin red, los componentes sin licencia en sus manifiestos quedan sin evaluar",
        "sca":"SBOM CycloneDX generado por cdxgen desde código o manifiestos (npm, Maven, Go, Cargo, Python, entre otros)",
        "grype":"Se programa sobre el directorio del repo. Grype identifica los paquetes a partir de la evidencia presente.",
        "osv":"Se programa sobre el repo y busca manifiestos y archivos de bloqueo reconocidos por OSV-Scanner.",
        "data-rules":"Archivos de texto, reglas genéricas",
        "secrets":"Archivos del repositorio",
        "iac":"Archivos de configuración compatibles con Trivy, por ejemplo Dockerfile, Kubernetes y Terraform",
        "image":"Fuentes que traen omega-imagen.tar (docker save) en cualquier carpeta",
        "presidio":"Texto del repositorio",
        "zizmor":"Workflows de GitHub Actions",
        "scorecard":"Repositorio local y sus archivos de configuración",
        "gitleaks":"Archivos del repositorio, con credenciales redactadas en el resultado",
        "trufflehog":"Archivos del repositorio, sin verificación en servicios externos",
        "dotnet":"Proyectos .NET: restaura con salida solo a api.nuget.org y consulta los avisos de NuGet",
        "spectral":"Especificaciones OpenAPI o Swagger del repositorio; si no hay especificación, se omite",
        "dast":"Hallazgos de reflexión (XSS) de Semgrep en una aplicación con ruta HTTP identificable",
    }[check]


def controls(defaults=None, product=None):
    if product:
        from ..catalog import one
        item = one(product)
        if not item or item["kind"] != "product":
            raise EntradaInvalida("Producto inexistente")
    with data.connect() as con:
        con.execute("CREATE TABLE IF NOT EXISTS product_check_defaults (product TEXT PRIMARY KEY, value TEXT NOT NULL)")
        if defaults is not None:
            if not isinstance(defaults,list) or any(not isinstance(k,str) or k not in INFO for k in defaults):
                raise EntradaInvalida("Selección de controles inválida")
            value = json.dumps(sorted(set(defaults)))
            if product:
                con.execute("INSERT OR REPLACE INTO product_check_defaults VALUES(?,?)", (product,value))
            else:
                con.execute("INSERT OR REPLACE INTO v3_check_defaults VALUES(1,?)",(value,))
        row=con.execute("SELECT value FROM v3_check_defaults WHERE id=1").fetchone()
        if product:
            row = con.execute("SELECT value FROM product_check_defaults WHERE product=?", (product,)).fetchone() or row
        from ..control_commands import settings, descriptor
        configured = settings(con)
    chosen=set(json.loads(row[0])) if row else set(INFO)
    if "checkov" in chosen:
        chosen.update(key for key, framework in engines.CHECKOV_CHECKS.items() if framework != "secrets")
    return [{"technologies":technologies(k),"kind":"inventario" if k in ("sbom","cbom") else "hallazgos","id":k,"label":engines.CHECKS[k][0],"motor":engines.CHECKS[k][1],"group":group,"applicability":applicability(k),"description":description,"default":k in chosen, **descriptor(k, configured.get(k,""))}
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
        if motor == "checkov":
            # Cada selección usa la misma receta con la lista explícita de marcos.
            detail = execution_details(job_spec("ev-preview", motor, "scan", image, "", ["checkov-terraform"]))
            result[motor] = {"checks":list(engines.CHECKOV_CHECKS), "frameworks":engines.CHECKOV_CHECKS,
                             "details":detail, "output":"checkov.json", "inner":[], "variants":{}}
            continue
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
