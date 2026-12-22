"""Inspección de paquetes con el detector de OMEGA v1, sin extracción en disco."""
import gzip
import io
import re
import shutil
import tarfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from .. import data, engines, extended
from . import deteccion
from ..errores import EntradaInvalida

def tar_to_zip(payload, target=None):
    """Convierte un tar.gz a ZIP en disco (target) sin cargar cada archivo completo en memoria."""
    output = target if target is not None else io.BytesIO()
    total = 0
    names = set()
    try:
        with (payload.open("rb") if isinstance(payload, Path) else io.BytesIO(payload)) as raw, \
             tarfile.open(fileobj=raw, mode="r|gz") as source, \
             zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as dest:
            archivos = 0
            for index, item in enumerate(source):
                path = PurePosixPath(item.name.replace("\\", "/"))
                if index >= data.MAX_ENTRADAS_ZIP or path.is_absolute() or ".." in path.parts:
                    raise EntradaInvalida("Contenido TAR no permitido")
                if item.isdir():
                    continue
                archivos += 1
                if archivos > data.MAX_ARCHIVOS_ZIP:
                    raise EntradaInvalida(f"El TAR tiene más de {data.MAX_ARCHIVOS_ZIP} archivos; el máximo es {data.MAX_ARCHIVOS_ZIP}")
                total += item.size
                if not item.isfile() or item.size < 0 or total > data.MAX_UNZIPPED or path in names:
                    raise EntradaInvalida("Entrada TAR duplicada, especial o demasiado grande")
                names.add(path)
                with source.extractfile(item) as src, dest.open(str(path), "w", force_zip64=True) as out:
                    shutil.copyfileobj(src, out, 1024 * 1024)
    except (tarfile.TarError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
        # Otros OSError (disco lleno, permisos) no son culpa del archivo: siguen como error interno.
        raise EntradaInvalida("Archivo tar.gz inválido") from exc
    return output.getvalue() if target is None else target


# source_type openapi-spec (spec v1 §2A): un solo archivo con la especificación, que se analiza como repositorio.
ESPECIFICACION = {"application/vnd.oai.openapi": "openapi.yaml", "application/vnd.oai.openapi+json": "openapi.json"}
MAX_ESPECIFICACION = 10 * 1024 * 1024
ES_OPENAPI = re.compile(rb"""(^|[{,])\s*["']?(openapi|swagger)["']?\s*:\s*["']?[23]\.""", re.M)


def _tipo_de_fuente(input_id, source_type):
    # No pisa el registro de una fuente git* con el mismo contenido (conserva su alias).
    with data.connect() as con:
        con.execute("INSERT OR IGNORE INTO input_sources VALUES(?,?,NULL)", (input_id, source_type))


def inspect_file(path, mime, desired=None):
    """Igual que inspect, pero con el ZIP, tar.gz o especificación OpenAPI ya escritos en disco."""
    if mime == "application/gzip" or mime in ESPECIFICACION:
        zip_path = data.temp_input()
        try:
            if mime == "application/gzip":
                tar_to_zip(path, zip_path)
            else:
                if path.stat().st_size > MAX_ESPECIFICACION:
                    raise EntradaInvalida("La especificación OpenAPI supera los 10 MiB")
                if not ES_OPENAPI.search(path.read_bytes()[:65536]):
                    raise EntradaInvalida("El archivo no es una especificación OpenAPI 2 o 3 (falta openapi: o swagger:)")
                with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
                    z.write(path, ESPECIFICACION[mime])
            result, paths = profile_archive(zip_path)
            version = version_declarada(zip_path, paths)
            input_id = data.store_file(zip_path)
            _guardar_version(input_id, version)
            _tipo_de_fuente(input_id, "tar" if mime == "application/gzip" else "openapi-spec")
            return {**plan(result, paths, desired), "input_id": input_id, "source_type": "tar" if mime == "application/gzip" else "openapi-spec"}
        finally:
            zip_path.unlink(missing_ok=True)
    if mime != "application/zip":
        raise EntradaInvalida("Elegí un ZIP, un tar.gz o una especificación OpenAPI")
    result, paths = profile_archive(path)
    version = version_declarada(path, paths)
    input_id = data.store_file(path)
    _guardar_version(input_id, version)
    return {**plan(result, paths, desired), "input_id": input_id, "source_type": "zip"}

def inspect(payload, mime, desired=None):
    tar = mime == "application/gzip"
    if tar:
        payload = tar_to_zip(payload)
    elif mime != "application/zip":
        raise EntradaInvalida("Elegí un ZIP o tar.gz")
    result, paths = profile_archive(payload)
    version = version_declarada(payload, paths)
    input_id = data.store_input(payload)
    _guardar_version(input_id, version)
    if tar:
        _tipo_de_fuente(input_id, "tar")
    return {**plan(result,paths,desired), "input_id":input_id}


def version_declarada(payload, paths):
    """(versión, archivo) del archivo VERSION en la raíz del código, como lo usan los pipelines; o None.

    Se acepta en la raíz del ZIP, o dentro de la carpeta raíz solo cuando todo el ZIP está envuelto en esa
    única carpeta (como bajan GitHub y GitLab): un «vendor/VERSION» de un ZIP sin carpeta raíz es de otro código.
    """
    # Se compara con la ruta normalizada («./VERSION» es «VERSION») y se abre con el nombre original de la entrada.
    normal = {PurePosixPath(p).as_posix(): p for p in paths}
    partes = [PurePosixPath(p).parts for p in normal]
    primeras = {p[0] for p in partes if p}
    raiz = next(iter(primeras)) if len(primeras) == 1 and all(len(p) > 1 for p in partes) else None
    candidatos = [p for p in ("VERSION", raiz and raiz + "/VERSION") if p and p in normal]
    if not candidatos:
        return None
    with (zipfile.ZipFile(payload) if isinstance(payload, Path) else zipfile.ZipFile(io.BytesIO(payload))) as archive:
        with archive.open(normal[candidatos[0]]) as stream:
            texto = stream.read(65).decode("utf-8", "replace").strip()
    return (texto, candidatos[0]) if data.VERSION_VALIDA.fullmatch(texto) else None


def _guardar_version(input_id, version):
    if version:
        data.store_version(input_id, version[0], version[1])


def revise(obj):
    from dataclasses import replace
    import re
    key=obj.get("input_id","")
    if not isinstance(key,str) or not re.fullmatch(r"src-[a-f0-9]{20}",key):
        raise EntradaInvalida("Fuente inválida.")
    path=data.ROOT / "inputs" / (key+".zip")
    if not path.is_file():
        raise EntradaInvalida("Fuente inexistente.")
    detected,paths=profile_archive(path)
    changes={}
    for field in ("lenguajes","tecnologias","marcos_iac"):
        values=obj.get(field,[])
        if not isinstance(values,list) or len(values)>100 or any(not isinstance(v,str) or not v or len(v)>64 or not v.isprintable() for v in values):
            raise EntradaInvalida("Tecnología inválida.")
        normalized={v.strip().lower() for v in values}
        if not normalized <= set(deteccion.OPCIONES[field]):
            raise EntradaInvalida("Tecnología no reconocida.")
        changes[field]=tuple(sorted(normalized))
    return plan(replace(detected,**changes),paths,None)


ECOSISTEMAS = {"package.json": "npm", "pom.xml": "Maven", "build.gradle": "Gradle", "build.gradle.kts": "Gradle",
               "go.mod": "Go", "cargo.toml": "Cargo", "requirements.txt": "Python", "pyproject.toml": "Python",
               "composer.json": "PHP", "gemfile": "Ruby"}
INVENTARIOS = {"sbom", "sca", "cbom", "licenses", "grype", "osv"}


def detectado(key, result, paths):
    """Qué del código justifica que el control aplique; vacío si no hay un dato concreto que mostrar."""
    if key in INVENTARIOS:
        names = {PurePosixPath(p).name.lower() for p in paths}
        ecosistemas = sorted({ECOSISTEMAS[n] for n in names if n in ECOSISTEMAS})
        return ecosistemas or sorted(result.lenguajes)
    if key in ("sast", "data-rules"):
        return sorted(set(result.lenguajes) & extended.LANGUAGES["semgrep"])
    if key == "dataflow":
        return sorted(set(result.lenguajes) & extended.CHECK_LANGUAGES["dataflow"])
    if key == "iac":
        return list(result.marcos_iac)
    framework = engines.CHECKOV_CHECKS.get(key)
    if framework and framework != "secrets":
        return [framework]
    return []


def plan(result, paths, desired):
    enabled = engines.enabled_names()
    scans = scan_choices(result, paths, enabled)
    available = {scan["motor"]:scan["reason"] for scan in scans}
    codigo = set(result.lenguajes) & extended.LANGUAGES["semgrep"]
    if "semgrep" in enabled and codigo:
        available["data-rules"] = "Ocho reglas genéricas de v1.5.6 sobre " + ", ".join(sorted(codigo))
    checks = []
    for key, (label,motor) in engines.CHECKS.items():
        source = "data-rules" if key == "data-rules" else motor
        if key == "checkov":
            continue  # Solo para repetir selecciones históricas.
        if key == "iac" and not result.marcos_iac:
            continue  # Sin Dockerfile, Kubernetes ni Terraform detectados, IaC no aplica.
        if key in extended.CHECK_LANGUAGES and not set(result.lenguajes) & extended.CHECK_LANGUAGES[key]:
            continue  # Control propio de ciertos lenguajes (Flujo de datos de Semgrep solo en C#).
        if key in engines.CHECKOV_CHECKS:
            framework = engines.CHECKOV_CHECKS[key]
            if motor not in enabled or (framework != "secrets" and framework not in result.marcos_iac):
                continue
            checks.append(dict(id=key, label=label, motor=motor, reason=deteccion.QUE_REVISA[framework],
                               detectado=detectado(key, result, paths)))
            continue
        if source not in available:
            continue
        reason = {"cbom":"cdxgen con inventario criptográfico habilitado",
                  "licenses":"Licencias del SBOM contra la política de la organización",
                  "secrets":"Detección de secretos en archivos del repositorio",
                  "iac":"Configuraciones reconocidas por Trivy"}.get(key,available[source])
        checks.append({"id":key,"label":label,"motor":motor,"reason":reason,"detectado":detectado(key, result, paths)})
    from . import backlog
    gaps = backlog.missing(result, paths, engines.CHECKS if desired is None else desired)
    return {"coverage_gaps":sorted(gaps), "checks":checks, "profile": deteccion.deteccion_a_dict(result),
            "dependencies": {row["motor"]: engines.CONTRACTS[row["motor"]]["depends"] for row in checks},
            "scans": scans, "opciones": deteccion.OPCIONES}

def scan_choices(profile, paths, enabled=None):
    if enabled is None:
        enabled = engines.enabled_names()
    names = {PurePosixPath(p).name.lower() for p in paths}
    manifests = names.intersection({"package.json", "pom.xml", "go.mod", "cargo.toml", "gemfile",
                                    "composer.json", "pyproject.toml", "requirements.txt", "build.gradle",
                                    "build.gradle.kts", "packages.config", "pubspec.yaml", "package.swift"})
    code = sorted(set(profile.lenguajes) & extended.LANGUAGES["semgrep"])
    dependency_source = bool(manifests or profile.lenguajes or any(
        n.endswith((".csproj", ".fsproj", ".lock", ".deps.json")) for n in names))
    choices = []
    for motor in enabled:
        if motor in extended.CATALOG:
            if extended.applicable(motor,profile):
                choices.append({"motor":motor,"label":engines.CONTRACTS[motor]["label"],
                                "reason":extended.CATALOG[motor][1]})
            continue
        if motor == "semgrep" and not code:
            continue
        if motor == "dast" and not set(profile.lenguajes) & extended.DAST_LANGUAGES:
            continue
        if motor in ("cdxgen", "trivy") and not dependency_source:
            continue
        if motor == "trivy-image" and "omega-imagen.tar" not in names:
            continue
        reason = {"semgrep": "Reglas instaladas para " + ", ".join(code),
                  "cdxgen": "Inventario de componentes del repositorio",
                  "trivy": "Analiza dependencias e incluye el SBOM de cdxgen",
                  "trivy-image": "Imagen exportada con docker save (omega-imagen.tar)",
                  "dast": "Control experimental de reflexión a partir de Semgrep",
                  "trivy-fs": "Secretos en archivos" + (" e infraestructura: " + ", ".join(profile.marcos_iac) if profile.marcos_iac else "")}
        choices.append({"motor": motor, "label": engines.CONTRACTS[motor]["label"], "reason": reason[motor]})
    return choices


def profile_archive(payload):
    data.validate_zip(payload)
    with (zipfile.ZipFile(payload) if isinstance(payload, Path) else zipfile.ZipFile(io.BytesIO(payload))) as archive:
        paths = [entry.filename for entry in archive.infolist() if not entry.is_dir()
                 and not deteccion.DIRS_IGNORADOS.intersection(PurePosixPath(entry.filename).parts)]
        headers = {}
        for path in deteccion.candidatos_cabecera(paths):
            with archive.open(path) as stream:
                headers[path] = stream.read(deteccion.BYTES_CABECERA).decode("utf-8", "replace")
    return deteccion.detectar(paths, headers), paths
