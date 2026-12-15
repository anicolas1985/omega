"""Motor experimental de paquetes NuGet sospechosos (solo biblioteca estándar, sin red).

Heurísticas estáticas sobre archivos del repositorio. No consulta nuget.org ni ninguna base
de malware: señala señales de riesgo para que una persona las revise. Falsos positivos
esperables: fuentes privadas legítimas, Exec de compilación (npm, git) y paquetes propios
de nombre parecido a uno popular.
"""
import os
from pathlib import Path
import re
import xml.etree.ElementTree as ET

MAX_ARCHIVOS = 50000
MAX_XML = 1024 * 1024
MAX_HALLAZGOS = 500
MAX_SCRIPTS = 2000
IGNORAR = {"node_modules", "bin", "obj", ".git", ".vs", ".idea"}
EXTENSIONES_PROYECTO = (".csproj", ".fsproj", ".vbproj", ".props", ".targets")
PROYECTOS = (".csproj", ".fsproj", ".vbproj")
POPULARES = Path(__file__).with_name("nuget_populares.txt")
ORO = {"nuget.org", "api.nuget.org", "www.nuget.org"}
DESCARGA = re.compile(
    r"\b(curl|wget|powershell|pwsh|invoke-webrequest|invoke-expression|iwr|iex|downloadfile|downloadstring|"
    r"certutil|bitsadmin|frombase64string|mshta|rundll32|regsvr32)\b|\b(bash|sh|cmd)(\.exe)?\s+(-c|/c)\b", re.I)
DTD = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.I)


def _populares():
    try:
        lineas = POPULARES.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    return {l.strip().lower(): l.strip() for l in lineas if l.strip() and not l.startswith("#")}


def distancia(a, b):
    """Distancia de Damerau-Levenshtein (transposiciones adyacentes incluidas)."""
    if a == b:
        return 0
    filas = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        filas[i][0] = i
    for j in range(len(b) + 1):
        filas[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            costo = 0 if a[i - 1] == b[j - 1] else 1
            filas[i][j] = min(filas[i - 1][j] + 1, filas[i][j - 1] + 1, filas[i - 1][j - 1] + costo)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                filas[i][j] = min(filas[i][j], filas[i - 2][j - 2] + 1)
    return filas[-1][-1]


def parecido_a(nombre, populares):
    """Nombre popular al que se parece sin ser igual, o None. Umbral según el largo."""
    n = nombre.lower()
    if n in populares or len(n) < 6:
        return None
    limite = 1 if len(n) < 10 else 2
    mejor = None
    for clave, original in populares.items():
        if abs(len(clave) - len(n)) > limite:
            continue
        d = distancia(n, clave)
        if 0 < d <= limite and (mejor is None or d < mejor[0]):
            mejor = (d, original)
    return mejor[1] if mejor else None


def _local(etiqueta):
    return etiqueta.rsplit("}", 1)[-1] if isinstance(etiqueta, str) else ""


def _linea(texto, fragmento):
    i = texto.find(fragmento) if fragmento else -1
    return texto.count("\n", 0, i) + 1 if i >= 0 else 1


def _leer_xml(ruta):
    """(raiz, texto) o (None, motivo). Rechaza DTD y entidades, y archivos grandes."""
    try:
        if ruta.stat().st_size > MAX_XML:
            return None, "grande"
        crudo = ruta.read_bytes()
    except OSError:
        return None, "ilegible"
    if DTD.search(crudo):
        return None, "dtd"
    try:
        return ET.fromstring(crudo), crudo.decode("utf-8", "replace")
    except ET.ParseError:
        return None, "invalido"


def _version_de(elemento):
    v = elemento.get("Version") or elemento.get("VersionOverride")
    if v is None:
        for hijo in elemento:
            if _local(hijo.tag) in ("Version", "VersionOverride") and (hijo.text or "").strip():
                return hijo.text.strip()
    return v.strip() if v else None


def _riesgo_version(version):
    """Regla y explicación si la versión es flotante o un rango abierto; si no, None."""
    if "$(" in version:
        return None  # Propiedad de MSBuild: no se puede resolver estáticamente.
    if "*" in version:
        return "version-flotante", "versión flotante con comodín"
    if "," in version:
        inferior, _, superior = version.partition(",")
        if not inferior.strip("[( ") or not superior.strip("]) "):
            return "version-rango-abierto", "rango de versiones abierto"
    return None


class Escaner:
    def __init__(self, repo):
        self.repo = repo
        self.hallazgos = []
        self.vistos = set()
        self.truncado = False
        self.populares = _populares()
        self.centrales = {}

    def agregar(self, regla, mensaje, severidad, ruta, linea=1, paquete="", instalado=""):
        clave = (regla, ruta, linea, paquete)
        if clave in self.vistos:
            return
        if len(self.hallazgos) >= MAX_HALLAZGOS:
            self.truncado = True
            return
        self.vistos.add(clave)
        self.hallazgos.append({"rule": "nuget/" + regla, "message": mensaje, "severity": severidad,
                               "path": ruta, "line": int(linea), "package": paquete,
                               "installed": instalado, "fixed": None, "cve": None})

    def rel(self, ruta):
        return ruta.relative_to(self.repo).as_posix()

    def archivos(self):
        vistos = 0
        for base, carpetas, nombres in os.walk(self.repo, followlinks=False):
            carpetas[:] = sorted(d for d in carpetas if d not in IGNORAR and not Path(base, d).is_symlink())
            for nombre in sorted(nombres):
                vistos += 1
                if vistos > MAX_ARCHIVOS:
                    self.truncado = True
                    return
                ruta = Path(base, nombre)
                if not ruta.is_symlink() and ruta.is_file():
                    yield ruta

    def xml(self, ruta):
        raiz, texto = _leer_xml(ruta)
        if raiz is None:
            if texto == "dtd":
                self.agregar("xml-con-dtd", "El XML declara DTD o entidades: no se analizó y es inusual en un proyecto .NET.",
                             "media", self.rel(ruta))
            elif texto == "grande":
                self.truncado = True
            return None, ""
        return raiz, texto

    def propiedad_true(self, raiz, nombre):
        return any(_local(e.tag) == nombre and (e.text or "").strip().lower() == "true" for e in raiz.iter())

    def ancestros(self, ruta):
        actual = ruta.parent
        while True:
            yield actual
            if actual == self.repo or self.repo not in actual.parents:
                return
            actual = actual.parent

    def versiones_centrales(self, proyecto):
        """Versiones de Directory.Packages.props más cercano (Central Package Management)."""
        for carpeta in self.ancestros(proyecto):
            central = carpeta / "Directory.Packages.props"
            if central.is_file() and not central.is_symlink():
                if central not in self.centrales:
                    raiz, _ = _leer_xml(central)
                    versiones = {}
                    if raiz is not None:
                        for e in raiz.iter():
                            if _local(e.tag) == "PackageVersion" and e.get("Include"):
                                versiones[e.get("Include").lower()] = _version_de(e)
                    self.centrales[central] = versiones
                return self.centrales[central]
        return {}

    def lockfile_activo(self, proyecto, raiz):
        if (proyecto.parent / "packages.lock.json").is_file() or self.propiedad_true(raiz, "RestorePackagesWithLockFile"):
            return True
        for carpeta in self.ancestros(proyecto):
            build = carpeta / "Directory.Build.props"
            if build.is_file() and not build.is_symlink():
                r, _ = _leer_xml(build)
                if r is not None and self.propiedad_true(r, "RestorePackagesWithLockFile"):
                    return True
        return False

    def paquete(self, nombre, version, ruta, texto, fragmento):
        linea = _linea(texto, fragmento)
        parecido = parecido_a(nombre, self.populares)
        if parecido:
            self.agregar("posible-typosquatting",
                         f"El paquete '{nombre}' se parece a '{parecido}' (posible typosquatting): verificar el nombre y el autor.",
                         "alta", ruta, linea, nombre, version or "")
        riesgo = _riesgo_version(version) if version else None
        if riesgo:
            self.agregar(riesgo[0], f"Paquete '{nombre}' con {riesgo[1]} ({version}): fijar una versión exacta.",
                         "media", ruta, linea, nombre, version)

    def proyecto(self, ruta):
        raiz, texto = self.xml(ruta)
        if raiz is None:
            return
        rel = self.rel(ruta)
        es_proyecto = ruta.name.lower().endswith(PROYECTOS)
        centrales = self.versiones_centrales(ruta) if es_proyecto else {}
        directos = 0
        for e in raiz.iter():
            etiqueta = _local(e.tag)
            if etiqueta == "PackageReference" and e.get("Include"):
                directos += 1
                nombre = e.get("Include").strip()
                version = _version_de(e)
                fragmento = 'Include="' + e.get("Include") + '"'
                if version is None and es_proyecto and centrales.get(nombre.lower()) is None:
                    self.agregar("sin-version", f"PackageReference '{nombre}' sin versión y sin Central Package Management.",
                                 "media", rel, _linea(texto, fragmento), nombre)
                self.paquete(nombre, version or centrales.get(nombre.lower()) or "", rel, texto, fragmento)
            elif etiqueta == "PackageVersion" and e.get("Include"):
                self.paquete(e.get("Include").strip(), _version_de(e) or "", rel, texto, 'Include="' + e.get("Include") + '"')
            elif etiqueta == "Exec":
                comando = e.get("Command") or ""
                if DESCARGA.search(comando):
                    self.agregar("exec-descarga", "Exec que descarga o ejecuta código remoto durante la compilación: " + comando[:120],
                                 "alta", rel, _linea(texto, comando[:40]))
                else:
                    self.agregar("exec-comando", "Exec ejecuta un comando durante la compilación: revisar que sea legítimo.",
                                 "baja", rel, _linea(texto, comando[:40]))
            elif etiqueta in ("DownloadFile", "WebClient"):
                self.agregar("exec-descarga", "La compilación descarga archivos desde la red.", "alta", rel, _linea(texto, "<" + etiqueta))
            elif etiqueta == "UsingTask" and (e.get("TaskFactory") or "").lower() in ("codetaskfactory", "roslyncodetaskfactory"):
                self.agregar("tarea-en-linea", "Tarea de MSBuild con código en línea: ejecuta código arbitrario al compilar.",
                             "media", rel, _linea(texto, "<UsingTask"))
            elif etiqueta == "Target" and (e.get("BeforeTargets") or e.get("AfterTargets")):
                if any(_local(h.tag) == "Exec" for h in e.iter()):
                    self.agregar("target-ejecuta-comando",
                                 f"Target '{e.get('Name', '')}' engancha un Exec a la compilación ({e.get('BeforeTargets') or e.get('AfterTargets')}).",
                                 "media", rel, _linea(texto, '<Target Name="' + (e.get("Name") or "")))
        if es_proyecto and directos and not self.lockfile_activo(ruta, raiz):
            self.agregar("sin-lockfile", "Proyecto con PackageReference sin packages.lock.json ni RestorePackagesWithLockFile.",
                         "baja", rel, 1)

    def config(self, ruta):
        raiz, texto = self.xml(ruta)
        if raiz is None:
            return
        rel = self.rel(ruta)
        fuentes = []
        for e in raiz.iter():
            if _local(e.tag) == "packageSources":
                fuentes = [h for h in e if _local(h.tag) == "add" and h.get("value")]
        for f in fuentes:
            valor = f.get("value").strip()
            host = re.match(r"^[a-z][a-z0-9+.-]*://([^/:@]+@)?([^/:]+)", valor, re.I)
            linea = _linea(texto, valor)
            if valor.lower().startswith("http://"):
                self.agregar("fuente-sin-tls", f"Fuente de paquetes sin TLS: {valor[:120]}", "alta", rel, linea)
            if not host or host.group(2).lower() not in ORO:
                self.agregar("fuente-no-oficial", f"Fuente de paquetes distinta de nuget.org: {valor[:120]}", "media", rel, linea)
        if len(fuentes) > 1 and not any(_local(e.tag) == "packageSourceMapping" for e in raiz.iter()):
            self.agregar("sin-source-mapping", "Varias fuentes de paquetes sin packageSourceMapping: riesgo de confusión de dependencias.",
                         "media", rel, _linea(texto, "<packageSources"))

    def packages_config(self, ruta):
        raiz, texto = self.xml(ruta)
        if raiz is None:
            return
        for e in raiz.iter():
            if _local(e.tag) == "package" and e.get("id"):
                self.paquete(e.get("id").strip(), (e.get("version") or "").strip(), self.rel(ruta), texto, 'id="' + e.get("id") + '"')

    def scripts(self, ruta, cantidad):
        partes = {p.lower() for p in ruta.relative_to(self.repo).parts[:-1]}
        if ruta.name.lower() in ("install.ps1", "init.ps1") and partes & {"tools", "packages"} and cantidad < MAX_SCRIPTS:
            self.agregar("script-instalacion",
                         f"Script {ruta.name} dentro de un paquete vendorizado: se ejecuta al instalar el paquete.",
                         "alta", self.rel(ruta), 1)
            return 1
        return 0

    def correr(self):
        scripts = 0
        for ruta in self.archivos():
            nombre = ruta.name.lower()
            if nombre == "nuget.config":
                self.config(ruta)
            elif nombre.endswith(EXTENSIONES_PROYECTO):
                self.proyecto(ruta)
            elif nombre == "packages.config":
                self.packages_config(ruta)
            else:
                scripts += self.scripts(ruta, scripts)
        return self.hallazgos


def escanear(repo):
    """(hallazgos, truncado) del repositorio."""
    escaner = Escaner(Path(repo).resolve())
    hallazgos = escaner.correr()
    return hallazgos, escaner.truncado


def scan(repo):
    return escanear(repo)[0]
