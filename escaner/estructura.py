"""Lectura del código del repo para entender su estructura: se hace al procesar el escaneo, mientras el código está.

Produce extra/estructura.json con:
  - partes: las piezas del repo (aplicación, frontend, herramientas, pruebas, infraestructura) según sus manifiestos;
  - campos: qué datos entran y salen de cada endpoint (lectura estática, por framework);
  - evidencias: indicios de controles presentes en el código (hash de claves, HTTPS, gestor de secretos);
y extra/fragmentos.json con unas líneas de código alrededor de cada hallazgo (los secretos se tapan).

Todo es lectura estática y heurística: lo que no se puede saber leyendo el código queda como desconocido.
"""
from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path, PurePosixPath

from .archivos import leer_texto
from .endpoints import Endpoint
from .errores import ArchivoDemasiadoGrande

LIMITE_BYTES = 512 * 1024
LIMITE_ARCHIVOS_CLASES = 20_000
LIMITE_FRAGMENTOS = 3000
LINEAS_CONTEXTO = 3
LIMITE_CAMPOS = 40

# ------------------------------------------------------------------------------------------------- utilidades


def _leer(raiz: Path, relativa: str) -> str | None:
    ruta = raiz / relativa
    try:
        if ruta.is_symlink() or not ruta.is_file() or raiz.resolve() not in ruta.resolve().parents:
            return None
        return leer_texto(ruta, LIMITE_BYTES)
    except (ArchivoDemasiadoGrande, OSError, UnicodeDecodeError):
        return None


# ------------------------------------------------------------------------------------------------- partes

MANIFIESTOS = {
    "pom.xml": "Java", "build.gradle": "Java", "build.gradle.kts": "Kotlin", "package.json": "JavaScript",
    "go.mod": "Go", "requirements.txt": "Python", "pyproject.toml": "Python", "setup.py": "Python",
    "Pipfile": "Python", "Gemfile": "Ruby", "composer.json": "PHP", "Cargo.toml": "Rust",
}
CARPETAS_PRUEBA = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|cypress|testing|src/test)(/|$)", re.I)
CARPETAS_FRONT = re.compile(r"(^|/)(frontend|front|web|ui|client|webapp|public|static|resources/static)(/|$)", re.I)
CARPETAS_INFRA = re.compile(r"(^|/)(terraform|infra|infrastructure|k8s|kubernetes|helm|charts|deploy|okteto|\.github)(/|$)", re.I)
EXT_INFRA = (".tf", ".tfvars")


def _nombre_parte(carpeta: str, lenguaje: str, tipo: str) -> str:
    base = carpeta.split("/")[-1] if carpeta else ""
    nombres = {"app": "Aplicación", "frontend": "Frontend web", "pruebas": "Pruebas", "infra": "Infraestructura",
               "herramientas": "Herramientas"}
    titulo = nombres[tipo]
    return f"{titulo} {lenguaje}" + (f" · {base}" if base and tipo in ("herramientas", "app", "pruebas") else "")


def detectar_partes(rutas: list[str]) -> list[dict]:
    """Agrupa el repo en partes a partir de los manifiestos (pom.xml, package.json, go.mod...)."""
    manifiestos: dict[str, str] = {}
    for ruta in rutas:
        p = PurePosixPath(ruta)
        if p.name in MANIFIESTOS and "node_modules" not in p.parts:
            carpeta = str(p.parent) if str(p.parent) != "." else ""
            # Si una carpeta tiene package.json y otro manifiesto (pom.xml, go.mod...), manda el otro:
            # el package.json suele ser solo el tooling del frontend o del build.
            if carpeta not in manifiestos or manifiestos[carpeta] == "JavaScript":
                manifiestos[carpeta] = MANIFIESTOS[p.name]
    partes = []
    raiz_es_app = "" in manifiestos
    for carpeta, lenguaje in sorted(manifiestos.items()):
        if CARPETAS_PRUEBA.search(carpeta + "/"):
            tipo = "pruebas"
        elif lenguaje == "JavaScript" and (CARPETAS_FRONT.search(carpeta + "/") or not carpeta and not raiz_es_app):
            tipo = "frontend"
        elif carpeta == "" or carpeta.count("/") == 0 and lenguaje in ("Java", "Kotlin") and not raiz_es_app:
            tipo = "app"
        else:
            tipo = "herramientas" if raiz_es_app else "app"
        partes.append({"id": re.sub(r"[^a-z0-9]+", "-", (carpeta or "raiz").lower()).strip("-") or "raiz",
                       "carpeta": carpeta, "lenguaje": lenguaje, "tipo": tipo,
                       "nombre": _nombre_parte(carpeta, lenguaje, tipo), "produccion": tipo in ("app", "frontend")})
    if any(CARPETAS_INFRA.search(r) or r.endswith(EXT_INFRA) for r in rutas):
        partes.append({"id": "infra", "carpeta": "*infra*", "lenguaje": "Terraform, Kubernetes, CI", "tipo": "infra",
                       "nombre": "Infraestructura y CI", "produccion": True})
    if any(CARPETAS_PRUEBA.search(r) for r in rutas) and not any(p["tipo"] == "pruebas" for p in partes):
        partes.append({"id": "pruebas", "carpeta": "*pruebas*", "lenguaje": "", "tipo": "pruebas",
                       "nombre": "Pruebas", "produccion": False})
    return partes


def parte_de(archivo: str, partes: list[dict]) -> str:
    """La parte a la que pertenece un archivo: la de carpeta más larga que lo contiene."""
    if CARPETAS_PRUEBA.search(archivo):
        prueba = next((p for p in partes if p["tipo"] == "pruebas"), None)
        if prueba:
            return prueba["id"]
    mejor, largo = "", -1
    for p in partes:
        c = p["carpeta"]
        if c.startswith("*"):
            continue
        if (c == "" or archivo == c or archivo.startswith(c + "/")) and len(c) > largo:
            mejor, largo = p["id"], len(c)
    if (CARPETAS_INFRA.search(archivo) or archivo.endswith(EXT_INFRA) or PurePosixPath(archivo).name.startswith("Dockerfile")):
        infra = next((p for p in partes if p["tipo"] == "infra"), None)
        if infra and largo <= 0:
            return infra["id"]
    if CARPETAS_FRONT.search(archivo) and archivo.endswith((".js", ".ts", ".jsx", ".tsx", ".html", ".vue")):
        front = next((p for p in partes if p["tipo"] == "frontend"), None)
        if front:
            return front["id"]
    return mejor or "otros"


# ------------------------------------------------------------------------------------------------- campos

TIPOS_SIMPLES = {"string", "int", "integer", "long", "double", "float", "boolean", "bool", "bigdecimal", "uuid",
                 "localdate", "localdatetime", "date", "instant", "short", "byte", "char", "character", "number",
                 "str", "dict", "any", "object"}
ENVOLTORIOS = re.compile(r"^(?:ResponseEntity|Optional|Mono|Flux|List|Set|Collection|Iterable|Page|CompletableFuture|"
                         r"HttpEntity|Callable|DeferredResult)\s*<\s*(.+)>$")
_CLASE_JAVA = re.compile(r"\b(?:class|record)\s+(\w+)\s*(\(([^)]*)\))?[^{;]*\{", re.S)
_CAMPO_JAVA = re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:private|protected|public)\s+(?:final\s+)?([\w<>\[\], .?]+?)\s+(\w+)\s*(?:=[^;]*)?;",
                         re.M)
_CLASE_PY = re.compile(r"^class\s+(\w+)\s*\(\s*(?:BaseModel|Schema|TypedDict)[^)]*\)\s*:\s*\n((?:[ \t]+.*\n?)+)", re.M)
_CAMPO_PY = re.compile(r"^\s+(\w+)\s*:\s*([\w\[\], .|]+)", re.M)


def _tipo_limpio(tipo: str) -> tuple[str, bool]:
    """Quita envoltorios (ResponseEntity<List<X>> → X) y dice si es una lista."""
    tipo, lista = tipo.strip(), False
    while True:
        m = ENVOLTORIOS.match(tipo)
        if not m:
            break
        lista = lista or tipo.split("<")[0].strip() in ("List", "Set", "Collection", "Iterable", "Page", "Flux")
        tipo = m.group(1).strip()
    if tipo.endswith("[]"):
        tipo, lista = tipo[:-2], True
    return tipo, lista


def indexar_clases(raiz: Path, rutas: list[str]) -> dict[str, list[dict]]:
    """Clases Java/Kotlin (campos y records) y modelos Pydantic, por nombre."""
    clases: dict[str, list[dict]] = {}
    candidatos = [r for r in rutas if r.endswith((".java", ".kt", ".py"))][:LIMITE_ARCHIVOS_CLASES]
    for relativa in candidatos:
        texto = _leer(raiz, relativa)
        if not texto:
            continue
        if relativa.endswith(".py"):
            for m in _CLASE_PY.finditer(texto):
                campos = [{"nombre": c.group(1), "tipo": c.group(2).strip()} for c in _CAMPO_PY.finditer(m.group(2))]
                clases.setdefault(m.group(1), campos[:LIMITE_CAMPOS])
            continue
        for m in _CLASE_JAVA.finditer(texto):
            nombre = m.group(1)
            if m.group(3) is not None:  # record Nombre(Tipo a, Tipo b)
                campos = []
                for parte in _partir_parametros(m.group(3)):
                    trozos = re.sub(r"@\w+(\([^)]*\))?", "", parte).split()
                    if len(trozos) >= 2:
                        campos.append({"nombre": trozos[-1], "tipo": " ".join(trozos[:-1])})
            else:
                cuerpo = _bloque(texto, m.end() - 1)
                campos = [{"nombre": c.group(2), "tipo": c.group(1).strip()} for c in _CAMPO_JAVA.finditer(cuerpo)
                          if "static" not in c.group(0)]
            if campos:
                clases.setdefault(nombre, campos[:LIMITE_CAMPOS])
    return clases


def _bloque(texto: str, apertura: int, limite: int = 40_000) -> str:
    """El contenido entre la llave en `apertura` y su cierre (sin contar llaves anidadas de clases internas)."""
    nivel, i = 0, apertura
    fin = min(len(texto), apertura + limite)
    while i < fin:
        c = texto[i]
        if c == "{":
            nivel += 1
        elif c == "}":
            nivel -= 1
            if nivel == 0:
                return texto[apertura + 1:i]
        i += 1
    return texto[apertura + 1:fin]


def _partir_parametros(texto: str) -> list[str]:
    partes, nivel, actual = [], 0, ""
    for c in texto:
        if c in "<(":
            nivel += 1
        elif c in ">)":
            nivel -= 1
        if c == "," and nivel == 0:
            partes.append(actual)
            actual = ""
        else:
            actual += c
    if actual.strip():
        partes.append(actual)
    return partes


def _objeto(tipo: str, clases: dict[str, list[dict]]) -> dict:
    limpio, lista = _tipo_limpio(tipo)
    base = limpio.split("<")[0].split(".")[-1]
    if base.lower() in ("void", "unit"):
        return {"tipo": "", "campos": [], "conocido": True, "vacio": True}
    if base in ("?", "Object", "Map", "HashMap", "JsonNode", "Any", "dict"):
        return {"tipo": limpio, "campos": [], "conocido": False}
    if base.lower() in TIPOS_SIMPLES:
        return {"tipo": limpio + ("[]" if lista else ""), "campos": [], "conocido": True}
    campos = clases.get(base)
    return {"tipo": base + ("[]" if lista else ""), "campos": campos or [], "conocido": campos is not None}


_FIRMA_JAVA = re.compile(r"(?:public|protected|private)?\s*(?:static\s+)?([\w<>\[\], .?]+?)\s+(\w+)\s*\(", re.S)
_PARAM_ANOT = re.compile(r"@(PathVariable|RequestParam|RequestBody|RequestHeader|ModelAttribute)(?:\s*\(([^)]*)\))?\s+(?:final\s+)?"
                         r"([\w<>\[\], .?]+?)\s+(\w+)\s*$", re.S)


def _campos_spring(texto: str, linea: int, clases: dict) -> dict:
    lineas = texto.splitlines()
    desde = sum(len(l) + 1 for l in lineas[:max(linea - 1, 0)])
    resto = texto[desde:desde + 4000]
    # saltar anotaciones hasta la firma del método
    firma = _FIRMA_JAVA.search(re.sub(r"@\w+(\((?:[^()]|\([^)]*\))*\))?", lambda m: " " * len(m.group(0)), resto))
    if not firma:
        return {}
    abre = firma.end() - 1
    cierre, nivel = abre, 0
    for i in range(abre, min(len(resto), abre + 3000)):
        if resto[i] == "(":
            nivel += 1
        elif resto[i] == ")":
            nivel -= 1
            if nivel == 0:
                cierre = i
                break
    entra = {"ruta": [], "consulta": [], "encabezados": [], "cuerpo": None}
    for parametro in _partir_parametros(resto[abre + 1:cierre]):
        m = _PARAM_ANOT.search(parametro.strip())
        if not m:
            continue
        anot, args, tipo, nombre = m.groups()
        nombre_real = re.search(r'"([^"]+)"', args or "")
        nombre = nombre_real.group(1) if nombre_real else nombre
        if anot == "PathVariable":
            entra["ruta"].append({"nombre": nombre, "tipo": tipo.strip()})
        elif anot == "RequestParam":
            entra["consulta"].append({"nombre": nombre, "tipo": tipo.strip()})
        elif anot == "RequestHeader":
            entra["encabezados"].append({"nombre": nombre, "tipo": tipo.strip()})
        else:
            entra["cuerpo"] = _objeto(tipo, clases)
    tipo_ret = re.sub(r"^(?:(?:public|protected|private|static|final|synchronized|abstract|default)\s+)+", "",
                      firma.group(1).strip())
    if tipo_ret in ("public", "protected", "private", "static", "final", ""):
        tipo_ret = "?"
    vista = "@RestController" not in texto and "@ResponseBody" not in resto[:firma.start() + 200]
    if vista and _tipo_limpio(tipo_ret)[0] in ("String", "ModelAndView"):
        sale = {"tipo": "Página HTML", "campos": [], "conocido": True, "pagina": True}
    else:
        sale = _objeto(tipo_ret, clases)
    return {"entra": entra, "sale": sale, "fuente": "codigo", "metodo_codigo": firma.group(2)}


_REQ_EXPRESS = re.compile(r"\breq\.(body|query|params|headers)\.(\w+)")
_DESESTRUCT = re.compile(r"\{\s*([\w\s,:]+)\}\s*=\s*req\.(body|query|params)")
_RES_JSON = re.compile(r"\bres(?:\.status\(\d+\))?\.(?:json|send)\(\s*\{([^}]*)\}")
_RUTA_PARAM = re.compile(r"[:{](\w+)\}?")


def _claves_objeto(texto: str) -> list[str]:
    claves = []
    for trozo in _partir_parametros(texto):
        m = re.match(r"\s*['\"]?(\w+)['\"]?\s*(?::|$)", trozo)
        if m:
            claves.append(m.group(1))
    return claves


def _campos_express(texto: str, linea: int, ruta: str) -> dict:
    lineas = texto.splitlines()
    cuerpo_lineas = []
    for l in lineas[linea - 1:linea + 60]:
        if cuerpo_lineas and re.search(r"\b(?:app|router)\.(get|post|put|patch|delete|all|use)\s*\(", l):
            break
        cuerpo_lineas.append(l)
    cuerpo = "\n".join(cuerpo_lineas)
    entra = {"ruta": [{"nombre": p, "tipo": ""} for p in _RUTA_PARAM.findall(ruta)], "consulta": [], "encabezados": [],
             "cuerpo": None}
    del_cuerpo: list[str] = []
    for origen, nombre in _REQ_EXPRESS.findall(cuerpo):
        destino = {"body": del_cuerpo, "query": entra["consulta"], "params": None, "headers": entra["encabezados"]}[origen]
        if destino is del_cuerpo:
            if nombre not in del_cuerpo:
                del_cuerpo.append(nombre)
        elif destino is not None and all(c["nombre"] != nombre for c in destino):
            destino.append({"nombre": nombre, "tipo": ""})
    for claves, origen in _DESESTRUCT.findall(cuerpo):
        for nombre in _claves_objeto(claves):
            if origen == "body" and nombre not in del_cuerpo:
                del_cuerpo.append(nombre)
            elif origen == "query" and all(c["nombre"] != nombre for c in entra["consulta"]):
                entra["consulta"].append({"nombre": nombre, "tipo": ""})
    if del_cuerpo:
        entra["cuerpo"] = {"tipo": "JSON", "campos": [{"nombre": n, "tipo": ""} for n in del_cuerpo], "conocido": True}
    elif "req.body" in cuerpo:
        entra["cuerpo"] = {"tipo": "JSON", "campos": [], "conocido": False}
    respuestas = _RES_JSON.findall(cuerpo)
    if respuestas:
        claves = list(dict.fromkeys(c for r in respuestas for c in _claves_objeto(r)))
        sale = {"tipo": "JSON", "campos": [{"nombre": c, "tipo": ""} for c in claves], "conocido": True}
    elif re.search(r"\bres\.(json|send)\(", cuerpo):
        sale = {"tipo": "JSON", "campos": [], "conocido": False}
    elif "res.render(" in cuerpo:
        sale = {"tipo": "Página HTML", "campos": [], "conocido": True, "pagina": True}
    else:
        sale = {"tipo": "", "campos": [], "conocido": False}
    return {"entra": entra, "sale": sale, "fuente": "codigo"}


_PY_ARGS = re.compile(r"def\s+\w+\s*\(([^)]*)\)", re.S)
_PY_REQ = re.compile(r"request\.(json|form|args|get_json\(\))(?:\.get\(\s*|\[\s*)['\"](\w+)['\"]")
_PY_JSONIFY = re.compile(r"(?:jsonify|return)\s*\(?\s*\{([^}]*)\}")


def _campos_python(texto: str, linea: int, ruta: str, clases: dict, framework: str) -> dict:
    lineas = texto.splitlines()
    bloque = "\n".join(lineas[linea - 1:linea + 50])
    ruta_normal = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", ruta)
    entra = {"ruta": [{"nombre": p, "tipo": ""} for p in _RUTA_PARAM.findall(ruta_normal)],
             "consulta": [], "encabezados": [], "cuerpo": None}
    m = _PY_ARGS.search(bloque)
    if framework == "FastAPI" and m:
        nombres_ruta = {c["nombre"] for c in entra["ruta"]}
        for arg in _partir_parametros(m.group(1)):
            partes = arg.split(":", 1)
            if len(partes) != 2:
                continue
            nombre, tipo = partes[0].strip(), partes[1].split("=")[0].strip()
            if nombre in nombres_ruta or nombre in ("self", "request", "db", "session"):
                continue
            if tipo in clases:
                entra["cuerpo"] = _objeto(tipo, clases)
            elif tipo.split("[")[0].lower() in TIPOS_SIMPLES:
                entra["consulta"].append({"nombre": nombre, "tipo": tipo})
    del_cuerpo = []
    for origen, nombre in _PY_REQ.findall(bloque):
        if origen == "args":
            entra["consulta"].append({"nombre": nombre, "tipo": ""})
        elif nombre not in del_cuerpo:
            del_cuerpo.append(nombre)
    if del_cuerpo and not entra["cuerpo"]:
        entra["cuerpo"] = {"tipo": "JSON", "campos": [{"nombre": n, "tipo": ""} for n in del_cuerpo], "conocido": True}
    modelo = re.search(r"response_model\s*=\s*(?:List\[)?(\w+)", lineas[linea - 1] if 0 < linea <= len(lineas) else "")
    respuesta = _PY_JSONIFY.search(bloque)
    if modelo and modelo.group(1) in clases:
        sale = _objeto(modelo.group(1), clases)
    elif respuesta:
        sale = {"tipo": "JSON", "campos": [{"nombre": c, "tipo": ""} for c in _claves_objeto(respuesta.group(1))], "conocido": True}
    elif "render_template(" in bloque:
        sale = {"tipo": "Página HTML", "campos": [], "conocido": True, "pagina": True}
    else:
        sale = {"tipo": "", "campos": [], "conocido": False}
    return {"entra": entra, "sale": sale, "fuente": "codigo"}


def campos_de_endpoints(raiz: Path, endpoints: list[Endpoint], clases: dict) -> list[dict]:
    """Para cada endpoint encontrado en el código: datos que entran y que salen."""
    textos: dict[str, str | None] = {}
    resultado = []
    for e in endpoints:
        if e.origen == "OpenAPI" or e.linea <= 0:
            continue
        if e.archivo not in textos:
            textos[e.archivo] = _leer(raiz, e.archivo)
        texto = textos[e.archivo]
        if not texto:
            continue
        if e.origen == "Spring":
            campos = _campos_spring(texto, e.linea, clases)
        elif e.origen in ("Express",):
            campos = _campos_express(texto, e.linea, e.ruta)
        elif e.origen in ("Flask", "FastAPI"):
            campos = _campos_python(texto, e.linea, e.ruta, clases, e.origen)
        else:
            campos = {}
        if campos:
            resultado.append({"metodo": e.metodo, "ruta": e.ruta, "archivo": e.archivo, "linea": e.linea, **campos})
    return resultado


# ------------------------------------------------------------------------------------------------- evidencias

EVIDENCIAS = [
    ("hash_claves", re.compile(r"\b(BCryptPasswordEncoder|Argon2PasswordEncoder|Pbkdf2PasswordEncoder|SCryptPasswordEncoder|"
                               r"bcrypt\.(?:hash|genSalt)|argon2\.hash|passlib|generate_password_hash|make_password|"
                               r"password_hash\()")),
    ("gestor_secretos", re.compile(r"\b(SecretManagerServiceClient|SecretsManagerClient|AWSSecretsManager|secretmanager\.|"
                                   r"VaultTemplate|hvac\.Client|@Value\(\"\$\{[^}]*(?:secret|password|key|token)[^}]*\}\"\))", re.I)),
    ("https", re.compile(r"""['"]https://[\w.-]+""")),
    ("http_plano", re.compile(r"""['"]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\{)[\w.-]+""")),
    ("cookie_segura", re.compile(r"\b(httpOnly\s*[:=]\s*true|setHttpOnly\(true\)|HttpOnly)", re.I)),
    ("cifrado", re.compile(r"\b(Cipher\.getInstance\(\"AES/GCM|AESGCM|Fernet\(|crypto\.createCipheriv\(\"aes-256-gcm)")),
    ("control_acceso", re.compile(r"(@PreAuthorize|@Secured|@RolesAllowed|hasRole\(|isAuthenticated\(\)|login_required|Depends\(get_current_user)")),
]
EXT_EVIDENCIA = (".java", ".kt", ".js", ".ts", ".jsx", ".tsx", ".py", ".go", ".cs", ".php", ".rb")
MAX_EVIDENCIAS_POR_CONTROL = 20


def buscar_evidencias(raiz: Path, rutas: list[str]) -> dict[str, list[dict]]:
    encontradas: dict[str, list[dict]] = defaultdict(list)
    for relativa in rutas:
        if not relativa.endswith(EXT_EVIDENCIA) or CARPETAS_PRUEBA.search(relativa) or "node_modules/" in relativa:
            continue
        texto = _leer(raiz, relativa)
        if not texto:
            continue
        for control, patron in EVIDENCIAS:
            if len(encontradas[control]) >= MAX_EVIDENCIAS_POR_CONTROL:
                continue
            m = patron.search(texto)
            if m:
                linea = texto.count("\n", 0, m.start()) + 1
                encontradas[control].append({"archivo": relativa, "linea": linea, "texto": m.group(0)[:120]})
    return dict(encontradas)


# ------------------------------------------------------------------------------------------------- fragmentos

_SECRETO_EN_LINEA = re.compile(r"""(['"])([A-Za-z0-9+/=_\-.:@!#$%^&*]{8,})\1""")
_ASIGNACION_SECRETA = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|clave)")


def tapar(linea: str) -> str:
    """Tapa valores entre comillas en líneas que parecen tener secretos: deja los 4 primeros caracteres."""
    return _SECRETO_EN_LINEA.sub(lambda m: f"{m.group(1)}{m.group(2)[:4]}{'*' * 8}{m.group(1)}", linea)


def fragmentos(raiz: Path, hallazgos: list) -> dict[str, dict]:
    """Unas líneas de código alrededor de cada hallazgo de código. Clave: "archivo:línea"."""
    salida: dict[str, dict] = {}
    textos: dict[str, list[str] | None] = {}
    for h in hallazgos:
        if len(salida) >= LIMITE_FRAGMENTOS:
            break
        if h.linea <= 0 or h.tipo == "sca" or not h.archivo:
            continue
        clave = f"{h.archivo}:{h.linea}"
        if clave in salida:
            continue
        if h.archivo not in textos:
            texto = _leer(raiz, h.archivo)
            textos[h.archivo] = texto.splitlines() if texto else None
        lineas = textos[h.archivo]
        if not lineas or h.linea > len(lineas):
            continue
        desde = max(1, h.linea - LINEAS_CONTEXTO)
        hasta = min(len(lineas), h.linea + LINEAS_CONTEXTO)
        secreto = h.tipo == "secreto" or "secret" in h.regla.lower() or "hardcoded" in h.regla.lower()
        texto = []
        for n in range(desde, hasta + 1):
            linea = lineas[n - 1][:240]
            if secreto or _ASIGNACION_SECRETA.search(linea):
                linea = tapar(linea)
            texto.append([n, linea])
        salida[clave] = {"lineas": texto, "marcada": h.linea}
    return salida


# ------------------------------------------------------------------------------------------------- todo junto


def leer_estructura(raiz: Path, rutas: list[str], endpoints: list[Endpoint]) -> dict:
    clases = indexar_clases(raiz, rutas)
    return {
        "version": 1,
        "partes": detectar_partes(rutas),
        "campos": campos_de_endpoints(raiz, endpoints, clases),
        "evidencias": buscar_evidencias(raiz, rutas),
    }
