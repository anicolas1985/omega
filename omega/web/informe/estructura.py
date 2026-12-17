"""Lectura del código del repo para entender su estructura: se hace al procesar el escaneo, mientras el código está.

Produce extra/estructura.json con:
  - partes: las piezas del repo (aplicación, frontend, herramientas, pruebas, infraestructura) según sus manifiestos;
  - campos: qué datos entran y salen de cada endpoint (lectura estática, por framework);
  - evidencias: indicios de controles presentes en el código (hash de claves, HTTPS, gestor de secretos);
y extra/fragmentos.json con unas líneas de código alrededor de cada hallazgo (los secretos se tapan).

Todo es lectura estática y heurística: lo que no se puede saber leyendo el código queda como desconocido.
"""
from __future__ import annotations

import json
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
    from zipfile import ZipFile
    if isinstance(raiz, ZipFile):
        try:
            member = raiz.getinfo(relativa)
        except KeyError:
            return None
        if member.is_dir() or member.file_size > LIMITE_BYTES:
            return None
        return raiz.read(member).decode("utf-8", "replace")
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


# clave = valor, clave: valor o "clave": "valor", cuando la clave tiene nombre de secreto. El valor puede no tener comillas.
# El patrón arranca en la palabra clave: un prefijo `[\w.\-]*` vuelve cuadrático el costo en una línea larga sin
# separador (`"x" * 16000 + "="`). El sufijo se acota a 128 caracteres para que muchas palabras clave seguidas
# (`"password" * 2000`) no repitan el recorrido. El prefijo queda fuera de la coincidencia y la sustitución no lo toca.
_CLAVE_SECRETA = re.compile(r"""(?i)((?:pass(?:word|wd)?|pwd|secret|token|key|credential|clave|auth)"""
                            r"""[\w.\-]{0,128}+["']?\s*[:=]\s*)(?:(["'])([^"'\n]{4,})\2|([^\s"',;<>]{6,}))""")
# En un fragmento de un hallazgo de secreto: cualquier valor largo puede ser el secreto (hashes, base64, URLs con token).
# Lo que va antes de ":" o "=" es el nombre de una clave, no un valor: no se tapa. {16,}+ no retrocede, así una clave
# larga no queda tapada a medias.
_VALOR_LARGO = re.compile(r"[A-Za-z0-9+/_\-.$~]{16,}+(?:={1,2}(?!\w))?+(?!\s*[:=])")
_ENTRE_COMILLAS = re.compile(r"""(['"])([^'"\n]{8,})\1""")
# Contraseña dentro de una URL (esquema://usuario:clave@host): cadenas de conexión a bases, colas, repositorios Git.
# Se tapa entera, aunque sea corta: dejar los primeros caracteres de una clave corta revela la mitad.
# El esquema se busca solo desde el comienzo de cada tramo de caracteres de esquema (antes era `\b`, cuadrático con
# `"a." * 8000`) y con la condición de que tenga alguna letra.
_CREDENCIAL_URL = re.compile(r"""(?i)(?<![a-z0-9+.\-])((?=[0-9+.\-]*[a-z])[a-z0-9+.\-]*+://[^\s/:@'"]*:)([^\s/@'"]+)(@)""")


# Una ruta de archivo (carpeta/archivo.ext) no es un secreto aunque sea larga: se deja a la vista.
_ES_RUTA = re.compile(r"(?:[\w.\-]+/)+[\w.\-]+\.[A-Za-z][A-Za-z0-9]{0,5}")


def _parece_valor(texto: str) -> bool:
    if _ES_RUTA.fullmatch(texto):
        return False
    clases = (any(c.islower() for c in texto) + any(c.isupper() for c in texto) + any(c.isdigit() for c in texto)
              + any(not c.isalnum() for c in texto))
    return clases >= 2 or len(texto) >= 32


def _tapar_clave(m: re.Match) -> str:
    comilla, valor = (m.group(2), m.group(3)) if m.group(3) is not None else ("", m.group(4))
    if "*" * 8 in valor:
        return m.group(0)
    return f"{m.group(1)}{comilla}{valor[:4]}{'*' * 8}{comilla}"


def tapar(linea: str, todo: bool = False) -> str:
    """Tapa lo que puede ser un secreto y deja los 4 primeros caracteres.

    Siempre: la contraseña de una URL (usuario:clave@host), valores entre comillas largos y el valor de cualquier clave
    con nombre de secreto (con o sin comillas).
    Con todo=True (fragmentos de hallazgos de secretos): además, cualquier valor largo de la línea, aunque no tenga
    comillas ni clave, como un hash en un volcado o un token dentro de una URL.
    """
    linea = _CREDENCIAL_URL.sub(lambda m: f"{m.group(1)}{'*' * 8}{m.group(3)}", linea)
    linea = _SECRETO_EN_LINEA.sub(lambda m: f"{m.group(1)}{m.group(2)[:4]}{'*' * 8}{m.group(1)}", linea)
    linea = _CLAVE_SECRETA.sub(_tapar_clave, linea)
    if todo:
        linea = _ENTRE_COMILLAS.sub(lambda m: f"{m.group(1)}{m.group(2)[:4]}{'*' * 8}{m.group(1)}"
                                    if "*" * 8 not in m.group(2) else m.group(0), linea)
        linea = _VALOR_LARGO.sub(lambda m: f"{m.group(0)[:4]}{'*' * 8}" if _parece_valor(m.group(0)) else m.group(0), linea)
    return linea


def tapar_titulo(titulo: str, tipo: str, regla: str) -> str:
    """Algunas reglas arman el mensaje con el valor encontrado ("Secrets (dGhp…) should not be stored…")."""
    return tapar(titulo, True) if es_secreto(tipo, regla) else titulo


def valores_secretos(texto: str) -> set[str]:
    """Los valores de una línea donde se encontró un secreto: lo que hay que tapar si aparece en otro lado.

    Si la línea tiene valores entre comillas o de la forma clave = valor, son esos; si no tiene ninguno (un hash suelto en
    un volcado, por ejemplo), cualquier valor largo de la línea."""
    estructurados = [m.group(2) for m in _ENTRE_COMILLAS.finditer(texto)]
    estructurados += [m.group(3) if m.group(3) is not None else m.group(4) for m in _CLAVE_SECRETA.finditer(texto)]
    valores = set(estructurados) if estructurados else {v for v in _VALOR_LARGO.findall(texto) if _parece_valor(v)}
    return {v for v in valores if len(v) >= 8 and "*" * 8 not in v}


def es_secreto(tipo: str, regla: str) -> bool:
    regla = regla.lower()
    return tipo == "secreto" or "secret" in regla or "hardcoded" in regla or "private" in regla and "key" in regla


def lineas_secretas(hallazgos: list) -> dict[str, set[int]]:
    """Por archivo, las líneas donde alguna herramienta encontró un secreto."""
    salida: dict[str, set[int]] = {}
    for h in hallazgos:
        if h.linea > 0 and h.archivo and es_secreto(h.tipo, h.regla):
            salida.setdefault(h.archivo, set()).add(h.linea)
    return salida


def tapar_valores(linea: str, valores: list[str]) -> str:
    """Tapa cada valor conocido como secreto donde aparezca (valores ordenados del más largo al más corto)."""
    for v in valores:
        if v in linea:
            linea = linea.replace(v, f"{v[:4]}{'*' * 8}")
    return linea


def _valores_guardados(fragmentos: dict, secretas: dict[str, set[int]]) -> list[str]:
    """Los valores de las líneas secretas que quedaron guardadas sin tapar (fragmentos anteriores a 1.5.0)."""
    valores: set[str] = set()
    for clave, f in (fragmentos or {}).items():
        lineas_archivo = secretas.get(clave.rsplit(":", 1)[0], set())
        for n, t in (f.get("lineas", []) if isinstance(f, dict) else []):
            if n in lineas_archivo:
                valores |= valores_secretos(str(t))
    return sorted(valores, key=len, reverse=True)


def tapar_fragmento(fragmento: dict | None, todo: bool, secretas: set[int] | frozenset = frozenset(),
                    valores: list[str] | tuple = ()) -> dict | None:
    """Vuelve a tapar un fragmento. Las líneas con un secreto encontrado se tapan enteras aunque el fragmento sea de
    otro hallazgo (uno de IaC dos líneas más arriba, por ejemplo). Sirve también para los fragmentos ya guardados por
    escaneos anteriores a 1.5.0, que se tapaban con reglas más flojas."""
    if not isinstance(fragmento, dict):
        return fragmento
    # El tapado completo va en la línea del hallazgo (si es de un secreto) y en las líneas donde se encontró un secreto;
    # en las de alrededor, solo valores entre comillas, de claves con nombre de secreto y los secretos ya conocidos.
    marcada = fragmento.get("marcada")
    return {**fragmento, "lineas": [[n, tapar(tapar_valores(str(t), list(valores)), (todo and n == marcada) or n in secretas)]
                                    for n, t in fragmento.get("lineas", [])]}


def retapar_modelo(modelo: object, hallazgos: list, fragmentos: dict) -> object:
    """Recorre el modelo de los diagramas (analisis.json) y vuelve a tapar cada fragmento que lleva adentro."""
    secretas = lineas_secretas(hallazgos)
    valores = _valores_guardados(fragmentos, secretas)
    archivo_de = {json.dumps(f.get("lineas"), ensure_ascii=False): clave.rsplit(":", 1)[0]
                  for clave, f in (fragmentos or {}).items() if isinstance(f, dict)}

    def recorrer(x: object) -> None:
        if isinstance(x, dict):
            if isinstance(x.get("titulo"), str) and ("regla" in x or "tipo" in x):
                x["titulo"] = tapar_titulo(x["titulo"], str(x.get("tipo") or ""), str(x.get("regla") or x.get("id") or ""))
            if isinstance(x.get("urgentes"), list):
                x["urgentes"] = [tapar(u, True) if isinstance(u, str) else u for u in x["urgentes"]]
            for clave in ("fragmento", "frag"):
                f = x.get(clave)
                if isinstance(f, dict):
                    archivo = f.get("archivo") or x.get("archivo") or archivo_de.get(json.dumps(f.get("lineas"), ensure_ascii=False), "")
                    x[clave] = tapar_fragmento(f, False, secretas.get(archivo, frozenset()), valores)
            for valor in x.values():
                recorrer(valor)
        elif isinstance(x, list):
            for valor in x:
                recorrer(valor)

    recorrer(modelo)
    return modelo


def fragmentos(raiz: Path, hallazgos: list) -> dict[str, dict]:
    """Unas líneas de código alrededor de cada hallazgo de código. Clave: "archivo:línea"."""
    salida: dict[str, dict] = {}
    textos: dict[str, list[str] | None] = {}
    secretas = lineas_secretas(hallazgos)
    # Presidio no persiste los valores, pero otros hallazgos en la misma ventana
    # de código podrían exhibirlos. Se tapan TODAS las líneas que contienen PII.
    lineas_pii: dict[str, set[int]] = defaultdict(set)
    for h in hallazgos:
        if (h.regla.startswith("PRESIDIO_") or h.tipo == "datos") and h.archivo and h.linea > 0:
            lineas_pii[h.archivo].add(h.linea)
    # Los valores encontrados como secretos se tapan también donde aparezcan en otras líneas u otros archivos.
    valores: set[str] = set()
    for archivo, numeros in secretas.items():
        texto_archivo = _leer(raiz, archivo)
        if texto_archivo:
            todas = texto_archivo.splitlines()
            for n in numeros:
                if n <= len(todas):
                    valores |= valores_secretos(todas[n - 1][:4000])
    ordenados = sorted(valores, key=len, reverse=True)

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
        secreto = es_secreto(h.tipo, h.regla)
        texto = []
        for n in range(desde, hasta + 1):
            # Primero se tapa y después se corta: cortar antes podía dejar un valor sin su comilla de cierre, y sin tapar.
            if n in lineas_pii.get(h.archivo, ()):
                # No basta el enmascaramiento de secretos: email, DNI y CBU
                # no necesariamente coinciden con sus patrones.
                texto.append([n, "[LÍNEA CON PII OCULTA]"])
                continue
            completo = (secreto and n == h.linea) or n in secretas.get(h.archivo, ())
            texto.append([n, tapar(tapar_valores(lineas[n - 1], ordenados), completo)[:240]])
        salida[clave] = {"lineas": texto, "marcada": h.linea, "archivo": h.archivo}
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

