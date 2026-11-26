"""Modelo de las cuatro vistas de la página de diagramas de un escaneo.

  1. Partes del repo y con qué servicios hablan (con sus hallazgos).
  2. Qué dependencia actualizar primero (acciones ordenadas, producción aparte de desarrollo).
  3. Cómo viajan los datos sensibles y si tienen el nivel de protección que corresponde.
  4. Endpoints: qué datos entran, qué salen, a qué terceros van y qué riesgos tienen.

Se arma solo con archivos del escaneo (no necesita el código), así sirve también para escaneos viejos:
lo que falta (por ejemplo extra/estructura.json en escaneos anteriores a 1.3.0) queda como desconocido.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import PurePosixPath

from .contrato import normalizar_ruta
from .endpoints import Endpoint
from .estructura import CARPETAS_PRUEBA, detectar_partes, parte_de
from .modelo import Hallazgo

ORDEN_P = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4, "": 5}
GRAVES = ("P0", "P1", "P2")

# ------------------------------------------------------------------------------------------------- categorías de datos

CATEGORIAS = {
    "credencial": ("Contraseñas", "Crítico", "claves de usuarios"),
    "token": ("Tokens de sesión", "Crítico", "tokens, JWT, API keys de usuarios"),
    "tarjeta": ("Tarjetas", "Crítico", "número, CVV, vencimiento"),
    "secreto": ("Secretos y claves del sistema", "Crítico", "claves de nube, contraseñas de bases, llaves privadas"),
    "financiero": ("Datos financieros", "Alto", "cuentas, CBU, saldos"),
    "personal": ("Datos personales", "Alto", "nombre, documento, dirección, teléfono, usuario"),
    "email": ("Email", "Medio", "dirección de correo"),
    # Privado OSS entrega flujos con identificadores saneados, no el tipo concreto de dato.
    "sin_clasificar": ("Datos por clasificar", "Por clasificar", "flujos sin tipo de dato verificable"),
}
CONTROLES = ("viajar", "guardar", "codigo", "logs", "acceso", "terceros")
NOMBRE_CONTROL = {"viajar": "Al viajar", "guardar": "Al guardar", "codigo": "En el código", "logs": "En logs",
                  "acceso": "Quién accede", "terceros": "Terceros"}
# Requisitos por defecto: (control, texto). Lo que no figura para una categoría, no aplica.
REQUISITOS = {
    "credencial": [("viajar", "Viaja solo por HTTPS"), ("guardar", "Se guarda con hash (bcrypt o argon2), nunca legible"),
                   ("logs", "Nunca aparece en logs"), ("acceso", "Nunca se devuelve en una respuesta"),
                   ("terceros", "Nunca va a terceros")],
    "token": [("viajar", "Viaja solo por HTTPS"), ("guardar", "Se guarda donde los scripts no lo lean (cookie HttpOnly)"),
              ("codigo", "La clave de firma no está en el código"), ("logs", "Nunca aparece en logs ni en la consola"),
              ("terceros", "Nunca va a terceros")],
    "tarjeta": [("viajar", "Viaja solo por HTTPS"), ("guardar", "Se guarda cifrada o tokenizada"),
                ("codigo", "No hay números reales escritos en el código"),
                ("logs", "Nunca aparece en logs"), ("acceso", "En respuestas, solo enmascarada"),
                ("terceros", "Solo va al procesador de pagos")],
    "secreto": [("codigo", "Nunca escrito en el código ni en archivos del repo"),
                ("guardar", "Se lee de un gestor de secretos o variables del entorno")],
    "financiero": [("viajar", "Viaja solo por HTTPS"), ("codigo", "No hay datos reales escritos en el código"), ("acceso", "Cada usuario ve solo lo suyo"),
                   ("guardar", "Cifrado al guardar"), ("logs", "No aparece en logs"), ("terceros", "Va a terceros solo si hace falta")],
    "personal": [("acceso", "Cada usuario ve solo lo suyo"), ("guardar", "Cifrado al guardar"),
                 ("logs", "No aparece en logs"), ("terceros", "Va a terceros solo si hace falta")],
    "email": [("viajar", "Viaja solo por HTTPS"), ("terceros", "No va a herramientas de terceros"),
              ("logs", "En logs, solo si el acceso a los logs está restringido")],
    "sin_clasificar": [],  # Sin tipo concreto no se pueden asignar requisitos de protección.
}
# La ausencia de un hallazgo NO demuestra cumplimiento de un control.
# Incluso un motor exitoso puede no cubrir todo el programa, la configuración o la infraestructura.
NUNCA = {"logs", "terceros", "codigo"}

CATEGORIA_PRESIDIO = {
    "EMAIL_ADDRESS": "email", "PHONE_NUMBER": "personal",
    "CREDIT_CARD": "tarjeta", "AR_CUIT": "personal",
    "AR_CBU": "financiero", "AR_DNI": "personal",
}

def categoria_hallazgo_dato(h: Hallazgo) -> str | None:
    """Clasificación por identificador del hallazgo sin extraer ni almacenar el valor detectado."""
    if h.regla.startswith("PRESIDIO_"):
        return CATEGORIA_PRESIDIO.get(h.regla.removeprefix("PRESIDIO_"))
    if h.regla.startswith("PRIVADO_"):
        return "sin_clasificar"  # El puente borra intencionalmente sourceId y dato original.
    if h.tipo == "secreto":
        return "secreto"
    if h.tipo in ("datos", "privacidad"):
        return _categoria_por_texto(f"{h.regla} {h.titulo}") or "sin_clasificar"
    return None

_CAMPO = [
    ("credencial", re.compile(r"(^|_)(pass(word|wd)?|pwd|contrase|clave|passphrase|pin)($|_)|password|contrasena", re.I)),
    ("tarjeta", re.compile(r"credit.?card|card.?(number|num|no)\b|^card$|tarjeta|\bcvv\b|\bcvc\b|^pan$|card.?expir", re.I)),
    ("token", re.compile(r"token|jwt|bearer|session|api_?key|refresh", re.I)),
    ("email", re.compile(r"e_?mail|correo", re.I)),
    ("financiero", re.compile(r"\biban\b|\bcbu\b|bank.?account|account.?(number|num)\b|cuenta.?bancaria|nro.?cuenta|saldo|"
                              r"\bbalance\b|salary|sueldo", re.I)),
    ("personal", re.compile(r"(first|last|full|user)_?name|nombre|apellido|dni|documento|cuit|cuil|ssn|passport|"
                            r"address|direccion|phone|telefono|celular|birth|nacimiento|^username$|^usuario$|gender|genero", re.I)),
]
_BEARER = [
    ("credencial", re.compile(r"password", re.I)), ("email", re.compile(r"email", re.I)),
    ("tarjeta", re.compile(r"card|payment", re.I)), ("financiero", re.compile(r"bank|financial|account|income", re.I)),
    ("token", re.compile(r"token|session|api key", re.I)),
]


def categoria_campo(nombre: str) -> str | None:
    for categoria, patron in _CAMPO:
        if patron.search(nombre):
            return categoria
    return None


def categoria_bearer(tipo: dict) -> str | None:
    nombre = str(tipo.get("name", ""))
    for categoria, patron in _BEARER:
        if patron.search(nombre):
            return categoria
    grupos = " ".join(map(str, tipo.get("category_groups") or []))
    if "Personal Data" in grupos or "PII" in grupos:
        return "personal"
    return None


# ------------------------------------------------------------------------------------------------- qué es cada hallazgo

# (patrón sobre regla y título, categoría o None, control o None, qué es, cómo arreglarlo)
EXPLICACIONES = [
    (r"pan-hardcodeado", "tarjeta", "codigo", "Hay un número de tarjeta escrito en el código.",
     "Sacarlo del código; para pruebas, usar números de prueba del procesador."),
    (r"cbu-hardcodeado", "financiero", "codigo", "Hay un CBU escrito en el código.", "Sacarlo del código o reemplazarlo por uno ficticio."),
    (r"hard.?coded|hardcode|secret-?key|aws-access|private-?key|api.?key|high.?entropy|generic-api|CKV_SECRET|gitleaks|token-en-c",
     "secreto", "codigo", "Hay una clave o secreto escrito en el código o en un archivo del repo. Queda en el historial de git: "
     "cualquiera con acceso al repo puede usarlo.", "Revocar el secreto ya mismo, sacarlo del repo y leerlo de un gestor de "
     "secretos o de una variable del entorno."),
    (r"jwt.*(secret|hardcoded|none)|jwt-hardcode", "token", "codigo", "La clave para firmar los tokens está en el código: "
     "cualquiera con el repo puede fabricar tokens válidos.", "Leer la clave de un gestor de secretos y cambiarla."),
    (r"log.*(password|secret|credential|token|sensitive|pii|dato-sensible)|log-dato-sensible|log-request-completo|logging.*sensitive",
     None, "logs", "Se escribe un dato sensible en un log. Quien tenga acceso a los logs lo puede ver.",
     "Sacar ese dato del mensaje de log, o enmascararlo."),
    (r"localstorage|sessionstorage", "token", "guardar", "Se guarda un dato sensible en el almacenamiento del navegador, donde "
     "cualquier script de la página lo puede leer.", "Usar una cookie HttpOnly y Secure."),
    (r"cookie.*(httponly|secure|samesite)|missing-(httponly|secure)", "token", "guardar",
     "La cookie no tiene las marcas que impiden que la lean scripts o que viaje sin cifrar.", "Agregar HttpOnly, Secure y SameSite."),
    (r"plaintext.?password|password.*(store|plain)|unsalted|weak.?password.?hash",
     "credencial", "guardar", "Se usa un hash débil o ninguno para guardar claves.", "Usar bcrypt o argon2."),
    (r"md5|sha-?1\b|weak.?hash|insecure-hash", None, None, "Se usa un algoritmo de hash débil (MD5 o SHA-1). Si se usa para "
     "claves o firmas, se puede romper.", "Usar SHA-256 o más; para claves de usuarios, bcrypt o argon2."),
    (r"http://|insecure.?transport|cleartext|unencrypted|plain.?http|tls|ssl|certificate|verify\s*=\s*false|insecure.?request",
     None, "viajar", "Algo viaja sin cifrar o sin verificar el certificado.", "Usar HTTPS y verificar certificados."),
    (r"token-en-url|in.?url|query.?string.*(token|password)", "token", "viajar", "Se manda una credencial o token en la URL: "
     "queda en logs, historial y proxies.", "Mandarlo en un encabezado o en el cuerpo del pedido."),
    (r"idor|insecure.?direct|missing.?authoriz|access.?control|authorization|broken.?access|csrf",
     None, "acceso", "Falta un control que verifique que quien pide tiene permiso sobre ese dato.",
     "Verificar en el servidor que el dato pertenece al usuario o que tiene el rol necesario."),
    (r"third.?part|analytics|sentry|datadog|segment|mixpanel|newrelic|_leak|exfiltrat", None, "terceros",
     "Un dato sensible se manda a un servicio de terceros.", "Mandar solo lo necesario, anonimizado si se puede."),
    (r"xss|innerhtml|dangerouslysetinnerhtml|html.?inject|unescaped", None, None, "Se arma HTML con datos que vienen de "
     "afuera sin limpiarlos (XSS): se puede ejecutar código en el navegador de otro usuario.",
     "Escapar el texto o usar textContent; no armar HTML a mano con datos del usuario."),
    (r"sql.?inject|sqli|tainted.?sql|formatted.?sql|string.?concat.*query", None, None, "Se arma una consulta SQL pegando texto "
     "que viene de afuera: se puede leer o modificar la base.", "Usar consultas parametrizadas."),
    (r"command.?inject|os.?command|exec\(|subprocess.*shell|runtime\.exec", None, None, "Se ejecuta un comando del sistema con "
     "datos que vienen de afuera.", "Evitar el shell y validar los argumentos contra una lista permitida."),
    (r"path.?travers|directory.?travers|zip.?slip", None, None, "Se arma una ruta de archivo con datos de afuera: se pueden leer "
     "archivos fuera de la carpeta esperada.", "Normalizar la ruta y verificar que quede dentro de la carpeta permitida."),
    (r"ssrf|server.?side.?request", None, None, "El servidor hace pedidos a una dirección que puede elegir un atacante.",
     "Permitir solo destinos de una lista fija."),
    (r"deserializ|pickle|yaml\.load|objectinputstream", None, None, "Se convierten datos de afuera en objetos sin control: "
     "puede terminar ejecutando código.", "Usar formatos seguros (JSON) o una lista de clases permitidas."),
    (r"open.?redirect|unvalidated.?redirect", None, None, "Se redirige a una dirección que viene en el pedido: sirve para "
     "mandar a la víctima a una página falsa.", "Permitir solo rutas internas o una lista fija."),
    # zizmor (workflows de GitHub Actions)
    (r"zizmor/template-injection", None, None, "El workflow mete en un script datos que controla quien abre un PR o un "
     "issue (título, rama, cuerpo): con eso puede ejecutar comandos en el CI, con sus permisos y secretos.",
     "Pasar esos datos al script por variables de entorno (env:) en lugar de ${{ }} dentro de run:."),
    (r"zizmor/unpinned-uses|zizmor/unpinned-images", None, None, "El workflow usa una acción o imagen por etiqueta (@v4, "
     ":latest): si alguien la altera, el CI corre su código.", "Fijarla por hash (uses: dueño/acción@<sha> # v4)."),
    (r"zizmor/excessive-permissions|zizmor/undocumented-permissions", None, None, "El token del workflow tiene más "
     "permisos de los necesarios: un paso comprometido puede modificar el repo o publicar.",
     "Declarar permissions: contents: read arriba y dar escritura solo al job que la necesita."),
    (r"zizmor/artipacked", None, None, "El checkout deja guardada la credencial de git en la carpeta, y puede terminar "
     "dentro de un artefacto publicado.", "Agregar persist-credentials: false al paso de checkout."),
    (r"zizmor/dangerous-triggers", None, None, "El workflow corre con disparadores (pull_request_target, workflow_run) "
     "que dan permisos y secretos a código que viene de afuera.", "Usar pull_request, o no hacer checkout del código del PR."),
    (r"zizmor/cache-poisoning", None, None, "Un workflow que publica versiones usa una caché que otro workflow puede "
     "envenenar.", "Desactivar la caché en los workflows que publican."),
    (r"zizmor/", None, None, "El workflow de GitHub Actions tiene una configuración insegura.",
     "Corregirla como indica la documentación de zizmor para esta regla (docs.zizmor.sh/audits)."),
    # GuardDog (código malicioso)
    (r"guarddog/threat-process-download-exec|guarddog/threat-setup-network-in-install", None, None,
     "El código baja algo de internet y lo ejecuta, o se conecta a la red al instalarse: es lo que hacen los paquetes "
     "maliciosos.", "Revisar quién agregó ese código y para qué. Si no tiene explicación, tratarlo como un incidente."),
    (r"guarddog/threat-network-exfil|guarddog/threat-network-reverse-shell|guarddog/threat-network-dns-exfil", None, None,
     "El código manda información afuera o abre una conexión de control remoto.",
     "Revisar el código y su historial de cambios; si no tiene explicación, tratarlo como un incidente."),
    (r"guarddog/threat-runtime-obfuscation", None, None, "El código está ofuscado o arma y ejecuta código escondido, algo "
     "típico para ocultar comportamiento malicioso.", "Revisar qué hace ese código una vez decodificado."),
    (r"guarddog/", None, None, "GuardDog encontró un patrón típico de paquetes maliciosos.",
     "Revisar el código señalado y su historial de cambios; si no tiene explicación, tratarlo como un incidente."),
    (r"eval|new function|code.?inject", None, None, "Se ejecuta como código un texto que puede venir de afuera.",
     "Usar JSON.parse o una alternativa que no ejecute código."),
    (r"random|insecure.?rand|math\.random|weak.?random", None, None, "Se usan números al azar predecibles donde hace falta "
     "que no se puedan adivinar.", "Usar el generador criptográfico del lenguaje."),
    (r"cors|access-control-allow-origin", None, "acceso", "La configuración CORS permite que cualquier sitio use la API con la "
     "sesión del usuario.", "Permitir solo los orígenes propios."),
]
_EXPL = [(re.compile(p, re.I), c, k, q, a) for p, c, k, q, a in EXPLICACIONES]
EXPL_TIPO = {
    "sca": ("Una dependencia tiene una vulnerabilidad conocida.", "Actualizar a la versión que la corrige."),
    "iac": ("Una configuración de infraestructura o del pipeline no sigue una buena práctica de seguridad.",
            "Ajustar la configuración como indica la regla."),
    "secreto": (EXPLICACIONES[0][3], EXPLICACIONES[0][4]),
}


def explicar(h: Hallazgo) -> dict:
    texto = f"{h.regla} {h.titulo}"
    for patron, categoria, control, que, arreglo in _EXPL:
        if patron.search(texto):
            return {"que": que, "arreglo": arreglo, "categoria": categoria, "control": control}
    if h.tipo == "sca" and h.paquete:
        corregida = f" Actualizar {h.paquete} a {h.version_corregida}." if h.version_corregida else " Todavía no hay versión que lo corrija."
        return {"que": f"{h.paquete} {h.version} tiene una vulnerabilidad conocida ({h.cve or h.regla}).",
                "arreglo": corregida.strip(), "categoria": None, "control": None}
    que, arreglo = EXPL_TIPO.get(h.tipo, ("", ""))
    return {"que": que, "arreglo": arreglo, "categoria": "secreto" if h.tipo == "secreto" else None,
            "control": "codigo" if h.tipo == "secreto" else None}


def herramienta(h: Hallazgo) -> str:
    return " · ".join(t.capitalize() if t != "osv-scanner" else "OSV" for t in h.herramientas)


def ficha_hallazgo(h: Hallazgo, fragmentos: dict) -> dict:
    e = explicar(h)
    return {"p": h.prioridad, "titulo": h.titulo, "regla": h.regla, "archivo": h.archivo, "linea": h.linea,
            "herramienta": herramienta(h), "que": e["que"], "arreglo": e["arreglo"], "cve": h.cve, "tipo": h.tipo,
            "paquete": h.paquete, "version": h.version, "version_corregida": h.version_corregida,
            "fragmento": fragmentos.get(f"{h.archivo}:{h.linea}")}


def _ordenar(hs: list[Hallazgo]) -> list[Hallazgo]:
    return sorted(hs, key=lambda h: (ORDEN_P.get(h.prioridad, 5), h.archivo, h.linea))


# ------------------------------------------------------------------------------------------------- 1. partes

ARCHIVOS_LOCK = re.compile(r"(go\.sum|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|pom\.xml|"
                           r"build\.gradle|go\.mod|requirements.*\.txt|Gemfile\.lock|composer\.lock)$")


def _servicios(dataflow: dict | None) -> list[dict]:
    if not isinstance(dataflow, dict):
        return []
    servicios = []
    for c in dataflow.get("components") or []:
        if not isinstance(c, dict) or not c.get("name"):
            continue
        lugares = [l for l in c.get("locations") or [] if isinstance(l, dict) and l.get("filename")]
        en_codigo = [l for l in lugares if not ARCHIVOS_LOCK.search(str(l["filename"]))]
        servicios.append({"nombre": str(c["name"]), "tipo": str(c.get("sub_type") or c.get("type") or ""),
                          "en_codigo": bool(en_codigo),
                          "archivos": sorted({str(l["filename"]) for l in (en_codigo or lugares)})[:20]})
    return servicios


def _datos_por_archivo(dataflow: dict | None) -> dict[str, set[str]]:
    por_archivo: dict[str, set[str]] = defaultdict(set)
    if not isinstance(dataflow, dict):
        return por_archivo
    for tipo in dataflow.get("data_types") or []:
        if not isinstance(tipo, dict):
            continue
        categoria = categoria_bearer(tipo) or "sin_clasificar"
        for det in tipo.get("detectors") or []:
            for l in (det or {}).get("locations") or []:
                if isinstance(l, dict) and l.get("filename"):
                    por_archivo[str(l["filename"])].add(categoria)
    return por_archivo


def vista_partes(partes: list[dict], hallazgos: list[Hallazgo], endpoints: list[dict], servicios: list[dict],
                 datos_archivo: dict[str, set[str]], fragmentos: dict) -> dict:
    por_parte: dict[str, list[Hallazgo]] = defaultdict(list)
    for h in hallazgos:
        por_parte[parte_de(h.archivo, partes) if h.archivo else "otros"].append(h)
    salida = []
    conocidas = {p["id"] for p in partes}
    todas = partes + ([{"id": "otros", "carpeta": "", "lenguaje": "", "tipo": "otros", "nombre": "Sin ubicar",
                        "produccion": True}] if por_parte.get("otros") or (set(por_parte) - conocidas - {"otros"}) else [])
    for p in todas:
        hs = _ordenar(por_parte.get(p["id"], []))
        conteo = Counter(h.prioridad for h in hs)
        eps = [e for e in endpoints if parte_de(e["archivo"], partes) == p["id"]]
        conexiones: dict[str, set[str]] = defaultdict(set)
        for s in servicios:
            archivos_parte = [a for a in s["archivos"] if parte_de(a, partes) == p["id"]]
            if archivos_parte:
                for a in archivos_parte:
                    conexiones[s["nombre"]] |= datos_archivo.get(a, set())
                conexiones.setdefault(s["nombre"], set())
        salida.append({
            **p, "total": len(hs), "conteo": {k: conteo.get(k, 0) for k in ("P0", "P1", "P2", "P3", "P4")},
            "peor": hs[0].prioridad if hs else "", "endpoints": len(eps),
            "sin_documentar": sum(1 for e in eps if not e.get("documentado")),
            "servicios": [{"nombre": n, "datos": sorted(d), "en_codigo": next(s["en_codigo"] for s in servicios if s["nombre"] == n)}
                          for n, d in sorted(conexiones.items())],
            "hallazgos": [ficha_hallazgo(h, fragmentos) for h in hs[:300]], "hallazgos_ocultos": max(0, len(hs) - 300),
        })
    urgentes = [f"{h['titulo'][:110]} ({h['archivo']}:{h['linea']})" for p in salida for h in p["hallazgos"]
                if h["p"] in ("P0", "P1") and h["tipo"] != "sca"][:4]
    return {"partes": salida, "servicios": servicios, "urgentes": urgentes}


# ------------------------------------------------------------------------------------------------- 2. actualizar


def _version_clave(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", v.lstrip("v"))[:5])


def _grafo_sbom(sbom: dict | None) -> tuple[dict[str, str], dict[str, list[str]], set[str], set[str]]:
    """(ref → nombre, ref → padres, refs directas, refs solo de desarrollo)."""
    nombres, padres, directas, desarrollo = {}, defaultdict(list), set(), set()
    if not isinstance(sbom, dict):
        return nombres, padres, directas, desarrollo
    for c in sbom.get("components") or []:
        if isinstance(c, dict) and c.get("bom-ref"):
            nombres[c["bom-ref"]] = str(c.get("name") or "")
            propiedades = {str(p.get("name")): str(p.get("value")) for p in c.get("properties") or [] if isinstance(p, dict)}
            if c.get("scope") in ("optional", "excluded") or propiedades.get("cdx:npm:package:development") == "true":
                desarrollo.add(c["bom-ref"])
    raiz = ((sbom.get("metadata") or {}).get("component") or {}).get("bom-ref")
    for d in sbom.get("dependencies") or []:
        if not isinstance(d, dict):
            continue
        for hijo in d.get("dependsOn") or []:
            padres[hijo].append(d.get("ref"))
            if d.get("ref") == raiz:
                directas.add(hijo)
    return nombres, padres, directas, desarrollo


def _camino(paquete: str, nombres: dict, padres: dict, directas: set) -> list[str]:
    refs = [r for r, n in nombres.items() if n == paquete]
    if not refs:
        return []
    actual, camino, vistos = refs[0], [paquete], set()
    for _ in range(8):
        if actual in directas or actual not in padres:
            break
        vistos.add(actual)
        siguiente = next((p for p in padres[actual] if p in nombres and p not in vistos), None)
        if not siguiente:
            break
        camino.insert(0, nombres[siguiente])
        actual = siguiente
    return camino


def vista_actualizar(hallazgos: list[Hallazgo], sbom: dict | None, partes: list[dict]) -> dict:
    nombres, padres, directas, desarrollo = _grafo_sbom(sbom)
    refs_por_nombre = defaultdict(set)
    for r, n in nombres.items():
        refs_por_nombre[n].add(r)
    grupos: dict[tuple[str, str], list[Hallazgo]] = defaultdict(list)
    for h in hallazgos:
        if h.tipo == "sca" and h.paquete:
            grupos[(h.paquete, h.version)].append(h)
    acciones = []
    for (paquete, version), hs in grupos.items():
        corregidas = [h.version_corregida for h in hs if h.version_corregida]
        conteo = Counter(h.prioridad for h in hs)
        archivos = sorted({h.archivo for h in hs if h.archivo})
        parte = parte_de(archivos[0], partes) if archivos else ""
        es_dev = (any(CARPETAS_PRUEBA.search(a) for a in archivos)
                  or bool(refs_por_nombre[paquete]) and refs_por_nombre[paquete] <= desarrollo)
        camino = _camino(paquete, nombres, padres, directas)
        acciones.append({
            "paquete": paquete, "version": version,
            "corregida": max(corregidas, key=_version_clave) if corregidas else "",
            "conteo": {k: conteo.get(k, 0) for k in ("P0", "P1", "P2", "P3", "P4")}, "total": len(hs),
            "archivos": archivos[:3], "parte": parte, "desarrollo": es_dev,
            "directa": len(camino) <= 1 and bool(camino) and any(r in directas for r in refs_por_nombre[paquete]),
            "camino": camino, "cves": sorted({h.cve for h in hs if h.cve})[:20],
            "hallazgos": [{"p": h.prioridad, "id": h.cve or h.regla, "titulo": h.titulo[:200], "corregida": h.version_corregida}
                          for h in _ordenar(hs)[:30]],
        })
    clave = lambda a: (-(a["conteo"]["P0"] + a["conteo"]["P1"]), -a["conteo"]["P2"], -a["total"], a["paquete"])
    acciones.sort(key=clave)
    produccion = [a for a in acciones if not a["desarrollo"]]
    dev = [a for a in acciones if a["desarrollo"]]
    top3 = produccion[:3]
    return {
        "produccion": produccion[:20], "desarrollo": dev[:15],
        "resto": max(0, len(produccion) - 20) + max(0, len(dev) - 15),
        "total_produccion": sum(a["total"] for a in produccion), "total_desarrollo": sum(a["total"] for a in dev),
        "p1_top3": sum(a["conteo"]["P0"] + a["conteo"]["P1"] for a in top3),
        "p1_total": sum(a["conteo"]["P0"] + a["conteo"]["P1"] for a in acciones),
        "sin_camino": not nombres,
    }


# ------------------------------------------------------------------------------------------------- grafo de dependencias

LIMITE_NODOS_GRAFO = 150
PROFUNDIDAD_GRAFO = 4


def vista_dependencias(hallazgos: list[Hallazgo], sbom: dict | None) -> dict:
    """Árbol de dependencias desde las directas, con las vulnerables marcadas y primero.

    Cada nodo trae su peor prioridad y la de su subárbol, para ver qué directa arrastra el riesgo."""
    nombres, padres, directas, desarrollo = _grafo_sbom(sbom)
    if not nombres:
        return {"sin_sbom": True, "directas": [], "total": 0, "vulnerables": 0, "desarrollo": 0,
                "mostrados": 0, "recortado": False}
    version = {}
    for c in (sbom or {}).get("components") or []:
        if isinstance(c, dict) and c.get("bom-ref"):
            version[c["bom-ref"]] = str(c.get("version") or "")
    hijos: dict[str, list[str]] = defaultdict(list)
    for hijo, ps in padres.items():
        for p in ps:
            if hijo in nombres:
                hijos[p].append(hijo)
    por_paquete: dict[str, list[Hallazgo]] = defaultdict(list)
    for h in hallazgos:
        if h.tipo == "sca" and h.paquete:
            por_paquete[h.paquete].append(h)

    def peor(hs: list[Hallazgo]) -> str:
        return min((h.prioridad for h in hs if h.prioridad), key=lambda p: ORDEN_P[p], default="")

    mostrados = 0
    recortado = False

    def nodo(ref: str, nivel: int, camino: frozenset) -> dict:
        nonlocal mostrados, recortado
        mostrados += 1
        hs = por_paquete.get(nombres[ref], [])
        propio = peor(hs)
        hijos_vista = []
        if nivel < PROFUNDIDAD_GRAFO:
            candidatos = sorted({h for h in hijos.get(ref, []) if h not in camino}, key=lambda r: nombres[r])
            for h in candidatos:
                if mostrados >= LIMITE_NODOS_GRAFO:
                    recortado = True
                    break
                hijos_vista.append(nodo(h, nivel + 1, camino | {ref}))
        elif hijos.get(ref):
            recortado = True
        arrastra = min([propio, *(x["arrastra"] for x in hijos_vista)], key=lambda p: ORDEN_P.get(p, 5))
        hijos_vista.sort(key=lambda x: (ORDEN_P.get(x["arrastra"], 5), ORDEN_P.get(x["prioridad"], 5), x["nombre"]))
        return {"nombre": nombres[ref], "version": version.get(ref, ""), "prioridad": propio, "arrastra": arrastra,
                "hallazgos": len(hs), "desarrollo": ref in desarrollo, "hijos": hijos_vista,
                "ocultos": max(0, len(set(hijos.get(ref, [])) - camino) - len(hijos_vista))}

    raices = sorted(directas & set(nombres), key=lambda r: nombres[r])
    arbol = []
    for r in raices:
        if mostrados >= LIMITE_NODOS_GRAFO:
            recortado = True
            break
        arbol.append(nodo(r, 1, frozenset()))
    arbol.sort(key=lambda x: (x["desarrollo"], ORDEN_P.get(x["arrastra"], 5), x["nombre"]))
    vulnerables = {n for n in nombres.values() if n in por_paquete}
    return {"sin_sbom": False, "directas": arbol, "total": len(nombres), "vulnerables": len(vulnerables),
            "desarrollo": len(desarrollo), "mostrados": mostrados,
            "recortado": recortado or len(raices) > len(arbol),
            "sin_directas": not raices}


# ------------------------------------------------------------------------------------------------- 4. endpoints


def _campos_marcados(lista: list[dict]) -> list[dict]:
    return [{**c, "categoria": categoria_campo(c.get("nombre", ""))} for c in lista]


def vista_endpoints(endpoints: list[Endpoint], campos: list[dict], hallazgos: list[Hallazgo], servicios: list[dict],
                    fragmentos: dict) -> tuple[dict, list[dict]]:
    documentadas = {(e.metodo, normalizar_ruta(e.ruta)) for e in endpoints if e.origen == "OpenAPI"}
    de_codigo = [e for e in endpoints if e.origen != "OpenAPI"]
    solo_spec = [e for e in endpoints if e.origen == "OpenAPI"
                 and not any(c.metodo == e.metodo and normalizar_ruta(c.ruta) == normalizar_ruta(e.ruta) for c in de_codigo)]
    por_clave = {(c["archivo"], c["linea"]): c for c in campos}
    lineas_por_archivo = defaultdict(list)
    for e in de_codigo:
        lineas_por_archivo[e.archivo].append(e.linea)
    hallazgos_por_archivo = defaultdict(list)
    for h in hallazgos:
        if h.tipo != "sca" and h.archivo:
            hallazgos_por_archivo[h.archivo].append(h)
    terceros_por_archivo = defaultdict(list)
    for s in servicios:
        if s["en_codigo"]:
            for a in s["archivos"]:
                terceros_por_archivo[a].append(s["nombre"])

    fichas = []
    for e in de_codigo + solo_spec:
        c = por_clave.get((e.archivo, e.linea), {})
        siguientes = [l for l in lineas_por_archivo.get(e.archivo, []) if l > e.linea]
        hasta = min(siguientes) if siguientes else 10 ** 9
        riesgos = [h for h in hallazgos_por_archivo.get(e.archivo, []) if e.linea <= h.linea < hasta]
        entra = c.get("entra") or {}
        cuerpo = entra.get("cuerpo")
        sale = c.get("sale")
        ficha = {
            "metodo": e.metodo, "ruta": normalizar_ruta(e.ruta), "archivo": e.archivo, "linea": e.linea, "origen": e.origen,
            "documentado": e.origen == "OpenAPI" or (e.metodo, normalizar_ruta(e.ruta)) in documentadas,
            "leido": bool(c),
            "entra": {"ruta": _campos_marcados(entra.get("ruta", [])), "consulta": _campos_marcados(entra.get("consulta", [])),
                      "encabezados": _campos_marcados(entra.get("encabezados", [])),
                      "cuerpo": {**cuerpo, "campos": _campos_marcados(cuerpo.get("campos", []))} if cuerpo else None},
            "sale": {**sale, "campos": _campos_marcados(sale.get("campos", []))} if sale else None,
            "terceros": sorted(set(terceros_por_archivo.get(e.archivo, []))),
            "riesgos": [ficha_hallazgo(h, fragmentos) for h in _ordenar(riesgos)[:10]],
        }
        cats_in = {x["categoria"] for grupo in ("ruta", "consulta", "encabezados") for x in ficha["entra"][grupo] if x["categoria"]}
        if ficha["entra"]["cuerpo"]:
            cats_in |= {x["categoria"] for x in ficha["entra"]["cuerpo"]["campos"] if x["categoria"]}
        cats_out = {x["categoria"] for x in (ficha["sale"] or {}).get("campos", []) if x["categoria"]}
        ficha["categorias_entra"], ficha["categorias_sale"] = sorted(cats_in), sorted(cats_out)
        fichas.append(ficha)

    grupos: dict[str, dict] = {}
    for f in fichas:
        nombre = PurePosixPath(f["archivo"]).stem
        g = grupos.setdefault(f["archivo"], {"controlador": nombre, "archivo": f["archivo"], "items": []})
        g["items"].append(f)
    resumen = {
        "total": len(fichas), "documentados": sum(1 for f in fichas if f["documentado"]),
        "sensibles": sum(1 for f in fichas if f["categorias_entra"] or f["categorias_sale"]),
        "con_hallazgos": sum(1 for f in fichas if f["riesgos"]),
        "con_graves": sum(1 for f in fichas if any(r["p"] in ("P0", "P1") for r in f["riesgos"])),
        "leidos": sum(1 for f in fichas if f["leido"]),
    }
    return {"grupos": sorted(grupos.values(), key=lambda g: g["controlador"].lower()), "resumen": resumen}, fichas


# ------------------------------------------------------------------------------------------------- 3. datos


def _linea_marcada(h: Hallazgo, fragmentos: dict) -> str:
    frag = fragmentos.get(f"{h.archivo}:{h.linea}") or {}
    return next((t for n, t in frag.get("lineas", []) if n == frag.get("marcada")), "")


_PALABRA_CAT = [(c, re.compile(p, re.I)) for c, p in (
    ("credencial", r"pass(word|wd)?|contrase|\bclave\b|\bpin\b"), ("tarjeta", r"\bcvv\b|\bcvc\b|tarjeta|card.?number|credit.?card"),
    ("token", r"token|jwt|bearer|session"), ("email", r"e.?mail|correo"),
    ("financiero", r"\bcbu\b|\biban\b|cuenta|saldo"), ("personal", r"\bdni\b|cuit|cuil|nombre|name|address|direcci|phone|tel[eé]fono"))]


def _categoria_por_texto(texto: str) -> str | None:
    return next((c for c, p in _PALABRA_CAT if p.search(texto)), None)


def _clasificar_hallazgos(hallazgos: list[Hallazgo], datos_archivo: dict[str, set[str]],
                          fragmentos: dict | None = None) -> dict[tuple[str, str], list[Hallazgo]]:
    """(categoría, control) → hallazgos que muestran que ese control falla para esa categoría.

    La categoría sale de la regla si es específica; si no, de la línea de código del hallazgo (el título de
    las reglas genéricas nombra muchos datos a la vez y confunde).
    """
    fragmentos = fragmentos or {}
    salida: dict[tuple[str, str], list[Hallazgo]] = defaultdict(list)
    for h in hallazgos:
        if h.tipo == "sca":
            continue
        e = explicar(h)
        control, linea = e["control"], _linea_marcada(h, fragmentos)
        if not control and re.search(r"md5|sha-?1\b", h.regla, re.I) and _categoria_por_texto(linea) == "credencial":
            control, e["categoria"] = "guardar", "credencial"
        if not control:
            continue
        propia = h.regla.startswith("reglas.")
        texto = linea if propia else f"{h.regla} {h.titulo} {linea}"
        # Para reglas propias, la línea específica prevalece sobre el título genérico.
        categoria = e["categoria"] or _categoria_por_texto(texto) or categoria_hallazgo_dato(h)
        if not categoria:
            cats = datos_archivo.get(h.archivo)
            if not cats:
                continue  # no se sabe de qué dato se trata (p. ej. una regla de TLS en Terraform): no se le atribuye a ninguno
            categoria = sorted(cats)[0]
        salida[(categoria, control)].append(h)
    return salida


def _nodo(n: str, donde: str, control: str, estado: str, que: str = "", arreglo: str = "", h: Hallazgo | None = None,
          fragmentos: dict | None = None) -> dict:
    nodo = {"n": n, "d": donde, "c": control, "e": estado, "x": que, "f": arreglo, "p": h.prioridad if h else "",
            "frag": (fragmentos or {}).get(f"{h.archivo}:{h.linea}") if h else None}
    return nodo


def vista_datos(hallazgos: list[Hallazgo], fichas: list[dict], evidencias: dict, datos_archivo: dict[str, set[str]],
                servicios: list[dict], fragmentos: dict, hay_estructura: bool) -> dict:
    fallas = _clasificar_hallazgos(hallazgos, datos_archivo, fragmentos)
    presentes: set[str] = {c for c, _ in fallas}
    for f in fichas:
        presentes |= set(f["categorias_entra"]) | set(f["categorias_sale"])
    for cats in datos_archivo.values():
        presentes |= cats
    if any(h.tipo == "secreto" for h in hallazgos):
        presentes.add("secreto")
    # Presidio reconoce entidades incluso sin una vulnerabilidad asociada.
    # Privado aporta flujos, pero no su tipo concreto: se presentan como "por clasificar".
    fuentes: dict[str, set[str]] = defaultdict(set)
    for h in hallazgos:
        cat = categoria_hallazgo_dato(h)
        if cat:
            presentes.add(cat)
            fuentes[cat].update(h.herramientas)
    for (cat, _control), hs in fallas.items():
        fuentes[cat].update(t for h in hs for t in h.herramientas)
    for cats in datos_archivo.values():
        for cat in cats:
            fuentes[cat].add("bearer-dataflow")
    for ficha in fichas:
        for cat in set(ficha["categorias_entra"]) | set(ficha["categorias_sale"]):
            fuentes[cat].add("estructura-endpoints")

    http_plano = evidencias.get("http_plano", [])
    filas = []
    # El modelo conserva TODAS las categorías; la interfaz elige si muestra solo identificadas.
    for cat in CATEGORIAS:
        nombre, nivel, ejemplo = CATEGORIAS[cat]
        detectada = cat in presentes
        estados, requisitos, detalle = {}, [], {}
        for control, texto in REQUISITOS[cat]:
            if not detectada:
                estado, nota = "nose", "Categoría no identificada por las fuentes disponibles; no demuestra ausencia."
                hs = []
            else:
                hs = _ordenar(fallas.get((cat, control), []))
            if hs:
                estado = "mal" if hs[0].prioridad in GRAVES else "aviso"
                nota = f"{len(hs)} caso(s); el más grave en {hs[0].archivo}:{hs[0].linea}"
            elif not detectada:
                pass  # Se conserva "nose" sin inferir controles de una categoría no identificada.
            elif control == "viajar" and http_plano:
                estado, nota = "aviso", f"Hay direcciones http:// en el código ({http_plano[0]['archivo']}:{http_plano[0]['linea']})"
            elif control == "guardar" and cat == "credencial" and evidencias.get("hash_claves"):
                e = evidencias["hash_claves"][0]
                estado, nota = "aviso", f"Se observó {e['texto']} ({e['archivo']}:{e['linea']}); no prueba todas las claves."
            elif control == "guardar" and cat == "secreto" and evidencias.get("gestor_secretos"):
                e = evidencias["gestor_secretos"][0]
                estado, nota = "aviso", f"Hay una referencia a gestor de secretos ({e['archivo']}:{e['linea']}); verificar alcance."
            elif control == "guardar" and cat == "token" and evidencias.get("cookie_segura"):
                e = evidencias["cookie_segura"][0]
                estado, nota = "aviso", f"Hay una cookie HttpOnly ({e['archivo']}:{e['linea']}); verificar todos los tokens."
            elif control in NUNCA:
                estado, nota = "nose", "No se detectaron casos; ausencia de hallazgos no demuestra protección."
            elif control == "acceso" and cat == "credencial":
                devuelve = [f for f in fichas if "credencial" in f["categorias_sale"]]
                estado = "mal" if devuelve else "nose"
                nota = (f"{devuelve[0]['metodo']} {devuelve[0]['ruta']} la devuelve" if devuelve
                        else "Ninguna respuesta analizada la incluye; no se verificaron todas las respuestas.")
            elif control == "viajar" and evidencias.get("https"):
                estado, nota = "aviso", "Se encontraron URLs https://; no acredita cifrado en todos los flujos."
            else:
                estado, nota = "nose", "No se puede comprobar leyendo el código (depende de la configuración o la infraestructura)"
            estados[control] = estado
            requisitos.append({"texto": texto, "control": control, "estado": estado, "nota": nota})
            detalle[control] = (estado, nota, hs)

        # recorrido: entra → se procesa → termina en
        entra, procesa, termina = [], [], []
        for f in [f for f in fichas if cat in f["categorias_entra"]][:4]:
            est = estados.get("viajar", "nose")
            entra.append(_nodo(f"{f['metodo']} {f['ruta']}", f"{f['archivo']}:{f['linea']}", "Viaja cifrado", est,
                               "La dirección del servidor y si obliga a usar HTTPS se definen en el despliegue." if est == "nose" else
                               detalle.get("viajar", ("", ""))[1]))
        archivos_cat = sorted(a for a, cs in datos_archivo.items() if cat in cs)
        archivos_endpoints = {f["archivo"] for f in fichas}
        for a in [a for a in archivos_cat if a not in archivos_endpoints][:4]:
            hs_a = [h for (c, _), hs in fallas.items() if c == cat for h in hs if h.archivo == a]
            if hs_a:
                h = _ordenar(hs_a)[0]
                ex = explicar(h)
                procesa.append(_nodo(PurePosixPath(a).name, f"{a}:{h.linea}", NOMBRE_CONTROL.get(ex["control"] or "", "Control"),
                                     "mal" if h.prioridad in GRAVES else "aviso", ex["que"], ex["arreglo"], h, fragmentos))
            else:
                procesa.append(_nodo(PurePosixPath(a).name, a, "Sin exposición detectada", "nose",
                                     "Bearer encontró este tipo de dato; no tener hallazgos no confirma protección."))
        for control in ("guardar", "logs", "codigo", "terceros", "acceso"):
            if control not in detalle:
                continue
            estado, nota, hs = detalle[control]
            texto = next(t for c, t in REQUISITOS[cat] if c == control)
            lugar = {"guardar": "Almacenamiento", "logs": "Logs de la aplicación", "codigo": "Código del repo",
                     "terceros": "Servicios de terceros", "acceso": "Respuestas de la API"}[control]
            if hs:
                for h in hs[:3]:
                    ex = explicar(h)
                    termina.append(_nodo(lugar, f"{h.archivo}:{h.linea}", texto, "mal" if h.prioridad in GRAVES else "aviso",
                                         ex["que"], ex["arreglo"], h, fragmentos))
                if len(hs) > 3:
                    termina.append(_nodo(f"y {len(hs) - 3} caso(s) más", "", texto, "aviso", "Ver la lista completa en la vista 1."))
            elif control == "acceso" and cat != "credencial":
                for f in [f for f in fichas if cat in f["categorias_sale"]][:3]:
                    termina.append(_nodo(f"Respuesta de {f['metodo']} {f['ruta']}", f"{f['archivo']}:{f['linea']}", texto, estado, nota))
            elif control == "terceros":
                nombres = sorted({s["nombre"] for s in servicios if s["en_codigo"] and set(s["archivos"]) & set(archivos_cat)})
                if nombres:
                    termina.append(_nodo(", ".join(nombres), "en el mismo código que maneja el dato", texto, "aviso",
                                         "El dato y el servicio aparecen en los mismos archivos: confirmar si el dato se envía."))
                else:
                    termina.append(_nodo(lugar, "", texto, estado, nota))
            else:
                termina.append(_nodo(lugar, "", texto, estado, nota))
        cols = [c for c in (("Entra", entra), ("Se procesa", procesa), ("Termina en", termina)) if c[1]]
        cumple = sum(1 for r in requisitos if r["estado"] == "ok")
        filas.append({"id": cat, "nombre": nombre, "nivel": nivel, "ejemplo": ejemplo, "estados": estados,
                      "detectada": detectada, "fuentes": sorted(fuentes.get(cat, set())),
                      "requisitos": requisitos, "cumple": cumple, "total": len(requisitos),
                      "revisar": sum(r["estado"] == "aviso" for r in requisitos),
                      "desconocidos": sum(r["estado"] == "nose" for r in requisitos),
                      "recorrido": cols})
    return {"filas": filas, "controles": [[c, NOMBRE_CONTROL[c]] for c in CONTROLES], "hay_estructura": hay_estructura}


# ------------------------------------------------------------------------------------------------- todo junto


def construir(hallazgos: list[Hallazgo], endpoints: list[Endpoint], estructura: dict | None, dataflow: dict | None,
              sbom: dict | None, fragmentos: dict | None, rutas_hallazgos: list[str] | None = None) -> dict:
    estructura = estructura if isinstance(estructura, dict) else {}
    fragmentos = fragmentos if isinstance(fragmentos, dict) else {}
    partes = estructura.get("partes") or detectar_partes(sorted({h.archivo for h in hallazgos if h.archivo} | set(rutas_hallazgos or [])))
    servicios = _servicios(dataflow)
    datos_archivo = _datos_por_archivo(dataflow)
    endpoints_vista, fichas = vista_endpoints(endpoints, estructura.get("campos") or [], hallazgos, servicios, fragmentos)
    return {
        "version": 2,
        "hay_estructura": bool(estructura),
        "partes": vista_partes(partes, hallazgos, fichas, servicios, datos_archivo, fragmentos),
        "actualizar": vista_actualizar(hallazgos, sbom, partes),
        "dependencias": vista_dependencias(hallazgos, sbom),
        "datos": vista_datos(hallazgos, fichas, estructura.get("evidencias") or {}, datos_archivo, servicios, fragmentos,
                             bool(estructura)),
        "endpoints": endpoints_vista,
    }
