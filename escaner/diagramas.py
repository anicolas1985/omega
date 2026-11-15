"""Los cuatro diagramas por escaneo, en Mermaid.

Son aproximaciones: los servicios se infieren de las librerías declaradas y los
endpoints de patrones de código. Si algo no se reconoce, esa parte queda vacía.
"""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .deteccion import Deteccion
from .endpoints import Endpoint
from .html_comun import avisos, e, pagina, tabla
from .modelo import PRIORIDADES, Hallazgo

LIMITE_NODOS_DEPENDENCIAS = 30
LIMITE_PROFUNDIDAD = 15
LIMITE_ENDPOINTS_DIAGRAMA = 150
LIMITE_FILAS_TABLA = 2000
LIMITE_DATOS = 25
LIMITE_CARPETAS = 30
LIMITE_TERCEROS = 20
LIMITE_JS = 5 * 1024 * 1024

NOMBRE_LENGUAJE = {"java": "Java", "python": "Python", "javascript": "JavaScript", "typescript": "TypeScript",
                   "golang": "Go", "php": "PHP", "ruby": "Ruby", "csharp": "C#"}
NOMBRE_INFRA = {"docker": "Docker", "compose": "Docker Compose", "kubernetes": "Kubernetes", "helm": "Helm",
                "terraform": "Terraform"}
FRAMEWORKS = [
    (re.compile(r"^spring-boot"), "Spring Boot"), (re.compile(r"^express$"), "Express"),
    (re.compile(r"^@nestjs/core$"), "NestJS"), (re.compile(r"^flask$"), "Flask"), (re.compile(r"^django$"), "Django"),
    (re.compile(r"^fastapi$"), "FastAPI"), (re.compile(r"^laravel/framework$"), "Laravel"), (re.compile(r"^rails$"), "Rails"),
    (re.compile(r"^github\.com/gin-gonic/gin$"), "Gin"), (re.compile(r"^microsoft\.aspnetcore"), "ASP.NET Core"),
    (re.compile(r"^(react|react-dom)$"), "React"), (re.compile(r"^@angular/core$"), "Angular"),
]
SERVICIOS = [
    (re.compile(r"^(pg|postgres|psycopg2?(-binary)?|postgresql|asyncpg|npgsql)$"), "PostgreSQL"),
    (re.compile(r"^(mysql2?|mysql-connector.*|pymysql|mysqlclient)$"), "MySQL"),
    (re.compile(r"^(mssql|tedious|mssql-jdbc|pyodbc)$"), "SQL Server"),
    (re.compile(r"^(ojdbc\d*|oracledb|cx[-_]oracle)$"), "Oracle"),
    (re.compile(r"^(mongodb|mongoose|pymongo|mongodb-driver.*)$"), "MongoDB"),
    (re.compile(r"^(redis|ioredis|jedis|lettuce-core|spring-boot-starter-data-redis)$"), "Redis"),
    (re.compile(r"^(kafka-clients|kafkajs|confluent-kafka|kafka-python|spring-kafka)$"), "Kafka"),
    (re.compile(r"^(amqplib|pika|amqp-client|spring-rabbit)$"), "RabbitMQ"),
    (re.compile(r"^(@elastic/elasticsearch|elasticsearch|opensearch-py)$"), "Elasticsearch"),
    (re.compile(r"^(boto3|botocore|aws-sdk|@aws-sdk/.+|software\.amazon\.awssdk.*)$"), "AWS"),
    (re.compile(r"^(@azure/.+|azure-.+)$"), "Azure"),
    (re.compile(r"^(@google-cloud/.+|google-cloud-.+)$"), "Google Cloud"),
    (re.compile(r"^(sqlite3|better-sqlite3|sqlite-jdbc)$"), "SQLite"),
]
TIPOS_INFRA = frozenset({"iac", "config"})
CLASES_MERMAID = (
    "classDef p0 fill:#7f1d1d,color:#fff,stroke:#7f1d1d\n"
    "classDef p1 fill:#c2410c,color:#fff,stroke:#c2410c\n"
    "classDef p2 fill:#fde68a,color:#000,stroke:#b45309\n"
    "classDef bp0 stroke:#7f1d1d,stroke-width:4px\n"
    "classDef bp1 stroke:#c2410c,stroke-width:4px\n"
    "classDef bp2 stroke:#b45309,stroke-width:3px"
)


@dataclass
class Diagrama:
    titulo: str
    mermaid: str
    nota: str
    cabeceras: list[str] = field(default_factory=list)
    filas: list[list[object]] = field(default_factory=list)


class _Nodos:
    """Asigna identificadores propios: ningún dato del repo llega a ser un id de Mermaid."""

    def __init__(self) -> None:
        self.ids: dict[str, str] = {}
        self.lineas: list[str] = []

    def nodo(self, clave: str, rotulo: str, clase: str = "") -> str:
        if clave not in self.ids:
            self.ids[clave] = f"n{len(self.ids)}"
            self.lineas.append(f'{self.ids[clave]}["{etiqueta(rotulo)}"]' + (f":::{clase}" if clase else ""))
        return self.ids[clave]


def etiqueta(texto: str, limite: int = 60) -> str:
    texto = re.sub(r"[\"`<>{}\[\]|\\\n\r;#]", " ", str(texto))
    texto = " ".join(texto.split())
    return texto if len(texto) <= limite else texto[: limite - 1] + "…"


def peor_prioridad(hallazgos: list[Hallazgo]) -> str:
    return min((h.prioridad for h in hallazgos if h.prioridad), key=PRIORIDADES.index, default="")


def _clase(prioridad: str, borde: bool = False) -> str:
    if prioridad not in ("P0", "P1", "P2"):
        return ""
    return ("bp" if borde else "p") + prioridad[1]


def _conteo_relevante(hallazgos: list[Hallazgo]) -> str:
    partes = [f"{p}: {sum(h.prioridad == p for h in hallazgos)}" for p in ("P0", "P1", "P2")]
    partes = [p for p in partes if not p.endswith(": 0")]
    return f" ({', '.join(partes)})" if partes else ""


def _nombres_componentes(sbom: object) -> list[str]:
    if not isinstance(sbom, dict):
        return []
    nombres = []
    for c in sbom.get("components") or []:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str):
            continue
        grupo = c.get("group") if isinstance(c.get("group"), str) else ""
        nombre = c["name"].lower()
        nombres.append(f"{grupo.lower()}/{nombre}" if grupo.startswith("@") else nombre)
    return nombres


def _inferir(nombres: list[str], reglas: list[tuple[re.Pattern, str]]) -> list[str]:
    return sorted({rotulo for n in nombres for patron, rotulo in reglas if patron.match(n)})


def _terceros(dataflow: object) -> list[dict]:
    if not isinstance(dataflow, dict):
        return []
    return [c for c in dataflow.get("components") or [] if isinstance(c, dict) and isinstance(c.get("name"), str)]


def diagrama_arquitectura(det: Deteccion, hallazgos: list[Hallazgo], sbom: object, endpoints: list[Endpoint],
                          dataflow: object) -> Diagrama:
    nombres = _nombres_componentes(sbom)
    frameworks = _inferir(nombres, FRAMEWORKS)
    servicios = _inferir(nombres, SERVICIOS)
    terceros = sorted({c["name"] for c in _terceros(dataflow)})[:LIMITE_TERCEROS]
    infra = [t for t in NOMBRE_INFRA if t in det.tecnologias]
    lenguajes = [NOMBRE_LENGUAJE[l] for l in det.lenguajes if l in NOMBRE_LENGUAJE]
    if not (lenguajes or infra or endpoints):
        return Diagrama("Arquitectura de la aplicación", "", "No se reconocieron lenguajes, infraestructura ni endpoints.")

    def es_ci(h: Hallazgo) -> bool:
        return h.archivo.startswith((".github/", ".gitlab-ci", ".circleci/"))

    de_ci = [h for h in hallazgos if es_ci(h)]
    de_infra = [h for h in hallazgos if h.tipo in TIPOS_INFRA and not es_ci(h)]
    de_app = [h for h in hallazgos if h.tipo not in TIPOS_INFRA and not es_ci(h)]

    g = _Nodos()
    lineas = ["flowchart LR"]
    app = g.nodo("app", "Aplicación: " + ", ".join(lenguajes + frameworks) + _conteo_relevante(de_app),
                 _clase(peor_prioridad(de_app)))
    entradas = []
    if endpoints:
        entradas.append(g.nodo("api", f"API ({len(endpoints)} endpoints)"))
    if det.openapi:
        entradas.append(g.nodo("openapi", f"OpenAPI ({len(det.openapi)})"))
    if "ci" in det.tecnologias:
        entradas.append(g.nodo("ci", "CI/CD" + _conteo_relevante(de_ci), _clase(peor_prioridad(de_ci))))
    destinos = [g.nodo(f"svc:{s}", s) for s in servicios]
    externos = [g.nodo(f"ext:{t}", t) for t in terceros]
    nodos_infra = [g.nodo(f"infra:{t}", NOMBRE_INFRA[t] + _conteo_relevante(de_infra), _clase(peor_prioridad(de_infra)))
                   for t in infra]

    lineas += g.lineas
    lineas += [f"{n} --> {app}" for n in entradas]
    lineas += [f"{app} --> {n}" for n in destinos]
    lineas += [f"{app} -. datos .-> {n}" for n in externos]
    lineas += [f"{n} -. despliega .-> {app}" for n in nodos_infra]
    lineas.append(CLASES_MERMAID)

    filas = [["Entradas", ", ".join(filter(None, ["API" if endpoints else "", "OpenAPI" if det.openapi else "",
                                                 "CI/CD" if "ci" in det.tecnologias else ""])) or "—"],
             ["Lenguajes y frameworks", ", ".join(lenguajes + frameworks) or "—"],
             ["Datos y servicios (inferidos)", ", ".join(servicios) or "—"],
             ["Destinos externos (Bearer)", ", ".join(terceros) or "—"],
             ["Infraestructura", ", ".join(NOMBRE_INFRA[t] for t in infra) or "—"]]
    nota = "Los nodos se colorean por el peor hallazgo P0, P1 o P2 que les corresponde."
    return Diagrama("Arquitectura de la aplicación", "\n".join(lineas), nota, ["Capa", "Detectado"], filas)


def _carpeta(archivo: str) -> str:
    partes = PurePosixPath(archivo).parts[:-1]
    return "/".join(partes[:2]) or "(raíz)"


def diagrama_flujo_datos(dataflow: object, hallazgos: list[Hallazgo]) -> Diagrama:
    titulo = "Flujo de datos"
    relaciones: dict[str, set[str]] = {}
    tipos_datos = dataflow.get("data_types") if isinstance(dataflow, dict) else None
    if isinstance(tipos_datos, list) and tipos_datos:
        fuente = "Bearer"
        for tipo_dato in tipos_datos[:LIMITE_DATOS]:
            if not isinstance(tipo_dato, dict) or not isinstance(tipo_dato.get("name"), str):
                continue
            for detector in tipo_dato.get("detectors") or []:
                for ubicacion in (detector.get("locations") or []) if isinstance(detector, dict) else []:
                    if isinstance(ubicacion, dict) and isinstance(ubicacion.get("filename"), str):
                        relaciones.setdefault(tipo_dato["name"], set()).add(_carpeta(ubicacion["filename"]))
    else:
        fuente = "reglas propias de Semgrep"
        for h in hallazgos:
            if h.tipo == "datos":
                relaciones.setdefault(h.regla.split(".")[-1], set()).add(_carpeta(h.archivo))

    if not relaciones:
        return Diagrama(titulo, "", "Ni Bearer ni las reglas propias encontraron datos sensibles (ver logs/bearer-dataflow.log).")

    terceros_por_carpeta: dict[str, set[str]] = {}
    for componente in _terceros(dataflow)[:LIMITE_TERCEROS]:
        for ubicacion in componente.get("locations") or []:
            if isinstance(ubicacion, dict) and isinstance(ubicacion.get("filename"), str):
                terceros_por_carpeta.setdefault(_carpeta(ubicacion["filename"]), set()).add(componente["name"])

    g = _Nodos()
    aristas = []
    carpetas_usadas: list[str] = []
    for dato, carpetas in sorted(relaciones.items())[:LIMITE_DATOS]:
        nodo_dato = g.nodo(f"dato:{dato}", dato, "p2")
        for carpeta in sorted(carpetas):
            if carpeta not in carpetas_usadas and len(carpetas_usadas) >= LIMITE_CARPETAS:
                continue
            if carpeta not in carpetas_usadas:
                carpetas_usadas.append(carpeta)
            aristas.append(f"{nodo_dato} --> {g.nodo(f'dir:{carpeta}', carpeta)}")
    for carpeta in carpetas_usadas:
        for tercero in sorted(terceros_por_carpeta.get(carpeta, ())):
            aristas.append(f"{g.ids[f'dir:{carpeta}']} -. envía .-> {g.nodo(f'ext:{tercero}', tercero, 'p1')}")

    lineas = ["flowchart LR", *g.lineas, *dict.fromkeys(aristas), CLASES_MERMAID]
    filas = [[dato, ", ".join(sorted(carpetas)), ", ".join(sorted({t for c in carpetas for t in terceros_por_carpeta.get(c, ())})) or "—"]
             for dato, carpetas in sorted(relaciones.items())]
    nota = f"Fuente: {fuente}." + ("" if fuente == "Bearer" else " Bearer no dio resultado, por eso se armó con las reglas propias.")
    return Diagrama(titulo, "\n".join(lineas), nota, ["Dato sensible", "Carpetas", "Terceros"], filas)


def _grafo_sbom(sbom: object) -> tuple[dict[str, list[str]], dict[str, tuple[str, str]], list[str]]:
    if not isinstance(sbom, dict):
        return {}, {}, []
    componentes = {}
    for c in sbom.get("components") or []:
        if isinstance(c, dict) and isinstance(c.get("bom-ref"), str) and isinstance(c.get("name"), str):
            grupo = c.get("group") if isinstance(c.get("group"), str) else ""
            componentes[c["bom-ref"]] = (c["name"], grupo, str(c.get("version") or ""))
    aristas: dict[str, list[str]] = {}
    for d in sbom.get("dependencies") or []:
        if isinstance(d, dict) and isinstance(d.get("ref"), str):
            aristas[d["ref"]] = [r for r in d.get("dependsOn") or [] if isinstance(r, str)]
    principal = (sbom.get("metadata") or {}).get("component") or {}
    raiz = principal.get("bom-ref")
    if isinstance(raiz, str) and isinstance(principal.get("name"), str):
        componentes.setdefault(raiz, (principal["name"], "", str(principal.get("version") or "")))
    dependidos = {r for hijos in aristas.values() for r in hijos}
    raices = [raiz] if isinstance(raiz, str) else [r for r in aristas if r not in dependidos]
    nombres = {ref: (f"{grupo}/{nombre}" if grupo.startswith("@") else nombre, version)
               for ref, (nombre, grupo, version) in componentes.items()}
    return aristas, nombres, raices


def _ultimo_segmento(nombre: str) -> str:
    return re.split(r"[:/]", nombre.lower())[-1]


def _coincide(nombre_sbom: str, paquete: str) -> bool:
    paquete = paquete.lower()
    nombre_sbom = nombre_sbom.lower()
    # Maven: Trivy y Grype informan "grupo:artefacto"; el SBOM separa grupo y nombre.
    return nombre_sbom == paquete or paquete.endswith(":" + nombre_sbom) or paquete.endswith("/" + nombre_sbom)


def caminos_desde_raices(aristas: dict[str, list[str]], raices: list[str]) -> dict[str, str | None]:
    """BFS único desde todas las raíces: para cada nodo alcanzable guarda de quién vino (camino más corto)."""
    padre: dict[str, str | None] = {r: None for r in raices}
    profundidad = {r: 0 for r in raices}
    cola = deque(raices)
    while cola:
        actual = cola.popleft()
        if profundidad[actual] >= LIMITE_PROFUNDIDAD:
            continue
        for hijo in aristas.get(actual, ()):
            if hijo not in padre:
                padre[hijo] = actual
                profundidad[hijo] = profundidad[actual] + 1
                cola.append(hijo)
    return padre


def reconstruir(padre: dict[str, str | None], objetivo: str) -> list[str]:
    if objetivo not in padre:
        return []
    camino = [objetivo]
    while padre[camino[-1]] is not None:
        camino.append(padre[camino[-1]])
    return camino[::-1]


def diagrama_dependencias(sbom: object, hallazgos: list[Hallazgo]) -> Diagrama:
    titulo = "Dependencias vulnerables"
    vulnerables: dict[tuple[str, str], list[Hallazgo]] = {}
    for h in hallazgos:
        if h.tipo == "sca" and h.paquete:
            vulnerables.setdefault((h.paquete, h.version), []).append(h)
    if not vulnerables:
        return Diagrama(titulo, "", "No hay dependencias con vulnerabilidades conocidas.")

    aristas, nombres, raices = _grafo_sbom(sbom)
    padre = caminos_desde_raices(aristas, raices)
    indice: dict[str, list[str]] = {}
    for ref, (nombre, _) in nombres.items():
        indice.setdefault(_ultimo_segmento(nombre), []).append(ref)
    ordenados = sorted(vulnerables.items(), key=lambda kv: (PRIORIDADES.index(peor_prioridad(kv[1]) or "P4"), kv[0]))
    g = _Nodos()
    lineas_aristas: list[str] = []
    filas = []
    for (paquete, version), lista in ordenados:
        prioridad = peor_prioridad(lista)
        refs = [r for r in indice.get(_ultimo_segmento(paquete), [])
                if _coincide(nombres[r][0], paquete) and (not version or not nombres[r][1] or nombres[r][1] == version)]
        camino = min((c for c in (reconstruir(padre, r) for r in refs) if c), key=len, default=[])
        texto_camino = " → ".join(f"{nombres.get(r, (r, ''))[0]}" for r in camino) if camino else "camino no disponible en el SBOM"
        alcance = "—" if not camino else ("directa" if len(camino) == 2 else f"transitiva (nivel {len(camino) - 1})")
        filas.append([f"{paquete}@{version}", prioridad, len(lista), alcance, texto_camino])
        if camino and len(g.ids) < LIMITE_NODOS_DEPENDENCIAS:
            ids = [g.nodo(r, f"{nombres.get(r, (r, ''))[0]}@{nombres.get(r, ('', ''))[1]}".rstrip("@")) for r in camino[:-1]]
            ids.append(g.nodo(camino[-1], f"{paquete}@{version}", _clase(prioridad)))
            lineas_aristas += [f"{a} --> {b}" for a, b in zip(ids, ids[1:])]

    nota = f"{len(vulnerables)} paquete(s) vulnerable(s). El diagrama muestra el camino más corto desde el proyecto."
    if not aristas:
        nota += " El SBOM no trae el árbol de dependencias: solo se lista cada paquete."
    mermaid = "\n".join(["flowchart LR", *g.lineas, *dict.fromkeys(lineas_aristas), CLASES_MERMAID]) if lineas_aristas else ""
    return Diagrama(titulo, mermaid, nota, ["Paquete", "Prioridad", "Hallazgos", "Alcance", "Camino completo"], filas[:LIMITE_FILAS_TABLA])


def diagrama_endpoints(endpoints: list[Endpoint], hallazgos: list[Hallazgo]) -> Diagrama:
    titulo = "Endpoints y API"
    if not endpoints:
        return Diagrama(titulo, "", "No se reconocieron endpoints en el código ni en definiciones OpenAPI.")
    por_archivo: dict[str, list[Hallazgo]] = {}
    for h in hallazgos:
        if h.archivo:
            por_archivo.setdefault(h.archivo, []).append(h)

    g = _Nodos()
    raiz = g.nodo("raiz", "API")
    aristas = []
    for endpoint in endpoints[:LIMITE_ENDPOINTS_DIAGRAMA]:
        peor = peor_prioridad(por_archivo.get(endpoint.archivo, []))
        nodo_archivo = g.nodo(f"arch:{endpoint.archivo}", endpoint.archivo, _clase(peor, borde=True))
        nodo_ep = g.nodo(f"ep:{endpoint.metodo}:{endpoint.ruta}:{endpoint.archivo}", f"{endpoint.metodo} {endpoint.ruta}")
        aristas += [f"{raiz} --> {nodo_archivo}", f"{nodo_archivo} --> {nodo_ep}"]

    filas = [[ep.metodo, ep.ruta, f"{ep.archivo}:{ep.linea}" if ep.linea else ep.archivo, ep.origen,
              peor_prioridad(por_archivo.get(ep.archivo, [])) or "—"] for ep in endpoints[:LIMITE_FILAS_TABLA]]
    nota = ("El borde de color indica el peor hallazgo del mismo archivo: es una pista de dónde mirar, "
            "no prueba que ese endpoint sea vulnerable.")
    if len(endpoints) > LIMITE_ENDPOINTS_DIAGRAMA:
        nota += f" El diagrama muestra {LIMITE_ENDPOINTS_DIAGRAMA} de {len(endpoints)}; la tabla, todos."
    lineas = ["flowchart LR", *g.lineas, *dict.fromkeys(aristas), CLASES_MERMAID]
    return Diagrama(titulo, "\n".join(lineas), nota, ["Método", "Ruta", "Ubicación", "Origen", "Peor hallazgo del archivo"], filas)


def cargar_mermaid(ruta: Path) -> str:
    if not ruta.is_file() or ruta.stat().st_size > LIMITE_JS:
        return ""
    # Un "</script" literal dentro del JS cerraría la etiqueta antes de tiempo.
    return ruta.read_text(encoding="utf-8").replace("</script", "<\\/script")


def render_diagramas(repo: str, diagramas: list[Diagrama], mermaid_js: str) -> str:
    cuerpo = [f"<h1>Diagramas — {e(repo)}</h1>",
              '<p class="solo-pantalla"><a class="boton" href="informe.html">Volver al informe</a></p>',
              '<p class="tenue">Aproximaciones automáticas a partir del código, el SBOM y Bearer.</p>']
    if not mermaid_js:
        cuerpo.append(avisos(["Falta mermaid.min.js en la instalación: se muestra la definición de cada diagrama en texto."]))
    for d in diagramas:
        cuerpo.append(f"<h2>{e(d.titulo)}</h2><p>{e(d.nota)}</p>")
        if d.mermaid:
            cuerpo.append(f'<pre class="mermaid">{e(d.mermaid)}</pre>')
        if d.filas:
            cuerpo.append(tabla(d.cabeceras, d.filas))
    script = ""
    if mermaid_js:
        script = mermaid_js + "\nmermaid.initialize({startOnLoad:true,securityLevel:'strict',theme:'neutral',maxTextSize:300000});"
    return pagina(f"Diagramas — {repo}", cuerpo, script)
