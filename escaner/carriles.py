"""Qué herramienta corre, con qué argumentos y dónde deja su salida.

Solo arma comandos (funciones puras); ejecutarlos es trabajo de ejecucion.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .deteccion import Deteccion
from .modelo import ResultadoCarril

PAQUETES_BASE = ("p/default", "p/security-audit", "p/owasp-top-ten", "p/secrets")
PAQUETE_POR_LENGUAJE = {
    "java": "p/java", "python": "p/python", "javascript": "p/javascript", "typescript": "p/typescript",
    "golang": "p/golang", "php": "p/php", "ruby": "p/ruby", "csharp": "p/csharp",
}
LENGUAJES_BEARER = frozenset({"java", "javascript", "typescript", "ruby", "php", "golang", "python"})
LENGUAJES_CBOM = frozenset({"java", "python"})
# GuardDog revisa el código con las reglas de un ecosistema. Las reglas de código son casi las mismas en todos; se usa
# el del lenguaje principal del repo (en este orden) para sumar las propias de ese ecosistema.
ECOSISTEMA_GUARDDOG = (("javascript", "npm"), ("typescript", "npm"), ("python", "pypi"), ("golang", "go"), ("ruby", "rubygems"))
FRAMEWORKS_CHECKOV = ("terraform", "cloudformation", "kubernetes", "helm", "dockerfile", "github_actions", "gitlab_ci",
                      "bitbucket_pipelines", "circleci_pipelines", "azure_pipelines", "serverless", "ansible", "arm",
                      "bicep", "openapi", "secrets")

# Grupos que se pueden elegir en un escaneo (por defecto, todos). Cada uno prende uno o más carriles:
#   sbom: cdxgen · sca: trivy-sca (sobre el SBOM), grype, osv · sast: semgrep · datos: semgrep-datos
#   flujo: bearer y bearer-dataflow · iac: checkov y trivy-fs (misconfig) · secretos: trivy-fs (secret)
#   practicas: scorecard y zizmor · malicioso: guarddog
GRUPOS = {
    "sbom": "Inventario de componentes (SBOM)",
    "cbom": "Inventario de criptografía (CBOM)",
    "sca": "Dependencias vulnerables (SCA)",
    "sast": "Código inseguro (SAST)",
    "datos": "Datos sensibles en el código",
    "flujo": "Flujo de datos",
    "iac": "Infraestructura como código (IaC)",
    "secretos": "Secretos expuestos",
    "practicas": "Buenas prácticas del repo",
    "malicioso": "Código malicioso",
}
TODOS_LOS_GRUPOS = frozenset(GRUPOS)
TECNOLOGIAS_IAC = frozenset({"docker", "compose", "helm", "terraform", "kubernetes", "ci"})
NO_ELEGIDO = "no se eligió en este escaneo"
SIN_IAC = "el repo no tiene archivos de infraestructura que Checkov sepa revisar"
SIN_WORKFLOWS = "el repo no tiene workflows de GitHub Actions (zizmor no revisa otros CI, como GitLab CI)"
SIN_GUARDDOG = "GuardDog revisa código JavaScript, TypeScript, Python, Go y Ruby; este repo no tiene"


def marcos_viables(det: Deteccion) -> tuple[str, ...]:
    """Los marcos de Checkov que tienen algo que revisar en este repo (sin contar secretos)."""
    return tuple(m for m in FRAMEWORKS_CHECKOV if m != "secrets" and m in set(det.marcos_iac))


def interpretar_grupos(texto: str) -> frozenset[str]:
    """'sca,sast' -> frozenset({'sca', 'sast'}). Vacío o 'todos' = todos."""
    elegidos = {g.strip().lower() for g in texto.split(",") if g.strip()}
    if not elegidos or elegidos == {"todos"}:
        return TODOS_LOS_GRUPOS
    desconocidos = elegidos - TODOS_LOS_GRUPOS
    if desconocidos:
        raise ValueError(f"grupo(s) desconocido(s): {', '.join(sorted(desconocidos))} "
                         f"(válidos: {', '.join(GRUPOS)})")
    return frozenset(elegidos)


def ecosistema_guarddog(det: Deteccion) -> str | None:
    lenguajes = set(det.lenguajes)
    return next((eco for lenguaje, eco in ECOSISTEMA_GUARDDOG if lenguaje in lenguajes), None)


def grupos_sugeridos(det: Deteccion) -> frozenset[str]:
    """Lo que tiene sentido correr según lo que tiene el repo."""
    sugeridos = {"sbom", "sca", "sast", "datos", "secretos", "practicas"}
    if LENGUAJES_BEARER & set(det.lenguajes):
        sugeridos.add("flujo")
    if marcos_viables(det) or TECNOLOGIAS_IAC & set(det.tecnologias):
        sugeridos.add("iac")
    if LENGUAJES_CBOM & set(det.lenguajes):
        sugeridos.add("cbom")
    if ecosistema_guarddog(det):
        sugeridos.add("malicioso")
    return frozenset(sugeridos)

# Salida final de cada carril dentro de la carpeta del escaneo; procesamiento.py las lee por este nombre.
SALIDAS = {
    "cdxgen": "bom_unificado.cdx.json",
    "cdxgen-sbom": "sbom.cdx.json",
    "cdxgen-cbom": "cbom.cdx.json",
    "trivy-sca": "trivy-sca.json",
    "trivy-fs": "trivy.json",
    "grype": "grype.json",
    "osv": "osv.json",
    "checkov": "checkov.sarif",
    "semgrep": "semgrep.sarif",
    "semgrep-datos": "semgrep-datos.sarif",
    "presidio-pii": "presidio-pii.json",
    "privado-oss": "privado-oss.json",
    "bearer": "bearer.json",
    "bearer-dataflow": "bearer-dataflow.json",
    "scorecard": "scorecard.json",
    "zizmor": "zizmor.sarif",
    "guarddog": "guarddog.json",
}
# Mayor peso = más lento: se lanza primero para que no quede solo al final.
PESO = {
    "cdxgen": 100, "cdxgen-sbom": 95, "semgrep": 90, "bearer": 80, "bearer-dataflow": 75, "checkov": 70,
    "cdxgen-cbom": 65, "grype": 60, "osv": 50, "trivy-fs": 40, "semgrep-datos": 30, "trivy-sca": 20, "scorecard": 10,
    "guarddog": 35, "zizmor": 5, "presidio-pii": 25,
}
# Controles de Scorecard que trabajan solo con los archivos del repo. Quedan afuera los que necesitan la API del
# proveedor (protección de ramas, revisión de código, firmas...) y dos que en modo local engañan: Fuzzing consulta
# a internet y hace fallar todo el comando, y Vulnerabilities, sin red, dice "0 vulnerabilidades" sin haber
# consultado nada (las vulnerabilidades ya las cubre el SCA).
CONTROLES_SCORECARD = ("Binary-Artifacts", "Dangerous-Workflow", "Dependency-Update-Tool", "License", "Packaging",
                       "Pinned-Dependencies", "SAST", "Security-Policy", "Token-Permissions")


@dataclass(frozen=True)
class Carril:
    nombre: str
    argv: tuple[str, ...]
    salida: Path
    timeout: int
    codigos_ok: frozenset[int] = frozenset({0})
    stdout_a_salida: bool = False
    env: dict[str, str] = field(default_factory=dict)
    cwd: Path | None = None

    def __post_init__(self) -> None:
        if not self.argv or not all(isinstance(a, str) and a for a in self.argv):
            raise ValueError(f"comando inválido para el carril {self.nombre!r}")
        if self.timeout <= 0:
            raise ValueError(f"timeout inválido para el carril {self.nombre!r}")

    @property
    def peso(self) -> int:
        return PESO.get(self.nombre, 0)


@dataclass(frozen=True)
class Contexto:
    repo: Path
    salidas: Path
    reglas_datos: Path
    timeout: int
    actualizar_bases: bool
    grupos: frozenset[str] = TODOS_LOS_GRUPOS
    marcos: frozenset[str] = frozenset(FRAMEWORKS_CHECKOV)  # marcos de Checkov elegidos


def paquetes_semgrep(det: Deteccion) -> tuple[str, ...]:
    propios = tuple(PAQUETE_POR_LENGUAJE[l] for l in det.lenguajes if l in PAQUETE_POR_LENGUAJE)
    movil = ("p/mobsfscan",) if det.movil else ()
    return PAQUETES_BASE + tuple(sorted(set(propios))) + movil


def _salida(ctx: Contexto, nombre: str) -> Path:
    return ctx.salidas / SALIDAS[nombre]


def _cdxgen(ctx: Contexto, nombre: str, extra: tuple[str, ...]) -> Carril:
    # --no-install-deps: cdxgen no instala dependencias del proyecto (no ejecuta código ajeno).
    argv = ("cdxgen", "-r", "--no-install-deps", *extra, "-o", str(_salida(ctx, nombre)), str(ctx.repo))
    return Carril(nombre, argv, _salida(ctx, nombre), ctx.timeout)


def carril_cdxgen_unificado(ctx: Contexto) -> Carril:
    # --include-crypto suma el inventario de criptografía (CBOM); sin él cdxgen tarda bastante menos.
    return _cdxgen(ctx, "cdxgen", ("--include-crypto",) if "cbom" in ctx.grupos else ())


def carriles_cdxgen_separados(ctx: Contexto, det: Deteccion) -> list[Carril]:
    carriles = [_cdxgen(ctx, "cdxgen-sbom", ())]
    if "cbom" in ctx.grupos:
        tipos = tuple(arg for l in sorted(LENGUAJES_CBOM & set(det.lenguajes)) for arg in ("-t", l))
        carriles.append(_cdxgen(ctx, "cdxgen-cbom", ("--include-crypto", *tipos)))
    return carriles


# OSV consulta servicios externos y en repos grandes puede colgarse; no debe frenar el escaneo entero.
TIMEOUT_OSV = 600


def _sin_actualizar_trivy(ctx: Contexto) -> tuple[str, ...]:
    # --offline-scan: Trivy no consulta Maven Central para completar dependencias de pom.xml
    # (con muchos repos devuelve 429 y el carril falla). Las versiones ya salen del SBOM y los manifiestos.
    base = () if ctx.actualizar_bases else ("--skip-db-update", "--skip-java-db-update")
    return (*base, "--offline-scan")


def carril_trivy_sca(ctx: Contexto, sbom: Path) -> Carril:
    argv = ("trivy", "sbom", "--format", "json", "--output", str(_salida(ctx, "trivy-sca")), "--quiet",
            *_sin_actualizar_trivy(ctx), str(sbom))
    return Carril("trivy-sca", argv, _salida(ctx, "trivy-sca"), ctx.timeout)


def _trivy_fs(ctx: Contexto) -> Carril:
    sin_checks = () if ctx.actualizar_bases else ("--skip-check-update",)
    escaneres = ",".join(n for g, n in (("secretos", "secret"), ("iac", "misconfig")) if g in ctx.grupos)
    argv = ("trivy", "fs", "--scanners", escaneres, "--format", "json",
            "--output", str(_salida(ctx, "trivy-fs")), "--quiet", *_sin_actualizar_trivy(ctx), *sin_checks, str(ctx.repo))
    return Carril("trivy-fs", argv, _salida(ctx, "trivy-fs"), ctx.timeout)


def _grype(ctx: Contexto) -> Carril:
    # La antigüedad de la base la controla el informe (aviso a los 7 días); Grype no debe abortar por eso.
    env = {"GRYPE_DB_AUTO_UPDATE": "true" if ctx.actualizar_bases else "false", "GRYPE_DB_VALIDATE_AGE": "false"}
    argv = ("grype", f"dir:{ctx.repo}", "-o", "json", "--file", str(_salida(ctx, "grype")), "-q")
    return Carril("grype", argv, _salida(ctx, "grype"), ctx.timeout, env=env)


def _osv(ctx: Contexto) -> Carril:
    # 1 = encontró vulnerabilidades; 128 = no hay manifiestos que analizar. Ninguno es un fallo.
    # --offline: compara contra la base local que baja la actualización de bases (OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY)
    # y no se conecta a nada: ni a api.osv.dev (se cortaba) ni a deps.dev. Las dependencias de los repos no salen
    # de la red. No resuelve transitivas de pom.xml (OSV mismo advierte que es riesgoso con código ajeno).
    # En modo manual (bases durante el escaneo) baja solo las bases de los ecosistemas que encuentra.
    descarga = ("--download-offline-databases",) if ctx.actualizar_bases else ()
    argv = ("osv-scanner", "scan", "source", "-r", "--offline", *descarga, "--format", "json", str(ctx.repo))
    return Carril("osv", argv, _salida(ctx, "osv"), min(ctx.timeout, TIMEOUT_OSV), codigos_ok=frozenset({0, 1, 128}), stdout_a_salida=True)


def _scorecard(ctx: Contexto) -> Carril:
    # --local: revisa la copia del repo, sin token ni red. Termina en 0 aunque un control no se cumpla.
    argv = ("scorecard", "--local", str(ctx.repo), "--checks", ",".join(CONTROLES_SCORECARD), "--format", "json",
            "--show-details")
    return Carril("scorecard", argv, _salida(ctx, "scorecard"), ctx.timeout, stdout_a_salida=True)


def _zizmor(ctx: Contexto) -> Carril:
    # --offline: sin consultar la API de GitHub, aunque hubiera un token (a las herramientas no les llega ninguno).
    # Revisa los workflows y las acciones del repo. Termina en 0 con SARIF; 10 a 14 son "encontró algo" según la
    # severidad, no un fallo.
    argv = ("zizmor", "--offline", "--format", "sarif", "--no-progress", str(ctx.repo))
    return Carril("zizmor", argv, _salida(ctx, "zizmor"), ctx.timeout, codigos_ok=frozenset({0, 10, 11, 12, 13, 14}),
                  stdout_a_salida=True)


def _guarddog(ctx: Contexto, ecosistema: str) -> Carril:
    # "scan" sobre una carpeta: revisa el código con sus reglas (semgrep y YARA), sin bajar nada ni ejecutar el código.
    # No se usa "verify", que baja cada dependencia del registro (las dependencias del repo saldrían a internet).
    # El lanzador de la imagen (/opt/secops/bin/guarddog) agrega el sandbox del kernel si el sistema lo tiene.
    argv = ("guarddog", ecosistema, "scan", str(ctx.repo), "--output-format", "json")
    return Carril("guarddog", argv, _salida(ctx, "guarddog"), ctx.timeout, stdout_a_salida=True)


def _checkov(ctx: Contexto, det: Deteccion) -> Carril:
    carpeta = ctx.salidas / "checkov"
    marcos = tuple(m for m in marcos_viables(det) if m in ctx.marcos)
    if "secretos" in ctx.grupos:
        marcos += ("secrets",)
    argv = ("checkov", "-d", str(ctx.repo), "-o", "sarif", "--output-file-path", str(carpeta), "--soft-fail",
            "--quiet", "--compact", "--skip-download", "--framework", *marcos)
    return Carril("checkov", argv, carpeta / "results_sarif.sarif", ctx.timeout)


def _semgrep(ctx: Contexto, nombre: str, configs: tuple[str, ...]) -> Carril:
    argv = ("semgrep", "scan", *(a for c in configs for a in ("--config", c)), "--sarif",
            "--output", str(_salida(ctx, nombre)), "--metrics", "off", "--disable-version-check", "--quiet",
            "--timeout", "30", "--max-target-bytes", "2000000", str(ctx.repo))
    return Carril(nombre, argv, _salida(ctx, nombre), ctx.timeout, codigos_ok=frozenset({0, 1}),
                  env={"SEMGREP_SEND_METRICS": "off"})


def _presidio(ctx: Contexto) -> Carril:
    # Solo archivos locales; el analizador no recibe credenciales ni necesita red.
    argv = ("presidio-pii", str(ctx.repo), "--output", str(_salida(ctx, "presidio-pii")))
    return Carril("presidio-pii", argv, _salida(ctx, "presidio-pii"), ctx.timeout)


def _bearer(ctx: Contexto, nombre: str, extra: tuple[str, ...]) -> Carril:
    argv = ("bearer", "scan", str(ctx.repo), *extra, "--format", "json", "--output", str(_salida(ctx, nombre)),
            "--quiet", "--disable-version-check", "--exit-code", "0", "--skip-path", "node_modules,vendor")
    return Carril(nombre, argv, _salida(ctx, nombre), ctx.timeout)


def carril_bearer_dataflow(ctx: Contexto) -> Carril:
    return _bearer(ctx, "bearer-dataflow", ("--report", "dataflow"))


def planificar(ctx: Contexto, det: Deteccion) -> tuple[list[Carril], list[ResultadoCarril]]:
    """Devuelve los carriles a correr (del más lento al más rápido) y los que no corren, con su motivo."""
    g = ctx.grupos
    carriles: list[Carril] = []
    no_corren: list[ResultadoCarril] = []

    def no_elegido(*nombres: str) -> None:
        no_corren.extend(ResultadoCarril(n, "omitido", motivo=NO_ELEGIDO) for n in nombres)

    # El SCA de Trivy trabaja sobre el SBOM: si se pide SCA, cdxgen corre aunque no se haya pedido el SBOM.
    if g & {"sbom", "sca", "cbom"}:
        carriles.append(carril_cdxgen_unificado(ctx))
    else:
        no_elegido("cdxgen")
    if "sca" in g:
        carriles += [_grype(ctx), _osv(ctx)]
    else:
        no_elegido("trivy-sca", "grype", "osv")
    if g & {"secretos", "iac"}:
        carriles.append(_trivy_fs(ctx))
    else:
        no_elegido("trivy-fs")
    if "iac" not in g:
        no_elegido("checkov")
    elif marcos_viables(det) and ctx.marcos & set(marcos_viables(det)):
        carriles.append(_checkov(ctx, det))
    else:
        motivo = SIN_IAC if not marcos_viables(det) else "no se eligió ningún marco de los que aplican"
        no_corren.append(ResultadoCarril("checkov", "omitido", motivo=motivo))
    if "sast" in g:
        carriles.append(_semgrep(ctx, "semgrep", paquetes_semgrep(det)))
    else:
        no_elegido("semgrep")

    if "datos" not in g:
        no_elegido("semgrep-datos", "presidio-pii")
    else:
        carriles.append(_presidio(ctx))
        if ctx.reglas_datos.is_file():
            carriles.append(_semgrep(ctx, "semgrep-datos", (str(ctx.reglas_datos),)))
        else:
            # Una regla faltante no debe esconder los resultados de Presidio.
            no_corren.append(ResultadoCarril("semgrep-datos", "fallo", motivo=f"no existe {ctx.reglas_datos}"))

    if "flujo" not in g:
        no_elegido("bearer", "bearer-dataflow")
    elif LENGUAJES_BEARER & set(det.lenguajes):
        # bearer-dataflow se encadena al terminar bearer (pipeline.encadenar): las dos bajan las reglas de
        # Bearer a la misma carpeta y, si corren a la vez, una puede leer el archivo a medio escribir.
        carriles.append(_bearer(ctx, "bearer", ()))
    else:
        motivo = "sin lenguajes soportados por Bearer"
        no_corren += [ResultadoCarril("bearer", "omitido", motivo=motivo),
                      ResultadoCarril("bearer-dataflow", "omitido", motivo=motivo)]

    if "practicas" in g:
        carriles.append(_scorecard(ctx))
        if "github_actions" in det.marcos_iac:
            carriles.append(_zizmor(ctx))
        else:
            no_corren.append(ResultadoCarril("zizmor", "omitido", motivo=SIN_WORKFLOWS))
    else:
        no_elegido("scorecard", "zizmor")

    ecosistema = ecosistema_guarddog(det)
    if "malicioso" not in g:
        no_elegido("guarddog")
    elif ecosistema:
        carriles.append(_guarddog(ctx, ecosistema))
    else:
        no_corren.append(ResultadoCarril("guarddog", "omitido", motivo=SIN_GUARDDOG))

    return sorted(carriles, key=lambda c: c.peso, reverse=True), no_corren


def comando_lock_npm(carpeta: Path, timeout: int) -> Carril:
    # --ignore-scripts: generar el lockfile no debe ejecutar los scripts de instalación del proyecto.
    argv = ("npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error")
    return Carril("npm-lock", argv, carpeta / "package-lock.json", min(timeout, 600), cwd=carpeta)
