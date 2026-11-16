from __future__ import annotations

from .carriles import FRAMEWORKS_CHECKOV

import os
import pwd
import re
from dataclasses import dataclass
from pathlib import Path

from .errores import ErrorConfiguracion

NOMBRE_SEGURO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
DIR_PROYECTO = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Instalacion:
    """Dónde están las herramientas y dónde se escribe.

    En el contenedor la imagen es de solo lectura: bases, caché y copias de trabajo
    viven en volúmenes (SECOPS_BASES, SECOPS_CACHE, SECOPS_TRABAJO).
    """
    home: Path
    proyecto: Path = DIR_PROYECTO
    dir_bases: Path | None = None
    dir_cache: Path | None = None
    dir_trabajo: Path | None = None

    @property
    def bin(self) -> Path:
        return self.home / "bin"

    @property
    def cache(self) -> Path:
        return self.dir_cache or self.home / "cache"

    @property
    def bases(self) -> Path:
        return self.dir_bases or self.cache

    @property
    def lock(self) -> Path:
        return self.home / "tools.lock.json"

    @property
    def mermaid(self) -> Path:
        return self.home / "vendor" / "mermaid.min.js"

    @property
    def trabajo(self) -> Path:
        return self.dir_trabajo or self.home / "trabajo"

    @property
    def trabajo_propio(self) -> bool:
        """Hay una carpeta de trabajo asignada (volumen del contenedor) y se puede escribir."""
        return self.dir_trabajo is not None and os.access(self.dir_trabajo, os.W_OK)

    @property
    def reglas_datos(self) -> Path:
        return self.proyecto / "reglas" / "reglas_datos.yaml"

    def path_herramientas(self) -> str:
        return ":".join([str(self.bin), str(self.home / "node" / "bin"), "/usr/local/bin", "/usr/bin", "/bin"])


def _ruta_de_entorno(variable: str) -> Path | None:
    valor = os.environ.get(variable, "").strip()
    return Path(valor) if valor else None


def instalacion_actual() -> Instalacion:
    return Instalacion(Path(os.environ.get("SECOPS_HOME", "/opt/secops")),
                       dir_bases=_ruta_de_entorno("SECOPS_BASES"),
                       dir_cache=_ruta_de_entorno("SECOPS_CACHE"),
                       dir_trabajo=_ruta_de_entorno("SECOPS_TRABAJO"))


def en_contenedor() -> bool:
    return os.environ.get("SECOPS_CONTENEDOR") == "1"


@dataclass(frozen=True)
class ConfigEscaneo:
    repo: Path
    repo_name: str
    out_base: Path | None = None
    out: Path | None = None
    paralelo: int = 4
    timeout: int = 1800
    latido: int = 15
    verbose: bool = False
    resolver_lock: bool = True
    actualizar_bases: bool = False
    sin_kev: bool = False
    dd_severidad_por_prioridad: bool = False
    generar_informe: bool = True
    generar_diagramas: bool = True
    generar_zip: bool = True
    conservar_copia: bool = False
    grupos: frozenset[str] = frozenset({"sbom", "cbom", "sca", "sast", "datos", "flujo", "iac", "secretos", "practicas", "malicioso"})
    marcos: frozenset[str] = frozenset(FRAMEWORKS_CHECKOV)  # marcos de Checkov elegidos (IaC)


def validar_config(cfg: ConfigEscaneo) -> None:
    if not cfg.repo.is_dir():
        raise ErrorConfiguracion(f"no existe la carpeta del repo: {cfg.repo}")
    if (cfg.out_base is None) == (cfg.out is None):
        raise ErrorConfiguracion("indicá exactamente una de --out-base o --out")
    if not cfg.grupos:
        raise ErrorConfiguracion("elegí al menos un grupo de escaneo")
    desconocidos = cfg.marcos - set(FRAMEWORKS_CHECKOV)
    if desconocidos:
        raise ErrorConfiguracion(f"marco(s) de Checkov desconocido(s): {', '.join(sorted(desconocidos))}")
    if not NOMBRE_SEGURO.match(cfg.repo_name):
        raise ErrorConfiguracion(
            f"nombre de repo inválido: {cfg.repo_name!r} (letras, números, punto, guion y guion bajo; hasta 100)"
        )
    _validar_rango("--paralelo", cfg.paralelo, 1, 16)
    _validar_rango("--timeout", cfg.timeout, 60, 6 * 3600)
    _validar_rango("--latido", cfg.latido, 0, 3600)


def _validar_rango(nombre: str, valor: int, minimo: int, maximo: int) -> None:
    if not isinstance(valor, int) or not minimo <= valor <= maximo:
        raise ErrorConfiguracion(f"{nombre} debe estar entre {minimo} y {maximo} (recibido: {valor!r})")


@dataclass(frozen=True)
class Identidad:
    usuario: str | None
    uid: int
    gid: int


def resolver_usuario_herramientas() -> Identidad:
    """Decide con qué usuario corren las herramientas.

    Como root se exige el usuario aislado (por defecto `scanner`). Sin root no hay
    forma de cambiar de usuario sin pedir contraseña, así que corren como el actual.
    SECOPS_USUARIO="" desactiva el aislamiento de forma explícita.
    """
    nombre = os.environ.get("SECOPS_USUARIO", "scanner")
    if os.geteuid() != 0 or not nombre:
        return Identidad(None, os.getuid(), os.getgid())
    try:
        entrada = pwd.getpwnam(nombre)
    except KeyError:
        raise ErrorConfiguracion(
            f"no existe el usuario {nombre!r} para ejecutar las herramientas: corré install_tools.sh"
        ) from None
    if entrada.pw_uid == 0:
        raise ErrorConfiguracion(f"el usuario de herramientas {nombre!r} no puede ser root")
    return Identidad(nombre, entrada.pw_uid, entrada.pw_gid)
