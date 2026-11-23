from __future__ import annotations

from dataclasses import asdict, dataclass, fields

SEVERIDADES = ("critica", "alta", "media", "baja", "info", "indeterminada")
PRIORIDADES = ("P0", "P1", "P2", "P3", "P4")
ESTADOS_CARRIL = ("ok", "parcial", "fallo", "timeout", "omitido")

ETIQUETA_TIPO = {
    "secreto": "Secretos",
    "sca": "Dependencias (SCA)",
    "sast": "Código (SAST)",
    "datos": "Datos sensibles",
    "iac": "IaC, CI/CD y OpenAPI",
    "config": "Configuración",
    "privacidad": "Flujo de datos",
}
TIPOS = tuple(ETIQUETA_TIPO)

ETIQUETA_SEVERIDAD = {
    "critica": "Crítica",
    "alta": "Alta",
    "media": "Media",
    "baja": "Baja",
    "info": "Info", "indeterminada": "Indeterminada",
}

_ALIAS_SEVERIDAD = {
    "critical": "critica",
    "critica": "critica",
    "high": "alta",
    "error": "alta",
    "alta": "alta",
    "medium": "media",
    "moderate": "media",
    "warning": "media",
    "media": "media",
    "low": "baja",
    "note": "baja",
    "baja": "baja",
    "info": "info",
    "informational": "info",
    "negligible": "info",
    "none": "info",
}

LIMITE_TEXTO = 500


def normalizar_severidad(valor: object) -> str:
    # Sin dato de severidad no se puede descartar el hallazgo: se trata como media.
    if not isinstance(valor, str):
        return "media"
    return _ALIAS_SEVERIDAD.get(valor.strip().lower(), "media")


def severidad_de_cvss(puntaje: object) -> str:
    try:
        valor = float(puntaje)
    except (TypeError, ValueError):
        return "media"
    if valor >= 9.0:
        return "critica"
    if valor >= 7.0:
        return "alta"
    if valor >= 4.0:
        return "media"
    if valor > 0:
        return "baja"
    return "info"


def recortar(texto: object, limite: int = LIMITE_TEXTO) -> str:
    if not isinstance(texto, str):
        return ""
    texto = " ".join(texto.split())
    return texto if len(texto) <= limite else texto[: limite - 1] + "…"


@dataclass(frozen=True)
class Hallazgo:
    tipo: str
    regla: str
    titulo: str
    severidad: str
    herramientas: tuple[str, ...]
    archivo: str = ""
    linea: int = 0
    paquete: str = ""
    version: str = ""
    version_corregida: str = ""
    cve: str = ""
    prioridad: str = ""
    en_kev: bool = False
    epss: float | None = None
    nuevo: bool = False

    def __post_init__(self) -> None:
        if self.tipo not in TIPOS:
            raise ValueError(f"tipo de hallazgo desconocido: {self.tipo!r}")
        if self.severidad not in SEVERIDADES:
            raise ValueError(f"severidad desconocida: {self.severidad!r}")
        if self.prioridad and self.prioridad not in PRIORIDADES:
            raise ValueError(f"prioridad desconocida: {self.prioridad!r}")
        if not self.herramientas:
            raise ValueError("un hallazgo necesita al menos una herramienta")
        if not isinstance(self.linea, int) or self.linea < 0:
            raise ValueError(f"línea inválida: {self.linea!r}")
        if not self.regla:
            raise ValueError("un hallazgo necesita una regla o identificador")


def hallazgo_a_dict(h: Hallazgo) -> dict:
    datos = asdict(h)
    datos["herramientas"] = list(h.herramientas)
    return datos


_CAMPOS_HALLAZGO = {f.name for f in fields(Hallazgo)}


def hallazgo_desde_dict(datos: dict) -> Hallazgo:
    if not isinstance(datos, dict):
        raise ValueError("cada hallazgo debe ser un objeto JSON")
    valores = {k: v for k, v in datos.items() if k in _CAMPOS_HALLAZGO}
    valores["herramientas"] = tuple(valores.get("herramientas") or ())
    return Hallazgo(**valores)


@dataclass(frozen=True)
class ResultadoCarril:
    nombre: str
    estado: str
    duracion_s: float = 0.0
    codigo: int | None = None
    motivo: str = ""

    def __post_init__(self) -> None:
        if self.estado not in ESTADOS_CARRIL:
            raise ValueError(f"estado de carril desconocido: {self.estado!r}")

    @property
    def completo(self) -> bool:
        return self.estado in ("ok", "omitido")


ESTADO_EN_PALABRAS = {"fallo": "falló", "timeout": "se pasó del tiempo", "parcial": "quedó a medias"}


def motivo_incompleta(carriles: "list[ResultadoCarril] | list[dict]") -> str:
    """Por qué la cobertura quedó incompleta: qué carril falló y con qué motivo. Vacío si está completa."""
    partes = []
    for c in carriles:
        estado = c.get("estado", "") if isinstance(c, dict) else c.estado
        if estado in ("ok", "omitido"):
            continue
        nombre = c.get("nombre", "") if isinstance(c, dict) else c.nombre
        motivo = (c.get("motivo", "") if isinstance(c, dict) else c.motivo) or ""
        palabras = ESTADO_EN_PALABRAS.get(estado, estado)
        partes.append(f"{nombre} {palabras}" + (f" ({motivo})" if motivo else ""))
    return "; ".join(partes)


def resultado_desde_dict(datos: dict) -> ResultadoCarril:
    return ResultadoCarril(
        nombre=str(datos["nombre"]),
        estado=str(datos["estado"]),
        duracion_s=float(datos.get("duracion_s", 0.0)),
        codigo=datos.get("codigo"),
        motivo=str(datos.get("motivo", "")),
    )

