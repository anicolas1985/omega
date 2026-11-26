from __future__ import annotations

from dataclasses import dataclass

SEVERIDADES = ("critica", "alta", "media", "baja", "info", "indeterminada")
PRIORIDADES = ("P0", "P1", "P2", "P3", "P4")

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
