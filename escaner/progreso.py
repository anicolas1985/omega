"""Progreso en vivo de un escaneo, para la web.

Si la variable OMEGA_PROGRESO apunta a un archivo, el escaneo lo reescribe (de forma atómica) cada vez
que cambia algo: qué etapa corre y, por herramienta, si está en espera, corriendo, terminada, con falla o
no elegida. La web lo lee para mostrar el avance. Sin la variable no hace nada.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path

# nombre del carril -> (herramienta, qué revisa)
DESCRIPCION = {
    "cdxgen": ("cdxgen", "Inventario de componentes"),
    "cdxgen-sbom": ("cdxgen", "Inventario de componentes"),
    "cdxgen-cbom": ("cdxgen", "Inventario de criptografía"),
    "trivy-sca": ("Trivy", "Dependencias (sobre el SBOM)"),
    "trivy-fs": ("Trivy", "Dependencias, secretos e infraestructura"),
    "grype": ("Grype", "Dependencias"),
    "osv": ("OSV-Scanner", "Dependencias"),
    "checkov": ("Checkov", "Infraestructura"),
    "semgrep": ("Semgrep", "Código inseguro"),
    "semgrep-datos": ("Semgrep", "Datos sensibles"),
    "bearer": ("Bearer", "Privacidad del código"),
    "bearer-dataflow": ("Bearer", "Flujo de datos"),
    "scorecard": ("Scorecard", "Buenas prácticas del repo"),
    "zizmor": ("zizmor", "Seguridad de los workflows de GitHub Actions"),
    "guarddog": ("GuardDog", "Código malicioso escondido en el repo"),
}
ETAPAS = {"preparando": "Preparando el repo", "herramientas": "Corriendo las herramientas",
          "procesando": "Uniendo y priorizando los hallazgos", "terminado": "Terminado"}


def describir(nombre: str) -> tuple[str, str]:
    return DESCRIPCION.get(nombre, (nombre, ""))


class Progreso:
    def __init__(self, ruta: Path | None):
        self.ruta = ruta
        self.candado = threading.Lock()
        self.datos: dict = {"etapa": "preparando", "inicio": time.time(), "repo": "", "commit": "", "carriles": {}}

    @classmethod
    def desde_entorno(cls) -> "Progreso":
        valor = os.environ.get("OMEGA_PROGRESO", "")
        return cls(Path(valor) if valor else None)

    def _guardar(self) -> None:
        if self.ruta is None:
            return
        try:
            self.ruta.parent.mkdir(parents=True, exist_ok=True)
            self.datos["actualizado"] = time.time()
            descriptor, temporal = tempfile.mkstemp(dir=self.ruta.parent, prefix=".progreso-")
            with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
                json.dump(self.datos, archivo, ensure_ascii=False)
            os.chmod(temporal, 0o644)
            os.replace(temporal, self.ruta)
        except OSError:
            pass  # el progreso es informativo: nunca frena un escaneo

    def _carril(self, nombre: str, estado: str) -> dict:
        herramienta, que = describir(nombre)
        return self.datos["carriles"].setdefault(nombre, {"herramienta": herramienta, "que": que, "estado": estado})

    def iniciar(self, repo: str, commit: str) -> None:
        with self.candado:
            self.datos.update(repo=repo, commit=commit)
            self._guardar()

    def planificar(self, carriles: list, no_corren: list) -> None:
        with self.candado:
            self.datos["etapa"] = "herramientas"
            for carril in carriles:
                self._carril(carril.nombre, "espera")
            for omitido in no_corren:
                estado = "falla" if omitido.estado == "fallo" else "no"
                self._carril(omitido.nombre, estado).update(estado=estado, motivo=omitido.motivo)
            self._guardar()

    def empezar(self, nombre: str) -> None:
        with self.candado:
            self._carril(nombre, "corre").update(estado="corre", desde=time.time())
            self._guardar()

    def terminar(self, nombre: str, estado: str, duracion: float, motivo: str = "") -> None:
        with self.candado:
            final = {"ok": "ok", "omitido": "no"}.get(estado, "falla")
            self._carril(nombre, final).update(estado=final, duracion=duracion, motivo=motivo)
            self._guardar()

    def etapa(self, etapa: str) -> None:
        with self.candado:
            self.datos["etapa"] = etapa
            self._guardar()


def leer(ruta: Path) -> dict | None:
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return datos if isinstance(datos, dict) and isinstance(datos.get("carriles"), dict) else None
