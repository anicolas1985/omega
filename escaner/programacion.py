"""Programación de escaneos: qué repo se escanea, cada cuánto y a qué hora.

La comparten el programador del servidor (programador.py) y la web. El estado vive en
archivos JSON dentro de ~/omega-datos/config, escritos de forma atómica y con bloqueo,
porque la web y el programador pueden escribirlos al mismo tiempo.
Corre en Python 3.10 o superior, que es lo que trae Ubuntu 22.04.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import secrets
import tempfile
from datetime import date, datetime, time, timedelta
from pathlib import Path

FRECUENCIAS = {"semanal": "Semanal", "quincenal": "Cada 15 días", "mensual": "Mensual"}
DIAS_SEMANA = ["Lunes", "Martes", "Miércoles", "Jueves", "Viernes", "Sábado", "Domingo"]
REPO_VALIDO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
HORA_VALIDA = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
DIA_MES_MAXIMO = 28  # así todos los meses tienen ese día
AJUSTES_POR_DEFECTO = {
    "enviar_defectdojo": True,
    "dd_url": "",
    "dd_tipo_producto": "SecOps Repos",
    "dd_prefijo_producto": "",
    "consultar_kev": True,
    # Servidores de Git a los que el escaneo único puede conectarse. '*' reemplaza una parte del nombre.
    "servidores_git": ["github.com", "gitlab.com", "git-codecommit.*.amazonaws.com"],
}
MAX_SERVIDORES_GIT = 30


class ErrorProgramacion(ValueError):
    pass


# ---------------------------------------------------------------- archivos

@contextlib.contextmanager
def bloqueo(config: Path):
    """Bloqueo exclusivo entre la web y el programador mientras leen y escriben."""
    config.mkdir(parents=True, exist_ok=True)
    with open(config / ".bloqueo", "a+") as archivo:
        fcntl.flock(archivo, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(archivo, fcntl.LOCK_UN)


def leer(ruta: Path, defecto):
    try:
        return json.loads(ruta.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return defecto
    except ValueError as error:
        raise ErrorProgramacion(f"{ruta.name} está dañado: {error}") from None


def escribir(ruta: Path, datos) -> None:
    ruta.parent.mkdir(parents=True, exist_ok=True)
    fd, temporal = tempfile.mkstemp(dir=ruta.parent, prefix=f".{ruta.name}.")
    with os.fdopen(fd, "w", encoding="utf-8") as archivo:
        json.dump(datos, archivo, ensure_ascii=False, indent=2)
        archivo.write("\n")
    os.replace(temporal, ruta)


def cargar_programas(config: Path) -> list[dict]:
    datos = leer(config / "programacion.json", {"programas": []})
    programas = datos.get("programas", []) if isinstance(datos, dict) else []
    return [p for p in programas if isinstance(p, dict)]


def guardar_programas(config: Path, programas: list[dict]) -> None:
    escribir(config / "programacion.json", {"programas": programas})


def cargar_ajustes(config: Path) -> dict:
    datos = leer(config / "ajustes.json", {})
    ajustes = dict(AJUSTES_POR_DEFECTO)
    if isinstance(datos, dict):
        ajustes.update({k: v for k, v in datos.items() if k in AJUSTES_POR_DEFECTO})
    return ajustes


def guardar_ajustes(config: Path, ajustes: dict) -> None:
    escribir(config / "ajustes.json", validar_ajustes(ajustes))


# ---------------------------------------------------------------- validación

def _entero(valor, nombre: str, minimo: int, maximo: int) -> int:
    try:
        numero = int(valor)
    except (TypeError, ValueError):
        raise ErrorProgramacion(f"{nombre}: tiene que ser un número") from None
    if not minimo <= numero <= maximo:
        raise ErrorProgramacion(f"{nombre}: tiene que estar entre {minimo} y {maximo}")
    return numero


def validar_programa(datos: dict, hoy: date) -> dict:
    """Devuelve un programa limpio a partir de lo que llega del formulario."""
    repo = str(datos.get("repo", "")).strip().removesuffix(".git")
    if not REPO_VALIDO.match(repo) or "/.." in repo or repo.startswith(".."):
        raise ErrorProgramacion("Repo: escribilo como dueño/repo, por ejemplo mi-org/pagos-api")
    frecuencia = str(datos.get("frecuencia", ""))
    if frecuencia not in FRECUENCIAS:
        raise ErrorProgramacion("Frecuencia: elegí semanal, cada 15 días o mensual")
    hora = str(datos.get("hora", "")).strip()
    if not HORA_VALIDA.match(hora):
        raise ErrorProgramacion("Hora: usá el formato HH:MM, por ejemplo 02:30")
    programa = {"repo": repo, "frecuencia": frecuencia, "hora": hora,
                "activo": bool(datos.get("activo", True))}
    if frecuencia == "semanal":
        programa["dia_semana"] = _entero(datos.get("dia_semana"), "Día de la semana", 0, 6)
    elif frecuencia == "mensual":
        programa["dia_mes"] = _entero(datos.get("dia_mes"), "Día del mes", 1, DIA_MES_MAXIMO)
    else:
        try:
            desde = date.fromisoformat(str(datos.get("desde") or hoy.isoformat()))
        except ValueError:
            raise ErrorProgramacion("Primera fecha: usá el formato AAAA-MM-DD") from None
        programa["desde"] = desde.isoformat()
    return programa


def validar_ajustes(datos: dict) -> dict:
    url = str(datos.get("dd_url", "")).strip().rstrip("/")
    if url and not url.startswith("https://"):
        raise ErrorProgramacion("URL de DefectDojo: tiene que empezar con https://")
    tipo = str(datos.get("dd_tipo_producto", "")).strip() or AJUSTES_POR_DEFECTO["dd_tipo_producto"]
    prefijo = str(datos.get("dd_prefijo_producto", "")).strip()
    if len(tipo) > 120 or len(prefijo) > 40:
        raise ErrorProgramacion("Tipo de producto o prefijo demasiado largos")
    return {"enviar_defectdojo": bool(datos.get("enviar_defectdojo")), "dd_url": url,
            "dd_tipo_producto": tipo, "dd_prefijo_producto": prefijo,
            "consultar_kev": bool(datos.get("consultar_kev")),
            "servidores_git": validar_servidores(datos.get("servidores_git", AJUSTES_POR_DEFECTO["servidores_git"]))}


def validar_servidores(valor) -> list[str]:
    """Acepta una lista o un texto con un servidor por línea (como llega del formulario)."""
    from .clonado import servidor_valido  # import local: clonado no depende de programacion
    lineas = valor.splitlines() if isinstance(valor, str) else list(valor)
    servidores: list[str] = []
    for linea in lineas:
        servidor = str(linea).strip().lower()
        if not servidor or servidor in servidores:
            continue
        if not servidor_valido(servidor) or servidor.startswith("*.") and servidor.count(".") < 2:
            raise ErrorProgramacion(f"Servidor de Git no válido: {servidor} (ejemplos: github.com, "
                                    f"gitlab.miempresa.com, git-codecommit.*.amazonaws.com)")
        servidores.append(servidor)
    if len(servidores) > MAX_SERVIDORES_GIT:
        raise ErrorProgramacion(f"Como máximo {MAX_SERVIDORES_GIT} servidores de Git")
    return servidores


def agregar(programas: list[dict], nuevo: dict, ahora: datetime) -> dict:
    if any(p.get("repo") == nuevo["repo"] for p in programas):
        raise ErrorProgramacion(f"{nuevo['repo']} ya está programado: editalo en la lista")
    programa = {**nuevo, "id": secrets.token_hex(6), "creado": ahora.isoformat(timespec="minutes"),
                "ultima": None, "ahora": False}
    programas.append(programa)
    return programa


def actualizar(programas: list[dict], identificador: str, cambios: dict) -> dict:
    programa = buscar(programas, identificador)
    for clave in ("dia_semana", "dia_mes", "desde"):
        programa.pop(clave, None)
    programa.update(cambios)
    return programa


def buscar(programas: list[dict], identificador: str) -> dict:
    for programa in programas:
        if programa.get("id") == identificador:
            return programa
    raise ErrorProgramacion("Ese repo ya no está en la programación")


# ---------------------------------------------------------------- fechas

def _a_las(dia: date, hora: str) -> datetime:
    horas, minutos = (int(x) for x in hora.split(":"))
    return datetime.combine(dia, time(horas, minutos))


def proxima(programa: dict, despues: datetime) -> datetime:
    """Primera ejecución programada estrictamente posterior a `despues`."""
    hora = programa["hora"]
    frecuencia = programa["frecuencia"]
    if frecuencia == "semanal":
        for desfase in range(8):
            dia = despues.date() + timedelta(days=desfase)
            candidato = _a_las(dia, hora)
            if dia.weekday() == programa["dia_semana"] and candidato > despues:
                return candidato
    elif frecuencia == "quincenal":
        inicio = _a_las(date.fromisoformat(programa["desde"]), hora)
        if inicio > despues:
            return inicio
        periodos = (despues - inicio) // timedelta(days=15) + 1
        return inicio + periodos * timedelta(days=15)
    elif frecuencia == "mensual":
        anio, mes = despues.year, despues.month
        for _ in range(13):
            candidato = _a_las(date(anio, mes, programa["dia_mes"]), hora)
            if candidato > despues:
                return candidato
            anio, mes = (anio + 1, 1) if mes == 12 else (anio, mes + 1)
    raise ErrorProgramacion(f"Programa inválido: {programa.get('repo')}")


def referencia(programa: dict) -> datetime:
    """Desde cuándo se cuenta: la última corrida o, si nunca corrió, el momento en que se creó."""
    return datetime.fromisoformat(programa.get("ultima") or programa["creado"])


def vence(programa: dict, ahora: datetime) -> bool:
    return programa.get("activo", True) and proxima(programa, referencia(programa)) <= ahora


def describir(programa: dict) -> str:
    frecuencia = programa.get("frecuencia")
    hora = programa.get("hora", "")
    if frecuencia == "semanal":
        return f"Todos los {DIAS_SEMANA[programa['dia_semana']].lower()} a las {hora}"
    if frecuencia == "mensual":
        return f"El día {programa['dia_mes']} de cada mes a las {hora}"
    if frecuencia == "quincenal":
        return f"Cada 15 días desde el {programa['desde']} a las {hora}"
    return "?"


# ---------------------------------------------------------------- historial de corridas

@contextlib.contextmanager
def candado_corridas(historial: Path):
    """Exclusión entre quien agrega corridas (el programador) y quien borra (la web)."""
    historial.mkdir(parents=True, exist_ok=True)
    with open(historial / "corridas.lock", "a") as archivo:
        fcntl.flock(archivo, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(archivo, fcntl.LOCK_UN)


def agregar_corrida(historial: Path, registro: dict) -> None:
    with candado_corridas(historial):
        with open(historial / "corridas.jsonl", "a", encoding="utf-8") as archivo:
            archivo.write(json.dumps(registro, ensure_ascii=False) + "\n")


def quitar_corridas(historial: Path, quitar) -> list[dict]:
    """Saca del historial las corridas para las que quitar(corrida) es verdadero. Devuelve las que sacó."""
    with candado_corridas(historial):
        ruta = historial / "corridas.jsonl"
        try:
            lineas = ruta.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []
        quedan, sacadas = [], []
        for linea in lineas:
            try:
                corrida = json.loads(linea)
            except ValueError:
                quedan.append(linea)
                continue
            if isinstance(corrida, dict) and quitar(corrida):
                sacadas.append(corrida)
            else:
                quedan.append(linea)
        if sacadas:
            temporal = ruta.with_name(".corridas.jsonl.tmp")
            temporal.write_text("".join(l + "\n" for l in quedan), encoding="utf-8")
            os.replace(temporal, ruta)
        return sacadas
