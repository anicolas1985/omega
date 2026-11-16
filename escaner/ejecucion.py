from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Callable, Iterable

from .carriles import Carril
from .errores import ErrorConfiguracion
from .modelo import ResultadoCarril

MB = 1024 * 1024
LIMITE_SALIDA = 2048 * MB
LIMITE_LOG = 20 * MB
LIMITE_BREVE = 1 * MB
PATH_SISTEMA = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SIGXFSZ = 25
ESPERA_CIERRE = 10


@dataclass(frozen=True)
class EntornoHerramientas:
    usuario: str | None
    variables: dict[str, str]
    logs: Path
    runuser: str | None
    prlimit: str
    verbose: bool = False
    limite_salida: int = LIMITE_SALIDA
    limite_log: int = LIMITE_LOG


def binario_del_sistema(nombre: str) -> str:
    ruta = shutil.which(nombre, path=PATH_SISTEMA)
    if not ruta:
        raise ErrorConfiguracion(f"falta {nombre} en el sistema (paquete util-linux)")
    return ruta


def crear_entorno(usuario: str | None, variables: dict[str, str], logs: Path, verbose: bool) -> EntornoHerramientas:
    # runuser solo hace falta para bajar de root a otro usuario; sin root (contenedor) no se usa.
    runuser = binario_del_sistema("runuser") if usuario else None
    return EntornoHerramientas(usuario, variables, logs, runuser, binario_del_sistema("prlimit"), verbose)


def armar_comando(argv: Iterable[str], entorno: EntornoHerramientas) -> list[str]:
    """runuser deja a las herramientas sin root; prlimit acota el tamaño de los archivos que escriben.

    El entorno viaja por Popen(env=...) y no por la línea de comandos, así nada
    (un proxy con credenciales, por ejemplo) queda visible en la lista de procesos.
    """
    prefijo = [entorno.runuser, "-p", "-u", entorno.usuario, "--"] if entorno.usuario and entorno.runuser else []
    return [*prefijo, entorno.prlimit, f"--fsize={entorno.limite_salida}", "--", *argv]


def _drenar(flujo: IO[bytes], tope: int, al_recibir: Callable[[bytes], None]) -> None:
    # Sigue leyendo después del tope para que el proceso no se bloquee con el pipe lleno.
    recibidos = 0
    for bloque in iter(lambda: flujo.read(65536), b""):
        if recibidos < tope:
            al_recibir(bloque[: tope - recibidos])
        recibidos += len(bloque)
    if recibidos > tope:
        al_recibir(f"\n[... salida recortada: {recibidos - tope} bytes más]\n".encode())


def _terminar(proceso: subprocess.Popen) -> None:
    for senal in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proceso.pid, senal)
        except ProcessLookupError:
            return
        try:
            proceso.wait(timeout=ESPERA_CIERRE)
            return
        except subprocess.TimeoutExpired:
            continue


def evaluar_estado(carril: Carril, codigo: int | None, vencido: bool) -> tuple[str, str]:
    if vencido:
        return "timeout", f"superó {carril.timeout} s"
    # Con runuser (o un shell) de por medio, una muerte por señal llega como 128 + señal.
    if codigo in (-SIGXFSZ, 128 + SIGXFSZ):
        return "fallo", "superó el límite de tamaño de salida"
    if codigo is not None and codigo < 0:
        return "fallo", f"terminado por la señal {-codigo}"
    hay_salida = carril.salida.is_file() and carril.salida.stat().st_size > 0
    codigo_ok = codigo in carril.codigos_ok
    if codigo_ok and (hay_salida or carril.stdout_a_salida):
        return "ok", ""
    if hay_salida:
        return "parcial", f"código de salida {codigo}"
    if codigo_ok:
        return "parcial", "terminó bien pero no dejó salida"
    return "fallo", f"código de salida {codigo}, sin salida"


# Errores conocidos en los logs de las herramientas: (patrón, explicación). La explicación puede usar \1.
CAUSAS_CONOCIDAS = (
    (re.compile(r"could not load db for (\S+) ecosystem"),
     r"falta la base offline de OSV para \1: la baja la actualización de bases, salvo que OSV no la publique "
     r"(ConanCenter y Bioconductor no tienen)"),
    (re.compile(r"\b429\b|Too Many Requests"), "el servidor limitó las consultas (429)"),
    (re.compile(r"connection timed out|i/o timeout|Client.Timeout exceeded"), "se cortó la conexión de red"),
    (re.compile(r"no such host|Temporary failure in name resolution"), "no se pudo resolver un servidor (DNS)"),
    (re.compile(r"connection refused"), "un servidor rechazó la conexión"),
    (re.compile(r"certificate signed by unknown authority|CERTIFICATE_VERIFY_FAILED"),
     "certificado no reconocido (¿proxy que inspecciona TLS?)"),
)
MAX_LOG_CAUSA = 64 * 1024


def causa_en_log(log: Path) -> str:
    """La primera causa conocida que aparece al final del log, o vacío."""
    try:
        with open(log, "rb") as archivo:
            archivo.seek(max(0, archivo.seek(0, 2) - MAX_LOG_CAUSA))
            texto = archivo.read().decode("utf-8", errors="replace")
    except OSError:
        return ""
    for patron, explicacion in CAUSAS_CONOCIDAS:
        encontrado = patron.search(texto)
        if encontrado:
            return encontrado.expand(explicacion)
    return ""


def ejecutar_carril(carril: Carril, entorno: EntornoHerramientas) -> ResultadoCarril:
    log = entorno.logs / f"{carril.nombre}.log"
    comando = armar_comando(carril.argv, entorno)
    inicio = time.monotonic()

    with log.open("wb") as archivo_log:
        archivo_log.write(("$ " + " ".join(carril.argv) + "\n\n").encode())
        archivo_log.flush()
        destino_stdout = carril.salida.open("wb") if carril.stdout_a_salida else None
        try:
            proceso = subprocess.Popen(
                comando,
                stdin=subprocess.DEVNULL,
                stdout=destino_stdout or subprocess.PIPE,
                stderr=subprocess.PIPE if destino_stdout else subprocess.STDOUT,
                cwd=carril.cwd,
                env={**entorno.variables, **carril.env},
                start_new_session=True,
            )
        except OSError as error:
            if destino_stdout:
                destino_stdout.close()
            archivo_log.write(f"No se pudo iniciar: {error}\n".encode())
            return ResultadoCarril(carril.nombre, "fallo", 0.0, None, f"no se pudo iniciar: {error.strerror}")

        def al_recibir(bloque: bytes) -> None:
            # Un nieto que escapó del grupo puede seguir escribiendo después del cierre del log.
            if archivo_log.closed:
                return
            archivo_log.write(bloque)
            if entorno.verbose:
                for linea in bloque.decode("utf-8", errors="replace").splitlines():
                    print(f"[{carril.nombre}] {linea}", flush=True)

        flujo = proceso.stderr if destino_stdout else proceso.stdout
        lector = threading.Thread(target=_drenar, args=(flujo, entorno.limite_log, al_recibir), daemon=True)
        lector.start()

        vencido = False
        try:
            codigo: int | None = proceso.wait(timeout=carril.timeout)
        except subprocess.TimeoutExpired:
            vencido = True
            _terminar(proceso)
            codigo = proceso.poll()
        finally:
            lector.join(timeout=ESPERA_CIERRE)
            flujo.close()
            if destino_stdout:
                destino_stdout.close()

    estado, motivo = evaluar_estado(carril, codigo, vencido)
    if estado != "ok":
        causa = causa_en_log(log)
        if causa:
            motivo = f"{causa}; {motivo}" if motivo else causa
    return ResultadoCarril(carril.nombre, estado, round(time.monotonic() - inicio, 1), codigo, motivo)


def ejecutar_breve(argv: Iterable[str], entorno: EntornoHerramientas, timeout: int = 60) -> str | None:
    """Para comandos de consulta (versiones, estado de bases). None si no respondió bien."""
    try:
        proceso = subprocess.Popen(armar_comando(argv, entorno), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, env=dict(entorno.variables), start_new_session=True)
    except OSError:
        return None
    partes: list[bytes] = []
    lector = threading.Thread(target=_drenar, args=(proceso.stdout, LIMITE_BREVE, partes.append), daemon=True)
    lector.start()
    try:
        codigo = proceso.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminar(proceso)
        return None
    finally:
        lector.join(timeout=ESPERA_CIERRE)
        proceso.stdout.close()
    return b"".join(partes).decode("utf-8", errors="replace") if codigo == 0 else None


def ejecutar_en_paralelo(
    carriles: list[Carril],
    ejecutar: Callable[[Carril], ResultadoCarril],
    paralelo: int,
    latido: int,
    al_terminar: Callable[[Carril, ResultadoCarril], list[Carril]],
    informar: Callable[[str], None] = print,
) -> list[ResultadoCarril]:
    """Corre los carriles de a `paralelo`, del más pesado al más liviano.

    al_terminar recibe cada resultado y devuelve carriles nuevos a encolar: así se
    encadenan los que dependen de otro (Trivy sobre el SBOM, respaldo de cdxgen).
    """
    if paralelo < 1:
        raise ValueError("paralelo debe ser al menos 1")
    resultados: list[ResultadoCarril] = []
    activos: dict[Future, Carril] = {}
    inicios: dict[str, float] = {}
    candado = threading.Lock()

    def correr(carril: Carril) -> ResultadoCarril:
        with candado:
            inicios[carril.nombre] = time.monotonic()
        return ejecutar(carril)

    with ThreadPoolExecutor(max_workers=paralelo) as pool:
        def encolar(lista: list[Carril]) -> None:
            for carril in sorted(lista, key=lambda c: c.peso, reverse=True):
                activos[pool.submit(correr, carril)] = carril

        encolar(carriles)
        while activos:
            terminados, _ = wait(activos, timeout=latido or None, return_when=FIRST_COMPLETED)
            if not terminados:
                with candado:
                    en_curso = [f"{c.nombre} ({time.monotonic() - inicios[c.nombre]:.0f} s)"
                                for c in activos.values() if c.nombre in inicios]
                informar("  en curso: " + ", ".join(en_curso))
                continue
            for futuro in terminados:
                carril = activos.pop(futuro)
                resultado = futuro.result()
                resultados.append(resultado)
                detalle = f" — {resultado.motivo}" if resultado.motivo else ""
                informar(f"  [{resultado.estado}] {resultado.nombre} ({resultado.duracion_s} s){detalle}")
                encolar(al_terminar(carril, resultado))
    return resultados
