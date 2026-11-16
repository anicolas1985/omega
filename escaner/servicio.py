"""Modo servicio: Omega como un único contenedor de larga vida.

Es lo que corre `docker compose up` (y más adelante una tarea de ECS). Al arrancar:
  1. prepara las carpetas de datos en /datos (un solo volumen);
  2. levanta la web de gestión;
  3. baja las bases de vulnerabilidades si falta alguna (también las de OSV), quedaron incompletas o tienen más
     de 24 horas (lo vuelve a revisar cada hora);
  4. cada minuto hace una pasada del programador: escanea lo que venció y lo pedido desde la web
     (los escaneos únicos se atienden enseguida: la web avisa y el servicio no espera al minuto).

Los escaneos corren como procesos dentro de este mismo contenedor, uno por vez; adentro de cada
escaneo, las herramientas corren en paralelo. No usa el socket de Docker.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

APP = Path(os.environ.get("SECOPS_APP", "/opt/secops/app"))
DATOS = Path(os.environ.get("OMEGA_DATOS", "/datos"))
TAREA = os.environ.get("OMEGA_TAREA", str(APP / "tareas" / "omega"))
PUERTO = os.environ.get("OMEGA_WEB_PUERTO_INTERNO", "8080")
CARPETAS = ("repos", "bases", "trabajo", "informes", "config", "historial/logs", "secretos")
REVISION_BASES = 3600
VIGENCIA_BASES = 24 * 3600

detener = False


def aviso(texto: str) -> None:
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {texto}", flush=True)


def preparar() -> None:
    for carpeta in CARPETAS:
        (DATOS / carpeta).mkdir(parents=True, exist_ok=True)
    (DATOS / "secretos").chmod(0o700)
    os.environ.update(
        OMEGA_MODO="servicio", OMEGA_DATOS=str(DATOS), OMEGA_TAREA=TAREA,
        SECOPS_REPOS=str(DATOS / "repos"), SECOPS_INFORMES=str(DATOS / "informes"),
        SECOPS_BASES=str(DATOS / "bases"), SECOPS_CACHE=str(DATOS / "bases" / "cache"),
        SECOPS_TRABAJO=str(DATOS / "trabajo"),
        OMEGA_WEB_CONFIG=str(DATOS / "config"), OMEGA_WEB_HISTORIAL=str(DATOS / "historial"),
        OMEGA_WEB_INFORMES=str(DATOS / "informes"), OMEGA_WEB_REPOS=str(DATOS / "repos"),
    )


def bases_vencidas() -> bool:
    registro = DATOS / "bases" / "bases.json"
    if not (DATOS / "bases" / "trivy" / "db" / "trivy.db").is_file() or not registro.is_file():
        return True
    try:
        datos = json.loads(registro.read_text())
    except (OSError, ValueError):
        return True
    # Sin "osv" el registro es de antes de 1.4.0: faltan las bases offline de OSV aunque el resto esté al día.
    con_osv = isinstance(datos.get("osv"), dict) and bool(datos["osv"].get("ecosistemas"))
    return datos.get("completo") is not True or not con_osv or time.time() - registro.stat().st_mtime > VIGENCIA_BASES


def actualizar_bases() -> bool:
    with open(DATOS / "historial" / "bases.log", "a", encoding="utf-8") as log:
        log.write(f"\n=== {datetime.now():%Y-%m-%d %H:%M:%S}\n")
        log.flush()
        resultado = subprocess.run([TAREA, "bases"], stdout=log, stderr=subprocess.STDOUT, check=False)
    return resultado.returncode == 0


def iniciar_web() -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-m", "escaner.web", "--puerto", PUERTO], cwd=APP)


def esperar_al_minuto_siguiente() -> None:
    """Espera al minuto siguiente, o menos si la web avisó que hay un escaneo único para atender."""
    limite = (int(time.time()) // 60 + 1) * 60
    aviso_web = DATOS / "config" / ".despertar"
    while not detener and time.time() < limite:
        if aviso_web.exists():
            aviso_web.unlink(missing_ok=True)
            return
        time.sleep(1)


def al_recibir_senal(*_) -> None:
    global detener
    detener = True


def main(argv: list[str] | None = None) -> int:
    signal.signal(signal.SIGTERM, al_recibir_senal)
    signal.signal(signal.SIGINT, al_recibir_senal)
    preparar()
    version = (APP / "VERSION").read_text().strip() if (APP / "VERSION").is_file() else "?"
    aviso(f"Omega {version} en modo servicio. Datos en {DATOS}")
    sys.path.insert(0, str(APP))
    import programador  # noqa: E402  (lee las variables que deja preparar())

    web = iniciar_web()
    aviso(f"Web de gestión en el puerto {PUERTO} del contenedor")
    for nombre in ("github", "defectdojo"):
        if programador.token(nombre).strip() == "":
            aviso(f"Falta el token de {nombre}: docker compose exec omega omega tokens")
    ultima_revision = float("-inf")
    while not detener:
        if web.poll() is not None:
            aviso("La web se cerró: se vuelve a levantar")
            web = iniciar_web()
        if time.monotonic() - ultima_revision >= REVISION_BASES:
            ultima_revision = time.monotonic()
            if bases_vencidas():
                aviso("Actualizando las bases de vulnerabilidades (la primera vez tarda varios minutos)")
                aviso("Bases al día" if actualizar_bases() else "No se pudieron actualizar las bases: ver historial/bases.log")
        try:
            programador.main([])
        except Exception as error:  # una pasada fallida no tira abajo el servicio
            aviso(f"Error en la pasada del programador: {error!r}")
        esperar_al_minuto_siguiente()
    aviso("Deteniendo Omega")
    web.terminate()
    try:
        web.wait(timeout=10)
    except subprocess.TimeoutExpired:
        web.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
