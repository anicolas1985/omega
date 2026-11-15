#!/usr/bin/env python3
"""Programador de Omega.

Revisa la programación, y para cada repo que ya venció (o que alguien pidió "escanear ahora"
desde la web) corre, uno por vez: clonar, escanear y, si está activado en los ajustes, enviar
a DefectDojo. Cada corrida queda en historial/. Si ya hay una pasada en curso, sale sin hacer nada.

Funciona de dos maneras:
  - en el servidor, lanzado por cron (programar.sh): usa los scripts clonar.sh, escanear.sh y
    enviar_defectdojo.sh, que abren un contenedor por tarea;
  - dentro del contenedor de servicio (OMEGA_MODO=servicio): corre las tareas como procesos.

Uso:  python3 programador.py            una pasada (lo que hace cron)
      python3 programador.py --listar   muestra la programación y la próxima ejecución
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
sys.path.insert(0, str(RAIZ))

from escaner import programacion as prog  # noqa: E402

SERVICIO = os.environ.get("OMEGA_MODO") == "servicio"
DATOS = Path(os.environ.get("OMEGA_DATOS") or ("/datos" if SERVICIO else Path.home() / "omega-datos"))
CONFIG = DATOS / "config"
SECRETOS = DATOS / "secretos"
HISTORIAL = DATOS / "historial"
SECRETOS_MONTADOS = Path(os.environ.get("OMEGA_SECRETOS_MONTADOS", "/run/secrets"))
TAREA = os.environ.get("OMEGA_TAREA", "/opt/secops/app/tareas/omega")
LIMITES = {"clonar": 30 * 60, "escanear": 4 * 3600, "consolidado": 30 * 60, "enviar": 30 * 60}


def entorno() -> dict[str, str]:
    """Variables para las tareas: las del sistema más el proxy guardado con programar.sh."""
    if SERVICIO:
        variables = {clave: valor for clave, valor in os.environ.items() if not clave.startswith("OMEGA_TOKEN")}
        variables.update(SECOPS_REPOS=str(DATOS / "repos"), SECOPS_INFORMES=str(DATOS / "informes"),
                         SECOPS_BASES=str(DATOS / "bases"), SECOPS_CACHE=str(DATOS / "bases" / "cache"),
                         SECOPS_TRABAJO=str(DATOS / "trabajo"))
        return variables
    variables = {"PATH": os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin", "HOME": str(Path.home()),
                 "OMEGA_DATOS": str(DATOS), "LANG": "C.UTF-8"}
    for clave in ("OMEGA_IMAGEN", "OMEGA_MEMORIA", "OMEGA_CPUS"):
        if os.environ.get(clave):
            variables[clave] = os.environ[clave]
    archivo = SECRETOS / "entorno.env"
    if archivo.is_file():
        for linea in archivo.read_text().splitlines():
            clave, _, valor = linea.partition("=")
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", clave.strip()):
                variables[clave.strip()] = valor.strip()
    return variables


def token(nombre: str) -> str:
    """Primero un secreto montado por el orquestador (/run/secrets/<nombre>), después secretos/<nombre>.token."""
    for archivo in (SECRETOS_MONTADOS / nombre, SECRETOS / f"{nombre}.token"):
        if archivo.is_file():
            return archivo.read_text().strip() + "\n"
    return "\n"


def pasos_escaneo(repo: str, nombre: str, ajustes: dict) -> list[tuple[str, list[str], str]]:
    sin_kev = [] if ajustes["consultar_kev"] else ["--sin-kev"]
    if not SERVICIO:
        return [("clonar", ["./clonar.sh", repo], token("github")),
                ("escanear", ["./escanear.sh", *([] if ajustes["consultar_kev"] else ["-k"]), repo], "")]
    informes = str(DATOS / "informes")
    return [("clonar", [TAREA, "clonar", "--token-stdin", repo], token("github")),
            ("escanear", [TAREA, "escanear", str(DATOS / "repos" / repo), "--out-base", informes,
                          "--repo-name", nombre, *sin_kev], ""),
            ("consolidado", [TAREA, "consolidado", *sin_kev], "")]


def paso_envio(destino: str) -> list[str]:
    if SERVICIO:
        return [TAREA, "enviar", "--token-stdin", destino]
    return ["./enviar_defectdojo.sh", destino]


def correr(paso: str, comando: list[str], variables: dict, entrada: str, log) -> bool:
    log.write(f"\n=== {paso}: {' '.join(comando)}\n")
    log.flush()
    try:
        resultado = subprocess.run(comando, input=entrada, text=True, cwd=RAIZ, env=variables,
                                   stdout=log, stderr=subprocess.STDOUT, timeout=LIMITES[paso])
    except subprocess.TimeoutExpired:
        log.write(f"\n[!] {paso} superó el límite de {LIMITES[paso] // 60} minutos\n")
        return False
    return resultado.returncode == 0


def ejecutar(programa: dict, ajustes: dict, motivo: str, inicio: datetime) -> dict:
    repo = programa["repo"]
    nombre = repo.split("/", 1)[1]
    (HISTORIAL / "logs").mkdir(parents=True, exist_ok=True)
    nombre_log = f"{inicio:%Y%m%d-%H%M%S}_{repo.replace('/', '_')}.log"
    variables = entorno()
    registro = {"inicio": inicio.isoformat(timespec="minutes"), "repo": repo, "motivo": motivo,
                "resultado": "ok", "paso_fallido": None, "informe": None, "enviado": False,
                "log": f"logs/{nombre_log}"}
    with open(HISTORIAL / "logs" / nombre_log, "w", encoding="utf-8") as log:
        for paso, comando, entrada in pasos_escaneo(repo, nombre, ajustes):
            if paso == "consolidado":   # el informe único es un extra: si falla, la corrida igual vale
                correr(paso, comando, variables, entrada, log)
                continue
            if not correr(paso, comando, variables, entrada, log):
                registro.update(resultado="falla", paso_fallido=paso)
                break
        ultimo = DATOS / "informes" / nombre / "ultimo.txt"
        if registro["resultado"] == "ok" and ultimo.is_file():
            registro["informe"] = f"{nombre}/{ultimo.read_text().strip()}"
        if registro["informe"] and ajustes["enviar_defectdojo"]:
            if not ajustes["dd_url"]:
                log.write("\n[!] El envío a DefectDojo está activado pero falta la URL en Ajustes\n")
                registro.update(resultado="falla", paso_fallido="enviar")
            else:
                variables.update(DD_URL=ajustes["dd_url"], DD_TIPO_PRODUCTO=ajustes["dd_tipo_producto"],
                                 DD_PREFIJO_PRODUCTO=ajustes["dd_prefijo_producto"])
                destino = str(DATOS / "informes" / registro["informe"])
                if correr("enviar", paso_envio(destino), variables, token("defectdojo"), log):
                    registro["enviado"] = True
                else:
                    registro.update(resultado="falla", paso_fallido="enviar")
    registro["fin"] = datetime.now().isoformat(timespec="minutes")
    with open(HISTORIAL / "corridas.jsonl", "a", encoding="utf-8") as archivo:
        archivo.write(json.dumps(registro, ensure_ascii=False) + "\n")
    return registro


def pendientes(ahora: datetime) -> list[tuple[dict, str]]:
    """Completa la fecha de creación de los programas nuevos y devuelve los que tocan."""
    with prog.bloqueo(CONFIG):
        programas = prog.cargar_programas(CONFIG)
        for programa in programas:
            programa.setdefault("creado", ahora.isoformat(timespec="minutes"))
        prog.guardar_programas(CONFIG, programas)
    elegidos = []
    for programa in programas:
        if programa.get("ahora"):
            elegidos.append((programa, "manual"))
        elif prog.vence(programa, ahora):
            elegidos.append((programa, "programado"))
    return elegidos


def marcar(identificador: str, inicio: datetime, motivo: str) -> None:
    with prog.bloqueo(CONFIG):
        programas = prog.cargar_programas(CONFIG)
        for programa in programas:
            if programa.get("id") == identificador:
                programa["ahora"] = False
                if motivo == "programado" or not programa.get("ultima"):
                    programa["ultima"] = inicio.isoformat(timespec="minutes")
        prog.guardar_programas(CONFIG, programas)


def publicar_estado(ahora: datetime, en_curso: str | None) -> None:
    """Deja para la web la próxima ejecución de cada repo, calculada con la hora del servidor."""
    with prog.bloqueo(CONFIG):
        programas = prog.cargar_programas(CONFIG)
    proximas = {}
    for programa in programas:
        if programa.get("activo", True) and programa.get("creado"):
            proximas[programa["id"]] = prog.proxima(programa, prog.referencia(programa)).isoformat(timespec="minutes")
    prog.escribir(CONFIG / "estado.json", {"actualizado": ahora.isoformat(timespec="minutes"),
                                           "en_curso": en_curso, "proximas": proximas})


def listar() -> int:
    ahora = datetime.now()
    with prog.bloqueo(CONFIG):
        programas = prog.cargar_programas(CONFIG)
    if not programas:
        print("No hay repos programados. Agregalos desde la web.")
    for programa in programas:
        siguiente = prog.proxima(programa, prog.referencia(programa)) if programa.get("creado") else None
        estado = "activo" if programa.get("activo", True) else "pausado"
        print(f"{programa['repo']:<40} {prog.describir(programa):<45} {estado:<8} "
              f"próxima: {siguiente:%Y-%m-%d %H:%M}" if siguiente else f"{programa['repo']}: pendiente")
    print(f"(hora del servidor: {ahora:%Y-%m-%d %H:%M})")
    return 0


def main(argv: list[str]) -> int:
    if "--listar" in argv:
        return listar()
    CONFIG.mkdir(parents=True, exist_ok=True)
    with open(CONFIG / ".programador", "a+") as cerrojo:
        try:
            fcntl.flock(cerrojo, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0  # ya hay una pasada en curso
        ahora = datetime.now()
        ajustes = prog.cargar_ajustes(CONFIG)
        for programa, motivo in pendientes(ahora):
            inicio = datetime.now()
            publicar_estado(inicio, programa["repo"])
            marcar(programa["id"], inicio, motivo)
            ejecutar(programa, ajustes, motivo, inicio)
        publicar_estado(datetime.now(), None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
