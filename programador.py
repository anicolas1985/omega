#!/usr/bin/env python3
"""Programador de Omega: lo lanza cron cada minuto en el servidor.

Revisa la programación, y para cada repo que ya venció (o que alguien pidió "escanear ahora"
desde la web) corre, uno por vez, los mismos scripts que se usan a mano:
clonar.sh, escanear.sh y, si está activado en los ajustes, enviar_defectdojo.sh.
Cada corrida queda en ~/omega-datos/historial. Si ya hay una corrida en curso, sale sin hacer nada.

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

DATOS = Path(os.environ.get("OMEGA_DATOS") or Path.home() / "omega-datos")
CONFIG = DATOS / "config"
SECRETOS = DATOS / "secretos"
HISTORIAL = DATOS / "historial"
LIMITES = {"clonar": 30 * 60, "escanear": 4 * 3600, "enviar": 30 * 60}


def entorno() -> dict[str, str]:
    """Variables para los scripts: las del sistema más el proxy guardado con programar.sh."""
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
    archivo = SECRETOS / f"{nombre}.token"
    return archivo.read_text().strip() + "\n" if archivo.is_file() else "\n"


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
        pasos = [("clonar", ["./clonar.sh", repo], token("github")),
                 ("escanear", ["./escanear.sh", *([] if ajustes["consultar_kev"] else ["-k"]), repo], "")]
        for paso, comando, entrada in pasos:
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
                if correr("enviar", ["./enviar_defectdojo.sh", destino], variables, token("defectdojo"), log):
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
        print("No hay repos programados. Agregalos desde la web (./web.sh iniciar).")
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
