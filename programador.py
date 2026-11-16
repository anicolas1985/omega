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
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
sys.path.insert(0, str(RAIZ))

from escaner import programacion as prog  # noqa: E402
from escaner import repos, unicos  # noqa: E402

SERVICIO = os.environ.get("OMEGA_MODO") == "servicio"
DATOS = Path(os.environ.get("OMEGA_DATOS") or ("/datos" if SERVICIO else Path.home() / "omega-datos"))
CONFIG = DATOS / "config"
SECRETOS = DATOS / "secretos"
HISTORIAL = DATOS / "historial"
SECRETOS_MONTADOS = Path(os.environ.get("OMEGA_SECRETOS_MONTADOS", "/run/secrets"))
TAREA = os.environ.get("OMEGA_TAREA", "/opt/secops/app/tareas/omega")
LIMITES = {"clonar": 30 * 60, "escanear": 4 * 3600, "consolidado": 30 * 60, "enviar": 30 * 60}
REPOS = DATOS / "repos"              # carpeta de repos disponibles (se monta desde la máquina)
REPOS_UNICOS = DATOS / "repos" / "_unico"  # clones de versiones anteriores a 1.3.0, solo para limpiarlos
PROGRESO = HISTORIAL / "en_curso.json"   # lo escribe el escaneo y lo lee la web (progreso en vivo)


def entorno() -> dict[str, str]:
    """Variables para las tareas: las del sistema más el proxy guardado con programar.sh."""
    if SERVICIO:
        variables = {clave: valor for clave, valor in os.environ.items() if not clave.startswith("OMEGA_TOKEN")}
        variables.update(SECOPS_REPOS=str(DATOS / "repos"), SECOPS_INFORMES=str(DATOS / "informes"),
                         SECOPS_BASES=str(DATOS / "bases"), SECOPS_CACHE=str(DATOS / "bases" / "cache"),
                         SECOPS_TRABAJO=str(DATOS / "trabajo"), OMEGA_PROGRESO=str(PROGRESO))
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
    if paso == "escanear":
        PROGRESO.unlink(missing_ok=True)   # que la web no muestre el progreso del escaneo anterior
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


# ---------------------------------------------------------------- escaneo único (solo modo servicio)

def nombre_unico(pedido: dict) -> str:
    """Nombre del repo en el informe: el repo y, si se eligió, la subcarpeta."""
    nombre = pedido["ruta"][-1]
    if pedido.get("subcarpeta"):
        nombre = f"{nombre}-{pedido['subcarpeta'].replace('/', '-')}"
    return nombre[:100]


def log_unico(identificador: str):
    (HISTORIAL / "logs").mkdir(parents=True, exist_ok=True)
    return open(HISTORIAL / "logs" / f"unico_{identificador}.log", "a", encoding="utf-8")


def analizar_unico(pedido: dict) -> None:
    """Clona el repo con el token del pedido (que se borra al leerlo) y detecta qué contiene."""
    from escaner.carriles import grupos_sugeridos
    from escaner.clonado import ErrorOrigen, Origen, clonar
    from escaner.deteccion import detectar_repo

    identificador = pedido["id"]
    secreto = unicos.tomar_token(identificador)
    if not secreto and pedido.get("usar_guardado"):
        secreto = token("github").strip()
    try:
        unicos.cambiar_estado(CONFIG, identificador, ("pendiente-analisis",), "analizando")
    except unicos.ErrorPedido:
        return
    provisorio = REPOS / f".bajando-{identificador}"
    with log_unico(identificador) as log:
        def avisar(texto: str) -> None:
            log.write(texto + "\n")
            log.flush()
        try:
            origen = Origen(pedido["proveedor"], pedido["servidor"], tuple(pedido["ruta"]))
            commit = clonar(origen, provisorio, pedido.get("usuario", ""), secreto, pedido.get("ref", ""),
                            bool(pedido.get("historia")), avisar=avisar)
            secreto = ""
            # Solo un clon completo entra en la carpeta de repos: lo que quedó a medio bajar no aparece como repo.
            carpeta = repos.nombre_libre(REPOS, pedido["ruta"][-1])
            destino = REPOS / carpeta
            provisorio.replace(destino)
            avisar(f"Disponible en la carpeta de repos como {carpeta}")
            raiz = destino / pedido["subcarpeta"] if pedido.get("subcarpeta") else destino
            if not raiz.is_dir():
                raise ErrorOrigen(f"La subcarpeta {pedido['subcarpeta']} no existe en el repo")
            det, _ = detectar_repo(raiz)
            avisar(f"Lenguajes: {', '.join(det.lenguajes) or 'ninguno'} · Infraestructura: "
                   f"{', '.join(det.tecnologias) or 'ninguna'} · Archivos: {det.archivos}")
            unicos.cambiar_estado(CONFIG, identificador, ("analizando",), "analizado", commit=commit, carpeta=carpeta,
                                  lenguajes=list(det.lenguajes), tecnologias=list(det.tecnologias),
                                  archivos=det.archivos, marcos_iac=list(det.marcos_iac),
                                  sugeridos=sorted(grupos_sugeridos(det)), mensaje="")
        except Exception as error:  # cualquier falla deja el pedido en error, con el motivo ya enmascarado
            secreto = ""
            mensaje = str(error) if isinstance(error, ErrorOrigen) else f"Error inesperado: {error!r}"
            avisar(f"[!] {mensaje}")
            shutil.rmtree(provisorio, ignore_errors=True)
            unicos.actualizar(CONFIG, identificador, estado="error", mensaje=mensaje)


def escanear_unico(pedido: dict, ajustes: dict) -> None:
    identificador = pedido["id"]
    try:
        pedido = unicos.cambiar_estado(CONFIG, identificador, ("pendiente-escaneo",), "escaneando")
    except unicos.ErrorPedido:
        return
    inicio = datetime.now()
    publicar_estado(inicio, pedido["descripcion"])
    nombre = nombre_unico(pedido)
    raiz = REPOS / pedido["carpeta"] if pedido.get("carpeta") else REPOS_UNICOS / identificador / pedido["ruta"][-1]
    if pedido.get("subcarpeta"):
        raiz = raiz / pedido["subcarpeta"]
    variables = entorno()
    sin_kev = [] if pedido.get("kev") else ["--sin-kev"]
    registro = {"inicio": inicio.isoformat(timespec="minutes"), "repo": pedido["descripcion"], "motivo": "único",
                "resultado": "ok", "paso_fallido": None, "informe": None, "enviado": False,
                "log": f"logs/unico_{identificador}.log"}
    with log_unico(identificador) as log:
        log.write(f"\nCarriles elegidos: {', '.join(pedido['grupos'])}\n")
        comando = [TAREA, "escanear", str(raiz), "--out-base", str(DATOS / "informes"), "--repo-name", nombre,
                   "--carriles", ",".join(pedido["grupos"]), *sin_kev]
        if pedido.get("marcos"):
            comando += ["--marcos", ",".join(pedido["marcos"])]
        if not correr("escanear", comando, variables, "", log):
            registro.update(resultado="falla", paso_fallido="escanear")
        else:
            correr("consolidado", [TAREA, "consolidado", *sin_kev], variables, "", log)
            ultimo = DATOS / "informes" / nombre / "ultimo.txt"
            if ultimo.is_file():
                registro["informe"] = f"{nombre}/{ultimo.read_text().strip()}"
        if registro["informe"] and pedido.get("enviar"):
            if not ajustes["dd_url"]:
                log.write("\n[!] Se pidió enviar a DefectDojo pero falta la URL en Ajustes\n")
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
    final = "terminado" if registro["resultado"] == "ok" else "error"
    mensaje = "" if final == "terminado" else f"Falló en {registro['paso_fallido']}: ver el log"
    unicos.actualizar(CONFIG, identificador, estado=final, informe=registro["informe"],
                      enviado=registro["enviado"], mensaje=mensaje)


def atender_unicos(ajustes: dict) -> None:
    if not SERVICIO:
        return
    for pedido in reversed(unicos.listar(CONFIG)):  # los más viejos primero
        if pedido.get("estado") == "pendiente-analisis":
            analizar_unico(pedido)
        elif pedido.get("estado") == "pendiente-escaneo":
            escanear_unico(pedido, ajustes)
    unicos.limpiar(CONFIG, REPOS_UNICOS)  # el repo clonado queda en la carpeta de repos; se borra desde la web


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
        atender_unicos(ajustes)
        for programa, motivo in pendientes(ahora):
            inicio = datetime.now()
            publicar_estado(inicio, programa["repo"])
            marcar(programa["id"], inicio, motivo)
            ejecutar(programa, ajustes, motivo, inicio)
            atender_unicos(ajustes)   # un pedido único no espera a que termine toda la programación
        publicar_estado(datetime.now(), None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
