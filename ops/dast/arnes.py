"""Arnés de validación dinámica: corre dentro de un pod efímero y sellado.

Lee un plan JSON, comprueba que el pod no tenga salida de red, espera a la aplicación en localhost,
ejecuta cada comprobación y deja un resultado por hallazgo. Solo usa biblioteca estándar.

Entrada:  /plan/plan.json (o la ruta de DAST_PLAN)
Salida:   /salida/resultados.json (o DAST_SALIDA) y el mismo JSON por stdout, para leerlo con kubectl logs.
Variables: DAST_BASE_URL (por defecto http://127.0.0.1:8080), DAST_IMAGEN, DAST_COMMIT,
           OMEGA_CORE_IP (opcional: IP del Core que tampoco debe ser alcanzable).

Códigos de salida: 0 todo corrió; 3 la red no está sellada (no se ejecutó ninguna comprobación);
2 plan inválido.
"""
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ESTADOS = ("validado", "descartado", "no_probado")
MAX_COMPROBACIONES = 200
MAX_FRAGMENTO = 300
TIMEOUT = 10
LOG_ESPERA = 1.0
LOG_MAX_BYTES = 2_000_000
METODOS = ("GET", "POST")
# Destinos que no deben responder desde el pod: internet y el Core, por IP.
DESTINOS_PROHIBIDOS = [("1.1.1.1", 443), ("8.8.8.8", 53)]


class PlanInvalido(ValueError):
    pass


def validar_plan(plan):
    if not isinstance(plan, dict) or not isinstance(plan.get("hallazgos"), list):
        raise PlanInvalido("El plan necesita una lista 'hallazgos'")
    if len(plan["hallazgos"]) > MAX_COMPROBACIONES:
        raise PlanInvalido(f"Máximo {MAX_COMPROBACIONES} comprobaciones")
    for s in plan.get("sin_plan", []):
        if not isinstance(s, dict) or not isinstance(s.get("hallazgo"), str) or not isinstance(s.get("sin_plan"), str):
            raise PlanInvalido("Cada entrada de 'sin_plan' necesita 'hallazgo' y 'sin_plan' (motivo)")
    for i, c in enumerate(plan["hallazgos"]):
        if not isinstance(c, dict) or not isinstance(c.get("hallazgo"), str) or not c["hallazgo"]:
            raise PlanInvalido(f"Comprobación {i}: falta 'hallazgo'")
        if c.get("metodo", "GET") not in METODOS:
            raise PlanInvalido(f"Comprobación {i}: método no permitido")
        ruta = c.get("ruta")
        if not isinstance(ruta, str) or not ruta.startswith("/") or "://" in ruta or ruta.startswith("//"):
            raise PlanInvalido(f"Comprobación {i}: la ruta debe ser relativa, empezar con / y no tener esquema")
        confirma = c.get("confirma")
        if not isinstance(confirma, dict) or not ({"estado", "contiene", "en_log"} & set(confirma)):
            raise PlanInvalido(f"Comprobación {i}: 'confirma' necesita 'estado', 'contiene' o 'en_log'")
        if "estado" in confirma and not isinstance(confirma["estado"], int):
            raise PlanInvalido(f"Comprobación {i}: 'estado' debe ser un entero")
        if "contiene" in confirma and not isinstance(confirma["contiene"], str):
            raise PlanInvalido(f"Comprobación {i}: 'contiene' debe ser texto")
        if "en_log" in confirma and (not isinstance(confirma["en_log"], str) or not confirma["en_log"]):
            raise PlanInvalido(f"Comprobación {i}: 'en_log' debe ser un texto no vacío")
    return plan


def evaluar(comprobacion, estado_http, cuerpo, log=""):
    """Confirmado (validado) solo si se cumplen todas las condiciones de 'confirma'. Si no, descartado."""
    confirma = comprobacion["confirma"]
    if "estado" in confirma and estado_http != confirma["estado"]:
        return "descartado", f"estado HTTP {estado_http}, se esperaba {confirma['estado']}"
    if "contiene" in confirma and confirma["contiene"] not in cuerpo:
        return "descartado", "el patrón no aparece en la respuesta"
    if "en_log" in confirma and confirma["en_log"] not in log:
        return "descartado", "el valor enviado no aparece en el log de la aplicación"
    return "validado", "todas las condiciones de confirmación se cumplen"


def leer_log(ruta=None):
    """Contenido del log de la aplicación. Espera un instante para que el proceso vacíe su salida."""
    ruta = Path(ruta or os.environ.get("DAST_LOG", "/tmp/app.log"))
    time.sleep(LOG_ESPERA)
    try:
        return ruta.read_text(encoding="utf-8", errors="replace")[-LOG_MAX_BYTES:]
    except OSError:
        return ""


def red_sellada(destinos=DESTINOS_PROHIBIDOS, core_ip=None):
    """Devuelve los destinos que SÍ respondieron. Lista vacía = pod sellado."""
    lista = list(destinos)
    if core_ip:
        lista.append((core_ip, 8080))
    alcanzables = []
    for host, puerto in lista:
        try:
            with socket.create_connection((host, puerto), timeout=3):
                alcanzables.append(f"{host}:{puerto}")
        except OSError:
            pass
    return alcanzables


def esperar_app(base, segundos=60):
    limite = time.time() + segundos
    while time.time() < limite:
        try:
            urllib.request.urlopen(base + "/", timeout=3).close()
            return True
        except urllib.error.HTTPError:
            return True  # respondió, aunque sea 404
        except OSError:
            time.sleep(1)
    return False


def peticion(base, comprobacion):
    url = base + comprobacion["ruta"]
    datos = comprobacion.get("cuerpo", "").encode("utf-8") if comprobacion.get("metodo", "GET") == "POST" else None
    cabeceras = {"Content-Type": "application/x-www-form-urlencoded"} if datos is not None else {}
    req = urllib.request.Request(url, data=datos, headers=cabeceras, method=comprobacion.get("metodo", "GET"))
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200_000).decode("utf-8", "replace")


def sin_plan_resultados(plan, imagen="", commit=""):
    """Hallazgos que el planificador no pudo comprobar: quedan como no probados, con su motivo."""
    return [{"hallazgo": s["hallazgo"], "imagen": imagen, "commit": commit, "estado": "no_probado",
             "motivo": s["sin_plan"], "archivo": s.get("archivo"), "linea": s.get("linea")}
            for s in plan.get("sin_plan", [])]


def ejecutar(plan, base, imagen="", commit="", leer=leer_log):
    resultados = []
    for c in plan["hallazgos"]:
        base_res = {"hallazgo": c["hallazgo"], "imagen": imagen, "commit": commit,
                    "archivo": c.get("archivo"), "linea": c.get("linea"),
                    "peticion": {"metodo": c.get("metodo", "GET"), "ruta": c["ruta"]}}
        try:
            estado, cuerpo = peticion(base, c)
        except OSError as error:
            resultados.append({**base_res, "estado": "no_probado", "motivo": f"sin respuesta: {error.__class__.__name__}"})
            continue
        log = leer() if "en_log" in c["confirma"] else ""
        veredicto, motivo = evaluar(c, estado, cuerpo, log)
        evidencia = {"estado_http": estado, "fragmento": cuerpo[:MAX_FRAGMENTO]}
        if "en_log" in c["confirma"]:
            evidencia["en_log"] = c["confirma"]["en_log"] in log
        resultados.append({**base_res, "estado": veredicto, "motivo": motivo, "evidencia": evidencia})
    return resultados


def main():
    plan_ruta = Path(os.environ.get("DAST_PLAN", "/plan/plan.json"))
    salida = Path(os.environ.get("DAST_SALIDA", "/salida/resultados.json"))
    base = os.environ.get("DAST_BASE_URL", "http://127.0.0.1:8080").rstrip("/")
    imagen = os.environ.get("DAST_IMAGEN", "")
    commit = os.environ.get("DAST_COMMIT", "")
    try:
        plan = validar_plan(json.loads(plan_ruta.read_text(encoding="utf-8")))
    except (OSError, ValueError) as error:
        print(f"plan inválido: {error}", file=sys.stderr)
        return 2

    alcanzables = red_sellada(core_ip=os.environ.get("OMEGA_CORE_IP") or None)
    if alcanzables:
        # Sin sellado no se ejecuta nada: cada hallazgo queda como no probado, con la causa.
        resultados = [{"hallazgo": c["hallazgo"], "imagen": imagen, "commit": commit, "estado": "no_probado",
                       "motivo": "red no sellada: respondieron " + ", ".join(alcanzables)}
                      for c in plan["hallazgos"]]
        codigo = 3
    else:
        if not esperar_app(base):
            resultados = [{"hallazgo": c["hallazgo"], "imagen": imagen, "commit": commit, "estado": "no_probado",
                           "motivo": "la aplicación no respondió en localhost"} for c in plan["hallazgos"]]
        else:
            resultados = ejecutar(plan, base, imagen, commit)
        codigo = 0
    # Los hallazgos sin plan no desaparecen del resultado: se reportan como no probados.
    resultados += sin_plan_resultados(plan, imagen, commit)

    documento = {"version": 1, "sellado": not alcanzables, "imagen": imagen, "commit": commit,
                 "resultados": resultados,
                 "resumen": {e: sum(r["estado"] == e for r in resultados) for e in ESTADOS}}
    texto = json.dumps(documento, ensure_ascii=False, indent=2)
    try:
        salida.parent.mkdir(parents=True, exist_ok=True)
        salida.write_text(texto, encoding="utf-8")
    except OSError as error:
        print(f"no se pudo escribir la salida: {error}", file=sys.stderr)
    print(texto)
    return codigo


if __name__ == "__main__":
    sys.exit(main())
