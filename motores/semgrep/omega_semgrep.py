#!/usr/bin/env python3
"""Envoltorio de `semgrep scan` para la imagen omega-v2-semgrep.

Recibe exactamente los mismos argumentos que el comando del contrato (omega/engines.py) y deja el SARIF
en la ruta de --output. Corre dos pasadas y une los resultados:

1. Semgrep con las reglas pedidas: es la referencia y la unica que entiende todas las reglas de reglas.yml
   (Opengrep no parsea 6 reglas de decoradores de JS/TS).
2. Opengrep con --enable-interfile, las mismas reglas mas /reglas/omega-flujos.yml: aporta los flujos entre
   archivos que Semgrep no ve. Esa pasada pierde algunos hallazgos sueltos, por eso no reemplaza a la 1.

Si una pasada falla o se pasa del plazo, se conserva la otra. Solo si fallan las dos el proceso sale con error.
Si los argumentos no son un `scan --sarif --output`, se delega tal cual en Semgrep (por ejemplo --version).
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

SEMGREP = os.environ.get("OMEGA_SEMGREP_BIN", "/usr/local/bin/semgrep")
OPENGREP = os.environ.get("OMEGA_OPENGREP_BIN", "/usr/local/bin/opengrep")
REGLAS_FLUJOS = os.environ.get('OMEGA_REGLAS_FLUJOS', '/reglas/omega-flujos.yml')
PLAZO_TOTAL = int(os.environ.get("OMEGA_SEMGREP_PLAZO", "780"))
PLAZO_SEMGREP = 0.6  # fraccion maxima del plazo para la pasada 1; el resto queda para Opengrep


def _aviso(texto):
    print("omega-semgrep: " + texto, file=sys.stderr)


def separar(args):
    """Devuelve (argumentos sin --output ni --metrics, ruta de salida) o None si no aplica el envoltorio."""
    if not args or args[0] != "scan" or "--sarif" not in args or "--output" not in args:
        return None
    i = args.index("--output")
    if i + 1 >= len(args):
        return None
    limpio, salto = [], False
    for valor in args:
        if salto:
            salto = False
        elif valor in ("--output", "--metrics"):
            salto = True
        else:
            limpio.append(valor)
    return limpio, args[i + 1]


def argumentos_opengrep(limpio):
    """Opengrep rechaza --metrics y avisa que --disable-version-check no tiene efecto."""
    resto = [a for a in limpio if a != "--disable-version-check"]
    # Los destinos (rutas sin guiones) van al final; --enable-interfile y las reglas de flujo van antes.
    return resto[:-1] + ["--enable-interfile", "--config", REGLAS_FLUJOS] + resto[-1:]


def leer_sarif(ruta):
    """El SARIF de una pasada, o None si falta o no tiene la forma esperada."""
    try:
        datos = json.loads(Path(ruta).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(datos, dict) or not isinstance(datos.get("runs"), list) or not datos["runs"]:
        return None
    return datos


def _clave(resultado):
    ubicacion = (resultado.get("locations") or [{}])[0].get("physicalLocation", {})
    region = ubicacion.get("region", {})
    return (resultado.get("ruleId"), ubicacion.get("artifactLocation", {}).get("uri"),
            region.get("startLine"), region.get("startColumn"), region.get("endLine"), region.get("endColumn"))


def unir(principal, adicional):
    """Suma a `principal` los resultados de `adicional` que no repiten ruleId y ubicacion."""
    if adicional is None:
        return principal
    run = principal["runs"][0]
    driver = run.setdefault("tool", {}).setdefault("driver", {})
    reglas = driver.setdefault("rules", [])
    indice = {regla.get("id"): n for n, regla in enumerate(reglas)}
    resultados = run.setdefault("results", [])
    vistos = {_clave(r): r for r in resultados}
    for extra in adicional["runs"]:
        reglas_extra = {n: r for n, r in enumerate(extra.get("tool", {}).get("driver", {}).get("rules", []))}
        for resultado in extra.get("results", []):
            if _clave(resultado) in vistos:
                original = vistos[_clave(resultado)].setdefault("properties", {})
                original["omegaEngines"] = sorted(set(original.get("omegaEngines", [])) |
                    set(resultado.get("properties", {}).get("omegaEngines", [])))
                continue
            vistos[_clave(resultado)] = resultado
            regla = resultado.get("ruleId")
            if regla not in indice:
                origen = reglas_extra.get(resultado.get("ruleIndex"))
                if origen is None:
                    origen = next((r for r in reglas_extra.values() if r.get("id") == regla), {"id": regla})
                indice[regla] = len(reglas)
                reglas.append(origen)
            if "ruleIndex" in resultado:
                resultado["ruleIndex"] = indice[regla]
            resultados.append(resultado)
    return principal


def _correr(nombre, comando, plazo, destino):
    """Corre una pasada. Devuelve el SARIF y el estado de la pasada."""
    if plazo < 5:
        _aviso(f"sin tiempo para la pasada {nombre}")
        return None, "failed"
    try:
        proceso = subprocess.run(comando, timeout=plazo, stdin=subprocess.DEVNULL, check=False)
    except subprocess.TimeoutExpired:
        _aviso(f"la pasada {nombre} se paso de {int(plazo)} s y se descarta")
        return None, "failed"
    except OSError as error:
        _aviso(f"la pasada {nombre} no pudo arrancar: {error}")
        return None, "failed"
    sarif = leer_sarif(destino)
    if sarif is None:
        _aviso(f"la pasada {nombre} termino con codigo {proceso.returncode} sin SARIF valido")
    elif proceso.returncode:
        # Opengrep sale con 2 si alguna regla no parsea pero igual deja los hallazgos del resto.
        _aviso(f"la pasada {nombre} termino con codigo {proceso.returncode}; se usan sus resultados")
    return sarif, "failed" if sarif is None else ("partial" if proceso.returncode else "ok")


def escanear(args, plazo_total=PLAZO_TOTAL):
    """Devuelve (SARIF unido, ruta de salida) o None si fallaron las dos pasadas."""
    separado = separar(args)
    salida = separado[1]
    limpio = separado[0]
    inicio = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="omega-semgrep-", dir=os.environ.get("TMPDIR", "/tmp")) as carpeta:
        uno = os.path.join(carpeta, "semgrep.sarif")
        dos = os.path.join(carpeta, "opengrep.sarif")
        primero, estado_sg = _correr("semgrep", [SEMGREP, *limpio, "--metrics", "off", "--output", uno],
                          plazo_total * PLAZO_SEMGREP, uno)
        restante = plazo_total - (time.monotonic() - inicio)
        segundo, estado_og = _correr("opengrep-interfile", [OPENGREP, *argumentos_opengrep(limpio), "--output", dos],
                          restante, dos)
        if primero is None and segundo is None:
            return None
        for document, name in ((primero, "semgrep"), (segundo, "opengrep")):
            for run in (document or {}).get("runs", []):
                for result in run.get("results", []):
                    result.setdefault("properties", {})["omegaEngines"] = [name]
        sarif = unir(primero, segundo) if primero is not None else segundo
        sarif["runs"][0].setdefault("properties", {})["omegaPasadas"] = {
            "semgrep": estado_sg, "opengrep": estado_og,
        }
    return sarif, salida


def main(argv):
    args = argv[1:]
    if separar(args) is None:
        os.execv(SEMGREP, [SEMGREP, *args])
    resultado = escanear(args)
    if resultado is None:
        _aviso("fallaron las dos pasadas, no hay SARIF")
        return 2
    sarif, salida = resultado
    destino = Path(salida)
    temporal = destino.with_name(destino.name + ".tmp")
    temporal.write_text(json.dumps(sarif, ensure_ascii=False))
    os.replace(temporal, destino)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
