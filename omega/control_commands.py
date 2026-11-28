"""Ediciones por control que preservan el contrato de entrada y salida de cada motor."""
import json
import shlex
from . import engines
from .errores import EntradaInvalida

# El parámetro se inserta antes de la fuente. Los valores se normalizan al guardar.
OPTIONS = {
    "cdxgen": ("--spec-version", ("1.5", "1.6")),
    "semgrep": ("--jobs", ("1", "2", "3", "4")),
    "trivy": ("--parallel", ("1", "2", "3", "4")),
    "trivy-fs": ("--parallel", ("1", "2", "3", "4")),
}


def command(motor, checks, value):
    argv = engines.scan_command(motor, checks)
    if not value:
        return argv
    if motor in OPTIONS:
        flag, values = OPTIONS[motor]
        if value not in values:
            raise EntradaInvalida("Valor de parámetro inválido")
        return [*argv[:-1], flag, value, argv[-1]]
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 900:
        raise EntradaInvalida("El plazo debe estar entre 1 y 900 segundos")
    return ["timeout", str(int(value)), *argv]


def parse(control, text):
    if control not in engines.CHECKS or not isinstance(text, str) or len(text) > 2048:
        raise EntradaInvalida("Comando o control inválido")
    motor = engines.CHECKS[control][1]
    if motor not in engines.enabled_images():
        raise EntradaInvalida("Motor sin imagen habilitada")
    argv = shlex.split(text)
    if argv == command(motor, [control], ""):
        return ""
    if len(argv) < 4:
        raise EntradaInvalida("Revisá la sintaxis de la ficha")
    value = argv[-2] if motor in OPTIONS else argv[1]
    if argv != command(motor, [control], value):
        raise EntradaInvalida("Mantené la sintaxis de la ficha y editá los parámetros indicados")
    return value


def settings(con):
    return {r[0]: r[1] for r in con.execute("SELECT control,value FROM control_commands")}


def snapshot(con, motors, checks, trial):
    configured = settings(con)
    if trial is not None:
        control, value = trial
        configured[control] = value
    return json.dumps({motor: argv for motor in motors
                       if (argv := configured_command(motor, checks, configured))})


def configured_command(motor, checks, configured):
    selected = list(engines.CHECKS) if checks is None else checks
    values = [configured[c] for c in selected if engines.CHECKS[c][1] == motor and configured.get(c)]
    if not values:
        return None
    # El motor compartido usa el menor paralelismo o versión solicitados.
    return command(motor, checks, min(values, key=float))


class CambioConcurrente(Exception):
    """El comando guardado cambió desde que se cargó la biblioteca de controles."""


def guardar(control, value, previous, actor):
    """Guarda el comando del control si nadie lo cambió desde `previous`, y lo deja en la auditoría."""
    from . import data
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT value FROM control_commands WHERE control=?", (control,)).fetchone()
        if previous != descriptor(control, row[0] if row else "")["command"]:
            raise CambioConcurrente("El comando cambió. Recargá la biblioteca antes de guardar.")
        con.execute("INSERT OR REPLACE INTO control_commands VALUES(?,?)", (control, value))
        con.execute("INSERT INTO audit_log(at,actor,action,resource,detail) VALUES(?,?,?,?,?)",
                    (data.now(), actor, "control.comando", control, descriptor(control, value)["command"]))
    return descriptor(control, value)


def descriptor(control, value):
    motor = engines.CHECKS[control][1]
    base = shlex.join(command(motor, [control], ""))
    if motor in OPTIONS:
        flag, allowed = OPTIONS[motor]
        hint = "Antes de la ruta de entrada podés agregar " + flag + " con uno de estos valores: " + ", ".join(allowed) + "."
    else:
        hint = "Podés anteponer timeout y un plazo de 1 a 900 segundos al lanzador."
    return {"command": shlex.join(command(motor, [control], value)), "base": base, "hint": hint}
