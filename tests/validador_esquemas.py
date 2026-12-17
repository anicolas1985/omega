"""Validador mínimo de JSON Schema para las pruebas de contrato (el producto no depende de jsonschema).

Entiende: type (incluido «nullable»), enum, required, properties, additionalProperties (bool o esquema),
items, pattern, minimum y maxLength. Devuelve la lista de incumplimientos, vacía si el valor cumple.
"""
import re

TIPOS = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "null": lambda v: v is None,
}


def validar(valor, esquema: dict, ruta: str = "$") -> list[str]:
    if valor is None and esquema.get("nullable"):
        return []
    errores: list[str] = []
    tipo = esquema.get("type")
    if tipo is not None:
        if tipo not in TIPOS:
            return [f"{ruta}: tipo de esquema desconocido {tipo!r}"]
        if not TIPOS[tipo](valor):
            return [f"{ruta}: se esperaba {tipo} y llegó {type(valor).__name__}"]
    if "enum" in esquema and valor not in esquema["enum"]:
        errores.append(f"{ruta}: {valor!r} no está en {esquema['enum']}")
    if isinstance(valor, str):
        if "pattern" in esquema and not re.search(esquema["pattern"], valor):
            errores.append(f"{ruta}: no cumple el patrón {esquema['pattern']}")
        if "maxLength" in esquema and len(valor) > esquema["maxLength"]:
            errores.append(f"{ruta}: supera {esquema['maxLength']} caracteres")
    if isinstance(valor, int) and not isinstance(valor, bool) and "minimum" in esquema and valor < esquema["minimum"]:
        errores.append(f"{ruta}: es menor que {esquema['minimum']}")
    if isinstance(valor, dict):
        propiedades = esquema.get("properties", {})
        for nombre in esquema.get("required", []):
            if nombre not in valor:
                errores.append(f"{ruta}: falta «{nombre}»")
        adicionales = esquema.get("additionalProperties", True)
        for nombre, sub in valor.items():
            if nombre in propiedades:
                errores += validar(sub, propiedades[nombre], f"{ruta}.{nombre}")
            elif adicionales is False:
                errores.append(f"{ruta}: propiedad no declarada «{nombre}»")
            elif isinstance(adicionales, dict):
                errores += validar(sub, adicionales, f"{ruta}.{nombre}")
    if isinstance(valor, list) and "items" in esquema:
        for i, sub in enumerate(valor):
            errores += validar(sub, esquema["items"], f"{ruta}[{i}]")
    return errores
