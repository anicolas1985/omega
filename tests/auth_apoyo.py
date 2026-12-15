"""Apoyo para las pruebas que entran con el admin inicial por la API."""
from omega import data


def aceptar_clave_inicial() -> None:
    """El admin inicial nace con cambio de contraseña obligatorio; estas pruebas no ejercitan ese paso."""
    with data.connect() as con:
        con.execute("UPDATE users SET must_change=0 WHERE username='admin'")
