"""Errores que OMEGA le explica a quien la usa."""


class EntradaInvalida(ValueError):
    """Dato de entrada inválido. El mensaje lo escribe OMEGA para el usuario y la API lo muestra tal cual.

    Hereda de ValueError: todo `except ValueError` existente lo sigue atrapando. Un ValueError común (por
    ejemplo, de la biblioteca estándar) no se muestra: la API responde «Datos inválidos».
    """
