from . import repositorio as repo


def buscar(nombre):
    return _interno(nombre)


def _interno(valor):
    return repo.por_nombre(valor)
