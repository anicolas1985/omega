from . import repositorio as repo


def buscar(id):
    numero = int(id)
    return repo.por_id(numero)
