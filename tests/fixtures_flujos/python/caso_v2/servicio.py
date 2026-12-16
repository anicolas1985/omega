from . import repositorio as repo


def buscar(nombre):
    filtro = nombre.strip() + '%'
    return repo.por_prefijo(filtro)
