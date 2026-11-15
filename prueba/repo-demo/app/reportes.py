import hashlib
import logging
import subprocess

import requests
import yaml


def cargar(texto):
    return yaml.load(texto)


def huella(dato):
    return hashlib.md5(dato.encode()).hexdigest()


def exportar(nombre):
    subprocess.call("tar czf /tmp/" + nombre + ".tgz /datos", shell=True)


def consultar(url, password):
    logging.info("consultando con password %s", password)
    return requests.get(url, verify=False)
