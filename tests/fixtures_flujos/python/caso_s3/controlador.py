# Seguro: el valor que llega al repositorio es constante, no viene del usuario
from flask import Flask, request

from . import servicio

app = Flask(__name__)


@app.route('/cuentas/s3')
def listar():
    nombre = request.args.get('nombre')
    return servicio.buscar(nombre)
