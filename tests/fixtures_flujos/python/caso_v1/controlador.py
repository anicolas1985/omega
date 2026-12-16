# Passthrough directo: parametro HTTP, servicio y repositorio con concatenacion
from flask import Flask, request

from . import servicio

app = Flask(__name__)


@app.route('/cuentas/v1')
def listar():
    nombre = request.args.get('nombre')
    return servicio.buscar(nombre)
