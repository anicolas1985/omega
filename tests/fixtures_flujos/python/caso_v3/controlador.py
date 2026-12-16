# Dos niveles de servicio entre el controlador y el repositorio
from flask import Flask, request

from . import servicio

app = Flask(__name__)


@app.route('/cuentas/v3')
def listar():
    nombre = request.args.get('nombre')
    return servicio.buscar(nombre)
