# Seguro: consulta parametrizada en el repositorio
from flask import Flask, request

from . import servicio

app = Flask(__name__)


@app.route('/cuentas/s1')
def listar():
    nombre = request.args.get('nombre')
    return servicio.buscar(nombre)
