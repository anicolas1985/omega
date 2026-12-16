# El servicio transforma el valor (trim y armado) pero no lo sanea
from flask import Flask, request

from . import servicio

app = Flask(__name__)


@app.route('/cuentas/v2')
def listar():
    nombre = request.args.get('nombre')
    return servicio.buscar(nombre)
