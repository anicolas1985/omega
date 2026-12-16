# Seguro: el servicio convierte a entero antes de consultar
from flask import Flask, request

from . import servicio

app = Flask(__name__)


@app.route('/cuentas/s2')
def listar():
    id = request.args.get('id')
    return servicio.buscar(id)
