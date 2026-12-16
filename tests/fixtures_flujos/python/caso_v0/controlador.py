# Control: fuente y sumidero en la misma funcion. Todo motor deberia detectarlo.
import sqlite3

from flask import Flask, request

app = Flask(__name__)
con = sqlite3.connect('cuentas.db')


@app.route('/cuentas/v0')
def listar():
    nombre = request.args.get('nombre')
    cur = con.cursor()
    cur.execute("SELECT * FROM cuentas WHERE nombre = '" + nombre + "'")
    return cur.fetchall()
