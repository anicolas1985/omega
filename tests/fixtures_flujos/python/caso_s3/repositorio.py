import sqlite3

con = sqlite3.connect('cuentas.db')


def por_nombre(nombre):
    cur = con.cursor()
    cur.execute("SELECT * FROM cuentas WHERE nombre = '" + nombre + "'")
    return cur.fetchall()
