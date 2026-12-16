import sqlite3

con = sqlite3.connect('cuentas.db')


def por_id(id):
    cur = con.cursor()
    cur.execute('SELECT * FROM cuentas WHERE id = ' + str(id))
    return cur.fetchall()
