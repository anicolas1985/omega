import sqlite3

con = sqlite3.connect('cuentas.db')


def por_prefijo(prefijo):
    cur = con.cursor()
    cur.execute(f"SELECT * FROM cuentas WHERE nombre LIKE '{prefijo}'")
    return cur.fetchall()
