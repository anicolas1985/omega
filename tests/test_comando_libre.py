import json
import sqlite3
import unittest

from omega import control_commands as cc
from omega.errores import EntradaInvalida


class ComandoLibre(unittest.TestCase):
    def test_prueba_acepta_el_binario_del_motor_con_argumentos(self):
        self.assertEqual(cc.parse("sast", "semgrep --config=p/default --json /repo", prueba=True),
                         ["semgrep", "--config=p/default", "--json", "/repo"])

    def test_guardar_no_acepta_comando_libre(self):
        with self.assertRaises(EntradaInvalida):
            cc.parse("sast", "semgrep --config=p/default /repo")

    def test_rechaza_lo_que_no_valida_la_regex(self):
        for texto in ("semgrep --config x;id /repo", "semgrep $(id) /repo", "semgrep 'a b' /repo",
                      "semgrep  --json /repo", "semgrep /repo\nid", "semgrep"):
            with self.subTest(texto=texto), self.assertRaises(EntradaInvalida):
                cc.parse("sast", texto, prueba=True)

    def test_rechaza_otro_binario(self):
        with self.assertRaises(EntradaInvalida):
            cc.parse("sast", "sh -c id", prueba=True)

    def test_motor_con_lanzador_fijo_no_admite_comando_libre(self):
        with self.assertRaises(EntradaInvalida):
            cc.parse("grype", "grype -o json /repo", prueba=True)

    def test_la_prueba_congela_el_comando_libre_solo_para_su_motor(self):
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE control_commands(control TEXT PRIMARY KEY,value TEXT NOT NULL)")
        libre = ["semgrep", "--json", "/repo"]
        plan = json.loads(cc.snapshot(con, ["semgrep"], ["sast"], ("sast", libre)))
        self.assertEqual(plan, {"semgrep": libre})


if __name__ == "__main__":
    unittest.main()
