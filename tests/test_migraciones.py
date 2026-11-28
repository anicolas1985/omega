import re
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import auth, data, migraciones


def columnas(con, tabla):
    return {fila[1] for fila in con.execute(f"PRAGMA table_info({tabla})")}


class Migraciones(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        parche = patch.object(data, "ROOT", Path(self.tmp.name))
        parche.start()
        self.addCleanup(parche.stop)
        self.addCleanup(self.tmp.cleanup)

    def base(self):
        return sqlite3.connect(Path(self.tmp.name) / "omega-v2.sqlite3", isolation_level=None)

    def test_base_nueva_nace_al_dia(self):
        data.initialize()
        auth.initialize()
        con = self.base()
        self.assertEqual(migraciones.version(con), len(migraciones.MIGRACIONES))
        self.assertTrue({"exit_code", "heartbeat", "job", "execution_details"} <= columnas(con, "engine_tasks"))
        self.assertTrue({"source", "external_id"} <= columnas(con, "users"))
        con.close()

    def test_base_existente_se_pone_al_dia_una_sola_vez(self):
        con = self.base()
        con.executescript("""
            CREATE TABLE engine_tasks(evaluation_id TEXT NOT NULL, motor TEXT NOT NULL, stage TEXT NOT NULL,
              state TEXT NOT NULL, started TEXT NOT NULL, finished TEXT, detail TEXT NOT NULL DEFAULT '',
              PRIMARY KEY(evaluation_id,motor,stage));
            CREATE TABLE users(username TEXT PRIMARY KEY, display TEXT NOT NULL, role TEXT NOT NULL,
              salt TEXT NOT NULL, pw_hash TEXT NOT NULL, iterations INTEGER NOT NULL,
              active INTEGER NOT NULL DEFAULT 1, failures INTEGER NOT NULL DEFAULT 0,
              locked_until TEXT, created TEXT NOT NULL, updated TEXT NOT NULL);
            INSERT INTO users(username,display,role,salt,pw_hash,iterations,created,updated)
              VALUES('vieja','Vieja','lector','s','h',1,'2026-01-01','2026-01-01');
            CREATE TABLE kev(cve TEXT PRIMARY KEY, added TEXT NOT NULL, name TEXT NOT NULL);
            INSERT INTO kev VALUES('CVE-2021-44228','2021-12-10','Log4Shell');
        """)
        con.close()
        data.initialize()
        data.initialize()  # idempotente
        con = self.base()
        self.assertEqual(migraciones.version(con), len(migraciones.MIGRACIONES))
        self.assertIn("execution_details", columnas(con, "engine_tasks"))
        self.assertEqual(con.execute("SELECT source FROM users WHERE username='vieja'").fetchone()[0], "local")
        self.assertEqual(con.execute("SELECT ransomware FROM kev").fetchone()[0], 0)
        con.close()

    def test_base_mas_nueva_que_el_codigo_no_se_toca(self):
        data.initialize()
        con = self.base()
        con.execute("PRAGMA user_version=99")
        self.assertEqual(migraciones.aplicar(con), 99)
        con.close()

    def test_una_migracion_que_falla_no_deja_cambios_a_medias(self):
        data.initialize()
        con = self.base()

        def falla(c):
            migraciones.agregar_columna(c, "engine_tasks", "a_medias", "TEXT")
            raise RuntimeError("error simulado")

        lista = list(migraciones.MIGRACIONES) + [("prueba", falla)]
        with patch.object(migraciones, "MIGRACIONES", lista), self.assertRaises(RuntimeError):
            migraciones.aplicar(con)
        self.assertEqual(migraciones.version(con), len(lista) - 1)
        self.assertNotIn("a_medias", columnas(con, "engine_tasks"))
        con.close()

    def test_nombres_invalidos_se_rechazan(self):
        con = self.base()
        with self.assertRaises(ValueError):
            migraciones.agregar_columna(con, "users; DROP TABLE users", "x", "TEXT")
        con.close()




class TablasRegistradas(unittest.TestCase):
    def test_cada_tabla_del_codigo_esta_registrada(self):
        raiz = Path(__file__).resolve().parent.parent / "omega"
        encontradas = set()
        for archivo in raiz.rglob("*.py"):
            encontradas |= set(re.findall(r"CREATE TABLE IF NOT EXISTS\s+(\w+)", archivo.read_text()))
        self.assertEqual(encontradas, set(migraciones.TABLAS),
                         "Tabla nueva o eliminada: actualizar migraciones.TABLAS y, si cambia, agregar migración")


if __name__ == "__main__":
    unittest.main()
