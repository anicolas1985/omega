import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega_v2 import data
from omega_v2.v3 import variants, schedules


class Variantes(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=patch.object(data,"ROOT",Path(tmp.name))
        root.start()
        self.addCleanup(root.stop)
        data.initialize()
        schedules.initialize()

    def test_variantes_separadas_y_bloqueo_congelado(self):
        key=variants.save_variant(dict(template="sast",name="Un proceso",parameter="1",blocking=True),"andy")
        pid=variants.save_profile(dict(name="Entrega",selection={"sast":None,key:False}))
        eid=variants.launch(dict(input_id="demo",profile_id=pid))
        with data.connect() as con:
            rows=con.execute("SELECT eid,json_extract(policy,'$[0].blocking') FROM scan_members WHERE root=?",(eid,)).fetchall()
            self.assertEqual(len(rows),2)
            self.assertNotEqual(rows[0][0],rows[1][0])
            self.assertTrue(all(not r[1] for r in rows))
            self.assertTrue(variants.resolve(con,{key:None})[0]["blocking"])
            self.assertIn("--jobs",con.execute("SELECT commands FROM run_commands WHERE evaluation_id=?",(rows[1][0],)).fetchone()[0])

    def test_parametro_fuera_de_plantilla(self):
        with self.assertRaises(ValueError):
            variants.save_variant(dict(template="sast",name="inválido",parameter="7"),"andy")
