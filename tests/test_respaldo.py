"""Respaldo consistente del estado v2 y verificación de su restauración."""
import hashlib
import io
import json
import sqlite3
import tarfile
import tempfile
import unittest
from pathlib import Path

from omega import auth, data, informes_guardados, respaldo


class RespaldoTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = Path(self.temp.name) / "datos"
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "no-existe"
        auth.ITERATIONS = 1000
        data.initialize(); auth.initialize(); informes_guardados.initialize()
        auth.create_user("t", "ana.lista", "Ana", "analista", "clave-de-prueba-larga")
        eid = data.create("demo", "normal")
        data.store_result(eid, "semgrep", json.dumps({"version": "2.1.0", "runs": []}).encode())
        data.set_state(eid, "partial", "semgrep: succeeded")
        # Una versión de informe guardada por el circuito editorial (retirado): el respaldo verifica su huella.
        contenido = json.dumps({"report_type": "tecnico", "id": eid}, sort_keys=True)
        self.rid = "inf-" + "c" * 20
        with data.connect() as con:
            con.execute("INSERT INTO report_versions(id,evaluation_id,kind,version,state,partial,content,sha256,"
                        "created_by,created) VALUES(?,?,'tecnico',1,'borrador',1,?,?,'ana.lista','2026-11-01')",
                        (self.rid, eid, contenido, hashlib.sha256(contenido.encode()).hexdigest()))

    def tearDown(self):
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = self.original
        self.temp.cleanup()

    def restore(self):
        buffer = io.BytesIO()
        respaldo.respaldar(buffer)
        target = Path(self.temp.name) / "restaurado"
        target.mkdir(exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(buffer.getvalue()), mode="r:gz") as tar:
            tar.extractall(target, filter="data")
        return target

    def test_respaldo_restaurable_y_verificado(self):
        result = respaldo.verificar(self.restore())
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["conteos"]["report_versions"], 1)
        self.assertEqual(result["conteos"]["users"], 1)
        self.assertFalse((data.ROOT / ".respaldo.sqlite3").exists())

    def test_entradas_grandes_se_respaldan_sin_leerlas_enteras(self):
        import hashlib
        from unittest.mock import patch
        entrada = data.ROOT / "inputs" / "src-aaaaaaaaaaaaaaaaaaaa.zip"
        contenido = b"x" * (3 * 1024 * 1024 + 7)
        entrada.write_bytes(contenido)
        self.assertEqual(respaldo._sha256(entrada), hashlib.sha256(contenido).hexdigest())
        original = Path.read_bytes

        def sin_zip_entero(ruta):
            if ruta.suffix == ".zip":
                raise AssertionError("el respaldo no debe cargar un ZIP entero en memoria")
            return original(ruta)

        with patch.object(Path, "read_bytes", sin_zip_entero):
            result = respaldo.verificar(self.restore())
        self.assertTrue(result["ok"], result)

    def test_detecta_informe_alterado_y_artefacto_faltante(self):
        target = self.restore()
        con = sqlite3.connect(target / "omega-v2.sqlite3")
        con.execute("DROP TRIGGER report_content_immutable")
        con.execute("UPDATE report_versions SET content='{}' WHERE id=?", (self.rid,))
        con.commit(); con.close()
        for f in (target / "results").rglob("*.sarif"):
            f.unlink()
        result = respaldo.verificar(target)
        self.assertFalse(result["ok"])
        self.assertEqual(result["informes_con_huella_alterada"], [self.rid])
        self.assertTrue(result["artefactos_faltantes"])


if __name__ == "__main__":
    unittest.main()
