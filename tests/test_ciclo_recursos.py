"""Ciclo de vida de los recursos: compresión sin pérdida, liberar fuentes y eliminar evaluaciones."""
import io
import json
import sqlite3
import tempfile
import unittest
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from omega import auth, data, informes_guardados
from omega.errores import EntradaInvalida


def zip_bytes() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("app.py", "print(1)")
    return buffer.getvalue()


SBOM = json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "x" * 500}] * 50}).encode()


class CicloRecursos(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._patches = [patch.object(data, "ROOT", self.root), patch.object(auth, "audit")]
        for p in self._patches:
            p.start()
        data.initialize()
        informes_guardados.initialize()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def _evaluacion(self, state="succeeded", con_fuente=True) -> str:
        if con_fuente:
            temp = data.temp_input()
            temp.write_bytes(zip_bytes())
            input_id = data.store_file(temp)
        else:
            input_id = "demo"
        eid = "ev-" + "a" * 20
        ahora = data.now()
        with data.connect() as con:
            con.execute("INSERT INTO evaluations VALUES(?,?,?,?,?,?,?,?)",
                        (eid, input_id, "normal", state, "tok", "", ahora, ahora))
        return eid

    def _con_informe(self, eid: str):
        with data.connect() as con:
            con.execute("INSERT INTO report_versions(id,evaluation_id,kind,version,state,partial,content,sha256,"
                        "created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        ("rep-1", eid, "ejecutivo", 1, "borrador", 0, "{}", "x", "admin", data.now()))

    def test_comprimir_resultados_es_sin_perdida(self):
        eid = self._evaluacion()
        data.store_result(eid, "cdxgen", SBOM)
        with data.connect() as con:
            con.execute("UPDATE artifacts SET created=? WHERE evaluation_id=?",
                        ((datetime.now(UTC) - timedelta(days=40)).isoformat(), eid))
        self.assertEqual(data.comprimir_resultados(), 1)
        base = self.root / "results" / eid / data.MOTORS["cdxgen"]
        self.assertFalse(base.exists())
        self.assertTrue(base.with_name(base.name + ".gz").is_file())
        self.assertEqual(data.artifact_bytes(eid, "cdxgen"), SBOM)

    def test_liberar_fuente_exige_informe(self):
        eid = self._evaluacion()
        with self.assertRaisesRegex(EntradaInvalida, "informe"):
            data.liberar_fuente(eid, "analista")

    def test_liberar_fuente_con_informe_conserva_el_registro(self):
        eid = self._evaluacion()
        self._con_informe(eid)
        estado = data.liberar_fuente(eid, "analista")
        self.assertEqual(estado["estado"], "liberada")
        self.assertIsNotNone(data.get(eid))

    def test_no_libera_ni_elimina_una_evaluacion_en_curso(self):
        eid = self._evaluacion(state="running")
        self._con_informe(eid)
        with self.assertRaisesRegex(EntradaInvalida, "en curso"):
            data.liberar_fuente(eid, "analista")
        with self.assertRaisesRegex(EntradaInvalida, "en curso"):
            data.eliminar_evaluacion(eid, "admin")

    def test_no_elimina_evaluacion_con_informe(self):
        eid = self._evaluacion()
        self._con_informe(eid)
        with self.assertRaisesRegex(EntradaInvalida, "informes"):
            data.eliminar_evaluacion(eid, "admin")

    def test_eliminar_borra_resultados_y_fuente_sin_uso(self):
        eid = self._evaluacion()
        data.store_result(eid, "cdxgen", SBOM)
        resultado = data.eliminar_evaluacion(eid, "admin")
        self.assertTrue(resultado["fuente_borrada"])
        self.assertIsNone(data.get(eid))
        self.assertFalse((self.root / "results" / eid).exists())

    def test_operacion_resumen_tiene_las_secciones(self):
        self._evaluacion(state="queued")
        resumen = data.operacion_resumen()
        self.assertEqual(resumen["cola"], 1)
        self.assertIn("volumen_libre_pct", resumen["almacenamiento"])
        self.assertIsInstance(resumen["motores_7d"], dict)


if __name__ == "__main__":
    unittest.main()
