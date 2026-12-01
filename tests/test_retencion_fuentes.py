"""Retención de ZIP de fuentes: no borra lo que todavía se usa, limpia huérfanos y corre sin cargas nuevas."""
import io
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from omega import auth, data
from omega.errores import EntradaInvalida
from omega.web import schedules


def zip_bytes() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("app.py", "print(1)")
    return buffer.getvalue()


class RetencionFuentes(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._patch = patch.object(data, "ROOT", self.root)
        self._patch.start()
        data.initialize()
        schedules.initialize()

    def tearDown(self):
        self._patch.stop()
        self._tmp.cleanup()

    def _cargar(self) -> str:
        temp = data.temp_input()
        temp.write_bytes(zip_bytes())
        return data.store_file(temp)

    def _envejecer(self, input_id: str, dias: int = 8):
        viejo = (datetime.now(UTC) - timedelta(days=dias)).isoformat()
        with sqlite3.connect(self.root / "omega-v2.sqlite3") as con:
            con.execute("UPDATE inputs SET created=? WHERE id=?", (viejo, input_id))
        con.close()

    def _evaluacion(self, input_id: str, state: str):
        ahora = data.now()
        with data.connect() as con:
            con.execute("INSERT INTO evaluations VALUES(?,?,?,?,?,?,?,?)",
                        ("ev-" + input_id[-20:], input_id, "normal", state, "tok", "", ahora, ahora))

    def _existe(self, input_id: str) -> bool:
        return (self.root / "inputs" / (input_id + ".zip")).exists()

    def test_evaluacion_activa_protege_su_zip(self):
        src = self._cargar()
        self._envejecer(src)
        self._evaluacion(src, "queued")
        self.assertEqual(data.prune_inputs(), 0)
        self.assertTrue(self._existe(src))

    def test_evaluacion_terminada_permite_borrar(self):
        src = self._cargar()
        self._envejecer(src)
        self._evaluacion(src, "succeeded")
        self.assertEqual(data.prune_inputs(), 1)
        self.assertFalse(self._existe(src))

    def test_programacion_copia_fija_protege_su_zip(self):
        src = self._cargar()
        self._envejecer(src)
        with data.connect() as con:
            con.execute("INSERT INTO schedules VALUES(?,?,?,?,?,?,?,?,?,?)",
                        ("sch-1", "admin", json.dumps({"input_id": src, "source_policy": "snapshot"}),
                         "weekly", data.now(), data.now(), "active", 1, None, ""))
        self.assertEqual(data.prune_inputs(), 0)
        self.assertTrue(self._existe(src))

    def test_programacion_por_rama_no_protege_el_zip_original(self):
        src = self._cargar()
        self._envejecer(src)
        with data.connect() as con:
            con.execute("INSERT INTO schedules VALUES(?,?,?,?,?,?,?,?,?,?)",
                        ("sch-2", "admin", json.dumps({"input_id": src, "source_policy": "branch"}),
                         "weekly", data.now(), data.now(), "active", 1, None, ""))
        self.assertEqual(data.prune_inputs(), 1)
        self.assertFalse(self._existe(src))

    def test_programacion_pausada_no_protege(self):
        src = self._cargar()
        self._envejecer(src)
        with data.connect() as con:
            con.execute("INSERT INTO schedules VALUES(?,?,?,?,?,?,?,?,?,?)",
                        ("sch-3", "admin", json.dumps({"input_id": src, "source_policy": "snapshot"}),
                         "weekly", data.now(), data.now(), "paused", 1, None, ""))
        self.assertEqual(data.prune_inputs(), 1)

    def test_store_input_dispara_la_retencion(self):
        viejo = self._cargar()
        self._envejecer(viejo)
        nuevo = data.store_input(zip_bytes())
        self.assertFalse(self._existe(viejo))
        self.assertTrue(self._existe(nuevo))

    def test_borra_tmp_huerfanos_viejos_y_conserva_los_recientes(self):
        carpeta = self.root / "inputs"
        viejo = carpeta / "tmp-viejo.part"
        reciente = carpeta / "tmp-reciente.part"
        viejo.write_bytes(b"x")
        reciente.write_bytes(b"x")
        hace_dos_horas = time.time() - 7200
        os.utime(viejo, (hace_dos_horas, hace_dos_horas))
        data.prune_inputs()
        self.assertFalse(viejo.exists())
        self.assertTrue(reciente.exists())

    def test_dias_de_retencion_por_variable_de_entorno(self):
        with patch.dict(os.environ, {"OMEGA_RETENCION_FUENTES_DIAS": "30"}):
            self.assertEqual(data._dias_retencion(), 30)
        for valor in ("", "0", "400", "abc", "-3"):
            with patch.dict(os.environ, {"OMEGA_RETENCION_FUENTES_DIAS": valor}):
                self.assertEqual(data._dias_retencion(), 7, valor)

    def test_dias_fijados_desde_ajustes_tienen_prioridad(self):
        with patch.object(auth, "audit"):
            data.set_retention_days(3, "admin")
        self.assertEqual(data.retention_days(), 3)
        with self.assertRaises(EntradaInvalida):
            data.set_retention_days(0, "admin")
        with self.assertRaises(EntradaInvalida):
            data.set_retention_days(True, "admin")
        self.assertEqual(data.retention_days(), 3)

    def test_reporte_y_simulacion_no_borran(self):
        src = self._cargar()
        self._envejecer(src)
        reporte = data.storage_report()
        self.assertEqual(reporte["archivos"], 1)
        self.assertEqual(reporte["vencidas_archivos"], 1)
        self.assertGreater(reporte["vencidas_bytes"], 0)
        self.assertEqual(data.prune_inputs(dry_run=True), 1)
        self.assertTrue(self._existe(src))

    def test_reporte_no_cuenta_como_vencida_la_fuente_en_uso(self):
        src = self._cargar()
        self._envejecer(src)
        self._evaluacion(src, "running")
        reporte = data.storage_report()
        self.assertEqual(reporte["vencidas_archivos"], 0)
        self.assertEqual(reporte["en_uso"], 1)

    def test_hilo_de_retencion_respeta_la_señal_de_parada(self):
        stop = threading.Event()
        stop.set()
        hilo = threading.Thread(target=data.background, args=(stop,), daemon=True)
        hilo.start()
        hilo.join(timeout=5)
        self.assertFalse(hilo.is_alive())


if __name__ == "__main__":
    unittest.main()
