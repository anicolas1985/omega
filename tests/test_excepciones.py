"""Excepciones aprobadas: solicitud, aprobación por otra persona, vencimiento y efecto en el riesgo."""
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from omega import auth, data, excepciones
from omega.errores import EntradaInvalida

REPO = "repo-1"
HALLAZGO = {"id": "h-001", "rule": "omega-angular-innerhtml-directo", "path": "src/app.ts"}
JUSTIFICACION = "El valor viene de una constante revisada en el código fuente."


class Excepciones(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._patch = patch.object(data, "ROOT", self.root)
        self._patch.start()
        data.initialize()
        self._audit = patch.object(auth, "audit")
        self._audit.start()

    def tearDown(self):
        self._audit.stop()
        self._patch.stop()
        self._tmp.cleanup()

    def _solicitar(self, dias=30, rol="analista", actor="ana"):
        return excepciones.solicitar(actor, rol, REPO, HALLAZGO, JUSTIFICACION, dias)["id"]

    def test_solo_analista_o_superior_solicita(self):
        with self.assertRaises(auth.AuthError):
            excepciones.solicitar("lu", "lector", REPO, HALLAZGO, JUSTIFICACION, 30)

    def test_valida_justificacion_y_vencimiento(self):
        for justificacion in ("corta", "x" * 501, None):
            with self.assertRaises(EntradaInvalida):
                excepciones.solicitar("ana", "analista", REPO, HALLAZGO, justificacion, 30)
        for dias in (0, 181, True, "30"):
            with self.assertRaises(EntradaInvalida):
                excepciones.solicitar("ana", "analista", REPO, HALLAZGO, JUSTIFICACION, dias)

    def test_una_solicitud_pendiente_no_se_aplica(self):
        self._solicitar()
        self.assertEqual(len(excepciones.aplicar([dict(HALLAZGO)], REPO)), 1)

    def test_quien_solicita_no_aprueba_su_propia_excepcion(self):
        eid = self._solicitar(actor="ana")
        with self.assertRaises(EntradaInvalida):
            excepciones.aprobar("ana", "revisor", eid)

    def test_aprobada_por_otra_persona_quita_el_hallazgo_del_riesgo(self):
        eid = self._solicitar(actor="ana")
        excepciones.aprobar("beto", "revisor", eid)
        hallazgos = [dict(HALLAZGO), {"id": "h-002", "rule": "otra", "path": "x"}]
        activos = excepciones.aplicar(hallazgos, REPO)
        self.assertEqual([f["id"] for f in activos], ["h-002"])
        marcado = next(f for f in hallazgos if f["id"] == "h-001")
        self.assertEqual(marcado["excepcion"]["aprobado_por"], "beto")

    def test_no_se_aplica_la_excepcion_de_otro_repositorio(self):
        eid = self._solicitar(actor="ana")
        excepciones.aprobar("beto", "revisor", eid)
        self.assertEqual(len(excepciones.aplicar([dict(HALLAZGO)], "otro-repo")), 1)

    def test_vencida_vuelve_a_contar(self):
        eid = self._solicitar(actor="ana")
        excepciones.aprobar("beto", "revisor", eid)
        ayer = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        with data.connect() as con:
            con.execute("UPDATE excepciones_hallazgo SET vence=? WHERE id=?", (ayer, eid))
        self.assertEqual(len(excepciones.aplicar([dict(HALLAZGO)], REPO)), 1)

    def test_revocada_vuelve_a_contar(self):
        eid = self._solicitar(actor="ana")
        excepciones.aprobar("beto", "revisor", eid)
        excepciones.revocar("beto", "revisor", eid)
        self.assertEqual(len(excepciones.aplicar([dict(HALLAZGO)], REPO)), 1)
        with self.assertRaises(EntradaInvalida):
            excepciones.revocar("beto", "revisor", eid)

    def test_no_se_duplica_una_solicitud_activa(self):
        eid = self._solicitar(actor="ana")
        excepciones.aprobar("beto", "revisor", eid)
        with self.assertRaises(EntradaInvalida):
            self._solicitar(actor="ana")

    def test_aprobar_exige_permiso_de_revisor(self):
        eid = self._solicitar(actor="ana")
        with self.assertRaises(auth.AuthError):
            excepciones.aprobar("beto", "analista", eid)

    def test_sin_repositorio_todo_cuenta(self):
        activos = excepciones.aplicar([dict(HALLAZGO)], None)
        self.assertEqual(len(activos), 1)
        self.assertIsNone(activos[0]["excepcion"])


if __name__ == "__main__":
    unittest.main()
