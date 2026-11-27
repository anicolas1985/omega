import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from omega import alcance, auth, data, excepciones


def en(dias):
    return (datetime.now(timezone.utc).date() + timedelta(days=dias)).isoformat()


HALLAZGO = {"id": "abc123", "engine": "semgrep", "rule": "r1", "path": "a.py", "severity": "alta"}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = patch.object(data, "ROOT", Path(self.tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        data.initialize()
        auth.initialize()
        excepciones.initialize()
        alcance.initialize()


class Excepciones(Base):
    def test_quien_propone_no_puede_aprobar(self):
        e = excepciones.proponer("ana", "repo-1", HALLAZGO, "riesgo aceptado por el dueño", en(10))
        with self.assertRaises(excepciones.ExcepcionError):
            excepciones.aprobar("ana", e["id"])
        self.assertEqual(excepciones.aprobar("beto", e["id"])["state"], "aprobada")

    def test_plazo_maximo_por_severidad(self):
        with self.assertRaises(excepciones.ExcepcionError):
            excepciones.proponer("ana", "repo-1", {**HALLAZGO, "severity": "critica"}, "motivo suficiente", en(11))
        excepciones.proponer("ana", "repo-1", {**HALLAZGO, "severity": "critica"}, "motivo suficiente", en(10))

    def test_los_topes_se_pueden_ajustar(self):
        excepciones.definir_topes("admin", {"alta": 5})
        with self.assertRaises(excepciones.ExcepcionError):
            excepciones.proponer("ana", "repo-1", HALLAZGO, "motivo suficiente", en(6))

    def test_sin_repositorio_no_hay_excepcion(self):
        with self.assertRaises(excepciones.ExcepcionError):
            excepciones.proponer("ana", None, HALLAZGO, "motivo suficiente", en(5))

    def test_vigente_marca_el_hallazgo_y_vencida_no(self):
        e = excepciones.proponer("ana", "repo-1", HALLAZGO, "motivo suficiente", en(5))
        excepciones.aprobar("beto", e["id"])
        hallazgos = [dict(HALLAZGO)]
        self.assertEqual(excepciones.aplicar("repo-1", hallazgos), 1)
        self.assertEqual(hallazgos[0]["exceptuado"]["id"], e["id"])
        self.assertEqual(excepciones.aplicar("otro-repo", [dict(HALLAZGO)]), 0)
        with data.connect() as con:
            con.execute("UPDATE excepciones SET expires=? WHERE id=?", (en(-1), e["id"]))
        self.assertEqual(excepciones.aplicar("repo-1", [dict(HALLAZGO)]), 0)

    def test_no_se_duplica_una_excepcion_activa(self):
        excepciones.proponer("ana", "repo-1", HALLAZGO, "motivo suficiente", en(5))
        with self.assertRaises(excepciones.ExcepcionError):
            excepciones.proponer("ana", "repo-1", HALLAZGO, "otro motivo igual", en(5))

    def test_la_decision_queda_en_auditoria(self):
        e = excepciones.proponer("ana", "repo-1", HALLAZGO, "motivo suficiente", en(5))
        excepciones.aprobar("beto", e["id"])
        acciones = {a["action"] for a in auth.audit_events()}
        self.assertTrue({"excepcion.propuesta", "excepcion.aprobada"} <= acciones)


class Roles(unittest.TestCase):
    def test_permisos_de_excepciones(self):
        self.assertIn("proponer_excepcion", auth.permissions("analista"))
        self.assertNotIn("aprobar_excepcion", auth.permissions("analista"))
        self.assertIn("aprobar_excepcion", auth.permissions("revisor"))
        self.assertIn("aprobar_excepcion", auth.permissions("admin"))
        self.assertNotIn("ver_excepciones", auth.permissions("lector"))

    def test_auditor_lee_todo_y_no_modifica(self):
        permisos = auth.permissions("auditor")
        self.assertTrue({"leer", "ver_excepciones", "auditoria"} <= permisos)
        self.assertFalse(permisos & {"evaluar", "borrador", "aprobar", "aprobar_excepcion", "proponer_excepcion", "usuarios", "ajustes"})


class Alcance(Base):
    def test_lector_sin_alcance_no_se_acota(self):
        self.assertTrue(alcance.permite({"role": "lector", "username": "lu"}, "/api/v3/pipeline"))

    def test_otros_roles_no_se_acotan(self):
        self.assertTrue(alcance.permite({"role": "analista", "username": "ana"}, "/api/v3/pipeline"))

    def test_lector_acotado_solo_ve_su_repositorio(self):
        with data.connect() as con:
            for fila in (("inst", "institution", None, "I"), ("prod", "product", "inst", "P"),
                         ("comp", "component", "prod", "C"), ("repo-a", "repository", "comp", "A"),
                         ("prod2", "product", "inst", "P2"), ("comp2", "component", "prod2", "C2"),
                         ("repo-b", "repository", "comp2", "B")):
                con.execute("INSERT INTO catalog_nodes(id,kind,parent_id,name,created) VALUES(?,?,?,?,?)", (*fila, "2026-01-01"))
            con.execute("INSERT INTO alcance_lector VALUES('lu','prod')")
            con.execute("INSERT INTO evaluation_context(evaluation_id,repository_id) VALUES('ev-" + "a" * 20 + "','repo-a')")
            con.execute("INSERT INTO evaluation_context(evaluation_id,repository_id) VALUES('ev-" + "b" * 20 + "','repo-b')")
        lector = {"role": "lector", "username": "lu"}
        self.assertTrue(alcance.permite(lector, "/api/evaluations/ev-" + "a" * 20))
        self.assertFalse(alcance.permite(lector, "/api/evaluations/ev-" + "b" * 20 + "/reports/tecnico"))
        self.assertFalse(alcance.permite(lector, "/api/v3/pipeline"))
        self.assertTrue(alcance.permite(lector, "/api/session"))


if __name__ == "__main__":
    unittest.main()
