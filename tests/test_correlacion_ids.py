"""Estabilidad de ids y uniones de la correlación entre motores (SAST, flujo de datos y secretos)."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from omega import analisis, auth, catalog, data, excepciones, inteligencia, reporting


def _h(motor, capability, regla, ruta, linea, severidad="alta", **extra):
    return {"id": "previo-%s-%s-%s" % (motor, regla, linea), "engine": motor, "capability": capability,
            "rule": regla, "path": ruta, "line": linea, "severity": severidad,
            "priority": "pendiente_contexto", "message": regla, **extra}


def _correlacionar(lista):
    """Los mismos pasos que `analyze`: identidad estable y después las uniones."""
    analisis._identidad_estable(lista)
    return analisis.unir_sast(analisis.unir_secretos(analisis.unir_sca(lista)))


def _sast(linea, cwe="CWE-89", regla="py.sqli", severidad="alta", motor="semgrep"):
    extra = {"cwe": cwe} if cwe else {}
    return _h(motor, "SAST", regla, "app/db.py", linea, severidad, **extra)


class IdsSastEstables(unittest.TestCase):
    def test_corrimiento_de_linea_conserva_el_id_con_y_sin_cwe(self):
        for cwe in ("CWE-89", ""):
            with self.subTest(cwe=cwe):
                antes, despues = _correlacionar([_sast(10, cwe)]), _correlacionar([_sast(11, cwe)])
                self.assertEqual(antes[0]["id"], despues[0]["id"])

    def test_grupo_de_un_solo_miembro_conserva_su_id_estable(self):
        lista = [_sast(10)]
        analisis._identidad_estable(lista)
        estable = lista[0]["id"]
        self.assertEqual(analisis.unir_sast(lista)[0]["id"], estable)

    def test_el_id_no_depende_del_orden_de_los_miembros(self):
        def miembros():
            return [_sast(10), _h("bearer", "Flujo de datos", "python_lang_sql_injection", "app/db.py", 10,
                                  "critica", cwe="CWE-89")]
        directo = _correlacionar(miembros())
        invertido = _correlacionar(list(reversed(miembros())))
        self.assertEqual(len(directo), 1)
        self.assertEqual(directo[0]["id"], invertido[0]["id"])

    def test_el_id_de_la_union_es_el_del_miembro_mas_grave_y_no_cambia_con_la_linea(self):
        def miembros(linea):
            return [_sast(linea, severidad="media"),
                    _h("bearer", "Flujo de datos", "python_lang_sql_injection", "app/db.py", linea,
                       "critica", cwe="CWE-89")]
        antes, despues = _correlacionar(miembros(10)), _correlacionar(miembros(11))
        solo_bearer = [_h("bearer", "Flujo de datos", "python_lang_sql_injection", "app/db.py", 10, "critica",
                          cwe="CWE-89")]
        analisis._identidad_estable(solo_bearer)
        self.assertEqual(antes[0]["id"], despues[0]["id"])
        self.assertEqual(antes[0]["id"], solo_bearer[0]["id"])

    def test_dos_motores_que_reportan_lo_mismo_dan_una_fila(self):
        salida = _correlacionar([_sast(40), _h("bearer", "Flujo de datos", "python_lang_sql_injection",
                                                "app/db.py", 40, "alta", cwe="CWE-89")])
        self.assertEqual(len(salida), 1)
        self.assertEqual(salida[0]["motores"], ["bearer", "semgrep"])

    def test_reglas_distintas_del_mismo_cwe_y_linea_siguen_uniendose(self):
        salida = _correlacionar([_sast(10, regla="py.a"), _sast(10, regla="py.b")])
        self.assertEqual(len(salida), 1)
        self.assertEqual(salida[0]["reglas"], ["py.a", "py.b"])


class IdSecretoEstable(unittest.TestCase):
    def test_el_id_de_un_secreto_no_depende_de_la_linea(self):
        antes = _correlacionar([_h("gitleaks", "Secretos", "gitleaks/aws-access-key", ".env", 2)])
        despues = _correlacionar([_h("gitleaks", "Secretos", "gitleaks/aws-access-key", ".env", 9)])
        self.assertEqual(antes[0]["id"], despues[0]["id"])


def _sarif(*resultados, cwe="CWE-89: SQL Injection"):
    return json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"rules": [{"id": "omega.sqli", "properties": {"cwe": [cwe]}}]}},
        "results": [{"ruleId": "omega.sqli", "level": "error", "message": {"text": "SQLi"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"},
                                                         "region": {"startLine": linea, "startColumn": col}}}]}
                    for linea, col in resultados]}]}).encode()


class IdsEnElFlujoCompleto(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()
        inteligencia.initialize()
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "sin-alta"
        auth.initialize()
        inteligencia.set_enabled("admin", False)
        inst = catalog.add("institution", "Inst")
        prod = catalog.add("product", "Prod", inst["id"])
        comp = catalog.add("component", "Comp", prod["id"])
        self.repo = catalog.add("repository", "repo", comp["id"])["id"]

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def evaluacion(self, rama, *resultados):
        eid = data.create("demo", "normal", motors=["semgrep"], repository_id=self.repo, branch=rama)
        data.store_result(eid, "semgrep", _sarif(*resultados))
        data.set_state(eid, "succeeded", "")
        return eid

    def test_only_new_no_marca_como_nuevo_un_hallazgo_que_solo_cambio_de_linea(self):
        self.evaluacion("desa", (10, 5))
        pr = self.evaluacion("feat/x", (11, 5))
        rep = reporting.analyze(pr, baseline_branch="desa")
        self.assertTrue(rep["previous_evaluation"])
        self.assertEqual(rep["findings_count"], 1)
        self.assertEqual(rep["new_findings"], 0)

    def test_excepcion_aprobada_sigue_aplicando_tras_un_corrimiento_de_linea(self):
        antes = reporting.analyze(self.evaluacion("desa", (10, 5)))
        sol = excepciones.solicitar("analista", "analista", self.repo, antes["findings"][0],
                                    "Falso positivo validado", 30)
        excepciones.aprobar("revisor", "revisor", sol["id"])
        despues = reporting.analyze(self.evaluacion("feat/x", (11, 5)))
        self.assertEqual(despues["findings"][0]["line"], 11)
        self.assertIsNotNone(despues["findings"][0]["excepcion"])

    def test_excepcion_con_el_id_del_formato_anterior_sigue_aplicando(self):
        """Compatibilidad: excepciones aprobadas antes con sha256(sast, ruta, línea, cwe)."""
        hallazgo = reporting.analyze(self.evaluacion("desa", (10, 5)))["findings"][0]
        viejo = hashlib.sha256("\x00".join(["sast", "app/db.py", "10", "CWE-89"]).encode()).hexdigest()[:24]
        self.assertNotEqual(viejo, hallazgo["id"])
        sol = excepciones.solicitar("analista", "analista", self.repo, {**hallazgo, "id": viejo},
                                    "Aprobada con el formato anterior", 30)
        excepciones.aprobar("revisor", "revisor", sol["id"])
        rep = reporting.analyze(self.evaluacion("feat/x", (10, 5)))
        self.assertIsNotNone(rep["findings"][0]["excepcion"])
        self.assertNotIn("id_anterior", rep["findings"][0])


class LimitacionConocidaDeLaIdentidad(unittest.TestCase):
    def test_quitar_un_hallazgo_y_agregar_otro_de_la_misma_regla_no_figura_como_nuevo(self):
        """LIMITACIÓN CONOCIDA (issue 4, decisión de producto pendiente): el id no mira el contenido.

        Con el mismo motor, regla y archivo, la ocurrencia 1 conserva el id aunque el código que la
        dispara sea otro. Distinguirlos exige un hash del fragmento normalizado. Si se implementa,
        este test debe cambiar: documentado en docs/PIPELINE_OMEGA.md.
        """
        base = _correlacionar([_sast(10, cwe="")])           # El hallazgo viejo, en la línea 10.
        pr = _correlacionar([_sast(50, cwe="")])             # Se corrigió ese y apareció otro, en la línea 50.
        self.assertEqual(base[0]["id"], pr[0]["id"])


if __name__ == "__main__":
    unittest.main()
