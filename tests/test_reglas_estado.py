"""Biblioteca de reglas SAST: migración, API, y efecto en el análisis y el gate."""
import json
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock
from http.server import ThreadingHTTPServer
from pathlib import Path

from omega import api, auth, catalogo_reglas, data, defectdojo, gate, informes_guardados, migraciones, reglas_estado, reporting
from omega.web import schedules
from auth_apoyo import aceptar_clave_inicial
from test_identidad_informes import ADMIN_PASSWORD, Client

CATALOGO = catalogo_reglas.cargar()
NUEVA = next(r for r in CATALOGO["reglas"] if r["estado_defecto"] == "informativa" and r["owasp"] == ["A03:2021"]
             and r["omega_severidad"] == "media")
NUEVA_B = next(r for r in CATALOGO["reglas"] if r["estado_defecto"] == "informativa" and r["owasp"] == ["A03:2021"]
               and r["id"] != NUEVA["id"])
HEREDADA = "omega-poc-python-eval"
HEREDADA_OWASP = next(r for r in CATALOGO["reglas"] if r["estado_defecto"] is None and r["owasp"] and r["motor"] == "semgrep")
LLM = next(r for r in CATALOGO["reglas"] if r["owasp_llm"] and r["estado_defecto"])


def sarif(*reglas):
    """reglas: ruleId. Un resultado por regla, en archivos distintos, con nivel `note` (como las reglas INFO nuevas)."""
    return json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Opengrep", "rules": [{"id": r} for r in reglas]}},
        "results": [{"ruleId": r, "level": "error" if r == HEREDADA or r == HEREDADA_OWASP["id"] else "note", "message": {"text": "m"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a%d.py" % i},
                                                         "region": {"startLine": 3}}}]}
                    for i, r in enumerate(reglas)]}]}).encode()


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = (data.ROOT, auth.BOOTSTRAP_FILE)
        data.ROOT = Path(self.temp.name)
        data.initialize()
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "sin-alta"
        auth.initialize()
        informes_guardados.initialize()
        defectdojo.initialize()
        schedules.initialize()

    def tearDown(self):
        data.ROOT, auth.BOOTSTRAP_FILE = self.original
        self.temp.cleanup()

    def fijar(self, ambito, clave, estado, severidad=None):
        reglas_estado.modificar("admin", ambito, clave, estado, severidad)

    def analizar(self, *reglas, motor="opengrep"):
        eid = data.create("demo", "normal")
        data.store_result(eid, motor, sarif(*reglas))
        return eid

    def hallazgos(self, eid):
        informe = reporting.analyze(eid, enrich=False)
        return {f["rule"]: f for f in informe["findings"]}, informe


class MigracionDeBaseVieja(unittest.TestCase):
    def test_una_base_anterior_queda_al_dia_sin_perder_datos(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = data.ROOT
            data.ROOT = Path(tmp)
            try:
                con = sqlite3.connect(Path(tmp) / "omega-v2.sqlite3", isolation_level=None)
                con.executescript("""
                    CREATE TABLE kev(cve TEXT PRIMARY KEY, added TEXT NOT NULL, name TEXT NOT NULL);
                    INSERT INTO kev VALUES('CVE-2021-44228','2021-12-10','Log4Shell');
                    CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    INSERT INTO settings VALUES('a','1');
                    PRAGMA user_version=10;""")
                con.close()
                self.assertGreaterEqual(len(migraciones.MIGRACIONES), 11)
                data.initialize()
                con = sqlite3.connect(Path(tmp) / "omega-v2.sqlite3")
                self.assertEqual(migraciones.version(con), len(migraciones.MIGRACIONES))
                self.assertTrue(migraciones.existe_tabla(con, "regla_estados"))
                self.assertTrue(migraciones.existe_tabla(con, "evaluacion_reglas_estado"))
                self.assertEqual(con.execute("SELECT name FROM kev").fetchone()[0], "Log4Shell")
                self.assertEqual(con.execute("SELECT value FROM settings").fetchone()[0], "1")
                con.close()
                self.assertEqual(reglas_estado.consultar({"limit": "1"})["total"], len(CATALOGO["reglas"]))
            finally:
                data.ROOT = original


class EfectoEnElAnalisis(Base):
    def test_sin_estado_configurado_todo_queda_como_antes(self):
        hallazgos, informe = self.hallazgos(self.analizar(NUEVA["id"], HEREDADA))
        self.assertEqual(hallazgos[NUEVA["id"]]["severity"], "informativa")
        self.assertEqual(hallazgos[HEREDADA]["severity"], "alta")
        self.assertFalse(any("regla_bloqueante" in f for f in hallazgos.values()))
        self.assertEqual(informe["reglas_deshabilitadas"], {})

    def test_deshabilitada_descarta_el_hallazgo_y_lo_cuenta(self):
        self.fijar("regla", NUEVA["id"], "deshabilitada")
        hallazgos, informe = self.hallazgos(self.analizar("reglas.owasp." + NUEVA["id"], NUEVA_B["id"]))
        self.assertEqual(list(hallazgos), [NUEVA_B["id"]])
        self.assertEqual(informe["findings_count"], 1)
        self.assertEqual(informe["reglas_deshabilitadas"], {NUEVA["id"]: 1})

    def test_bloqueante_toma_la_severidad_del_catalogo_o_la_configurada(self):
        self.fijar("regla", NUEVA["id"], "bloqueante")
        hallazgos, _ = self.hallazgos(self.analizar(NUEVA["id"]))
        f = hallazgos[NUEVA["id"]]
        self.assertEqual((f["severity"], f["regla_bloqueante"], f["estado_regla"]), (NUEVA["omega_severidad"], True, "bloqueante"))
        self.fijar("regla", NUEVA["id"], "bloqueante", "critica")
        self.assertEqual(self.hallazgos(self.analizar(NUEVA["id"]))[0][NUEVA["id"]]["severity"], "critica")

    def test_informativa_no_cambia_nada(self):
        self.fijar("regla", NUEVA["id"], "informativa")
        f = self.hallazgos(self.analizar(NUEVA["id"]))[0][NUEVA["id"]]
        self.assertEqual(f["severity"], "informativa")
        self.assertNotIn("regla_bloqueante", f)

    def test_la_regla_manda_sobre_la_categoria(self):
        self.fijar("categoria", "A03:2021", "deshabilitada")
        self.fijar("regla", NUEVA["id"], "bloqueante")
        hallazgos, informe = self.hallazgos(self.analizar(NUEVA["id"], NUEVA_B["id"]))
        self.assertEqual(list(hallazgos), [NUEVA["id"]])
        self.assertTrue(hallazgos[NUEVA["id"]]["regla_bloqueante"])
        self.assertEqual(informe["reglas_deshabilitadas"], {NUEVA_B["id"]: 1})

    def test_categoria_bloqueante_con_severidad(self):
        self.fijar("categoria", "A03:2021", "bloqueante", "alta")
        f = self.hallazgos(self.analizar(NUEVA["id"]))[0][NUEVA["id"]]
        self.assertEqual((f["severity"], f["regla_bloqueante"]), ("alta", True))

    def test_con_categorias_en_conflicto_gana_la_mas_estricta(self):
        regla = next(r for r in CATALOGO["reglas"] if r["estado_defecto"] and len(r["owasp"]) + len(r["owasp_llm"]) > 1)
        a, b = (regla["owasp"] + regla["owasp_llm"])[:2]
        self.fijar("categoria", a, "deshabilitada")
        self.fijar("categoria", b, "informativa")
        self.assertEqual(reglas_estado.estado_de(regla, reglas_estado.overrides(self.con()))[0], "informativa")
        self.fijar("categoria", b, "bloqueante")
        self.assertEqual(reglas_estado.estado_de(regla, reglas_estado.overrides(self.con()))[0], "bloqueante")

    def con(self):
        con = sqlite3.connect(Path(self.temp.name) / "omega-v2.sqlite3")
        self.addCleanup(con.close)
        return con

    def test_heredada_sin_override_igual_que_hoy_y_la_categoria_informativa_no_la_cambia(self):
        regla = HEREDADA_OWASP["id"]
        self.fijar("categoria", HEREDADA_OWASP["owasp"][0], "informativa")
        f = self.hallazgos(self.analizar(regla, motor="semgrep"))[0][regla]
        self.assertEqual(f["severity"], "alta")
        self.assertNotIn("regla_bloqueante", f)
        self.fijar("categoria", HEREDADA_OWASP["owasp"][0], "bloqueante")
        self.assertTrue(self.hallazgos(self.analizar(regla, motor="semgrep"))[0][regla]["regla_bloqueante"])

    def test_heredada_admite_bloqueante_y_deshabilitada_pero_no_informativa(self):
        with self.assertRaises(reglas_estado.EstadoInvalido):
            self.fijar("regla", HEREDADA, "informativa")
        self.fijar("regla", HEREDADA, "bloqueante")
        f = self.hallazgos(self.analizar(HEREDADA, motor="semgrep"))[0][HEREDADA]
        self.assertEqual((f["severity"], f["regla_bloqueante"]), ("alta", True))  # conserva la del SARIF
        self.fijar("regla", HEREDADA, "deshabilitada")
        self.assertEqual(self.hallazgos(self.analizar(HEREDADA, motor="semgrep"))[0], {})

    def test_la_foto_congelada_no_cambia_si_se_edita_despues(self):
        eid = self.analizar(NUEVA["id"], NUEVA_B["id"])
        self.fijar("regla", NUEVA["id"], "deshabilitada")
        hallazgos, informe = self.hallazgos(eid)
        self.assertEqual(set(hallazgos), {NUEVA["id"], NUEVA_B["id"]})
        self.assertEqual(informe["reglas_deshabilitadas"], {})
        self.assertEqual(len(self.hallazgos(self.analizar(NUEVA["id"], NUEVA_B["id"]))[0]), 1)  # evaluación nueva

    def test_evaluacion_sin_foto_usa_los_estados_por_defecto(self):
        eid = self.analizar(NUEVA["id"])
        with data.connect() as con:
            con.execute("DELETE FROM evaluacion_reglas_estado WHERE evaluation_id=?", (eid,))
        self.fijar("regla", NUEVA["id"], "bloqueante")
        f = self.hallazgos(eid)[0][NUEVA["id"]]
        self.assertEqual(f["severity"], "informativa")
        self.assertNotIn("regla_bloqueante", f)

    def test_borrar_la_evaluacion_borra_su_foto(self):
        eid = self.analizar(NUEVA["id"])
        with data.connect() as con:
            con.execute("UPDATE evaluations SET state='succeeded' WHERE id=?", (eid,))
        data.delete_evaluation(eid, "admin")
        with data.connect() as con:
            self.assertIsNone(con.execute("SELECT 1 FROM evaluacion_reglas_estado WHERE evaluation_id=?", (eid,)).fetchone())

    def test_una_regla_ajena_con_el_mismo_sufijo_no_hereda_deshabilitada(self):
        self.fijar("regla", NUEVA["id"], "deshabilitada")
        ajenas = ["otro-motor." + NUEVA["id"], "app.reglas." + NUEVA["id"], "x." + NUEVA["id"]]
        hallazgos, informe = self.hallazgos(self.analizar(*ajenas, "reglas.owasp." + NUEVA["id"]))
        self.assertEqual(sorted(hallazgos), sorted(ajenas))
        self.assertEqual(informe["reglas_deshabilitadas"], {NUEVA["id"]: 1})

    def test_regla_fuera_del_catalogo_no_cambia(self):
        self.assertEqual(self.hallazgos(self.analizar("regla.desconocida"))[0]["regla.desconocida"]["severity"], "informativa")

    def test_el_gate_rechaza_con_regla_bloqueante_aunque_fail_on_sea_critica(self):
        self.fijar("regla", NUEVA["id"], "bloqueante")
        _, informe = self.hallazgos(self.analizar(NUEVA["id"]))
        informe = {**informe, "status": "completa", "state": "succeeded"}
        resultado = gate.decision(informe, "ev-x", "critica")
        self.assertEqual(resultado["deny"], ["regla bloqueante no cumple: " + NUEVA["id"]])


class ApiDeReglas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = root / "datos"
        secret = root / "admin-password"
        secret.write_text(ADMIN_PASSWORD + "\n")
        auth.BOOTSTRAP_FILE = secret
        auth.ITERATIONS = 2_000
        data.initialize()
        auth.initialize()
        aceptar_clave_inicial()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        cls.admin = Client(cls.base)
        assert cls.admin.login("admin", ADMIN_PASSWORD)[0] == 200
        for nombre, rol in (("ana.reglas", "analista"), ("lec.reglas", "lector"), ("aud.reglas", "auditor")):
            estado, cuerpo = cls.admin.call("POST", "/api/users", {"username": nombre, "display": nombre, "role": rol,
                                                                   "password": "clave-de-" + nombre + "-segura"})
            assert estado == 201, cuerpo

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()

    def como(self, nombre):
        cliente = Client(self.base)
        self.assertEqual(cliente.login(nombre, "clave-de-" + nombre + "-segura")[0], 200)
        return cliente

    @staticmethod
    def auditoria():
        return [e for e in auth.audit_events() if e["action"] == "ajustes.reglas"]

    def tearDown(self):
        with data.connect() as con:
            con.execute("DELETE FROM regla_estados")

    def test_filtra_y_pagina(self):
        estado, cuerpo = self.admin.call("GET", "/api/controles/reglas?motor=opengrep&lenguaje=python&owasp=A03:2021&limit=5&offset=2")
        self.assertEqual(estado, 200, cuerpo)
        esperadas = [r for r in CATALOGO["reglas"] if r["motor"] == "opengrep" and "python" in r["lenguaje"]
                     and "A03:2021" in r["owasp"]]
        self.assertEqual((cuerpo["total"], cuerpo["limit"], cuerpo["offset"]), (len(esperadas), 5, 2))
        self.assertEqual([r["id"] for r in cuerpo["reglas"]], [r["id"] for r in esperadas[2:7]])
        self.assertEqual(sum(cuerpo["contadores"].values()), len(esperadas))
        self.assertTrue(any(c["codigo"] == "A03:2021" and c["override"] is None for c in cuerpo["categorias"]))
        estado, cuerpo = self.admin.call("GET", "/api/controles/reglas?q=" + NUEVA["id"].upper() + "&limit=1000")
        self.assertEqual((cuerpo["limit"], [r["id"] for r in cuerpo["reglas"]]), (200, [NUEVA["id"]]))
        self.assertEqual(self.admin.call("GET", "/api/controles/reglas?motor=semgrep&estado=heredada")[1]["total"],
                         sum(r["motor"] == "semgrep" for r in CATALOGO["reglas"]))
        self.assertEqual(self.admin.call("GET", "/api/controles/reglas?estado=otra")[0], 400)
        self.assertEqual(self.admin.call("GET", "/api/controles/reglas?limit=abc")[0], 400)

    def test_patch_cambia_el_estado_y_deja_auditoria(self):
        pedido = {"ambito": "regla", "clave": NUEVA["id"], "estado": "bloqueante", "severidad": "critica"}
        estado, cuerpo = self.admin.call("PATCH", "/api/controles/reglas", pedido)
        self.assertEqual((estado, cuerpo["antes"], cuerpo["despues"]), (200, "sin override", "bloqueante:critica"), cuerpo)
        regla = self.admin.call("GET", "/api/controles/reglas?q=" + NUEVA["id"])[1]["reglas"][0]
        self.assertEqual((regla["estado_efectivo"], regla["severidad_efectiva"], regla["estado_defecto"]),
                         ("bloqueante", "critica", "informativa"))
        self.assertEqual(regla["override"], {"estado": "bloqueante", "severidad": "critica"})
        self.assertEqual(self.admin.call("GET", "/api/controles/reglas?estado=bloqueante")[1]["total"], 1)
        eventos = self.auditoria()
        self.assertEqual((eventos[0]["actor"], eventos[0]["resource"]),
                         ("admin", f"regla:{NUEVA['id']}:sin override->bloqueante:critica"))
        estado, cuerpo = self.admin.call("PATCH", "/api/controles/reglas", {**pedido, "estado": None, "severidad": None})
        self.assertEqual((estado, cuerpo["despues"]), (200, "sin override"))
        self.assertIsNone(self.admin.call("GET", "/api/controles/reglas?q=" + NUEVA["id"])[1]["reglas"][0]["override"])

    def test_si_la_auditoria_falla_el_cambio_se_deshace(self):
        pedido = {"ambito": "regla", "clave": NUEVA["id"], "estado": "deshabilitada"}
        previos = len(self.auditoria())
        with mock.patch.object(auth, "audit", side_effect=sqlite3.OperationalError("disco lleno")):
            with self.assertRaises(sqlite3.OperationalError):
                reglas_estado.modificar("admin", pedido["ambito"], pedido["clave"], pedido["estado"])
        with data.connect() as con:
            self.assertEqual(con.execute("SELECT count(*) FROM regla_estados").fetchone()[0], 0)
        self.assertEqual(len(self.auditoria()), previos)
        # Sin fallo, cambio y auditoría quedan juntos.
        self.assertEqual(self.admin.call("PATCH", "/api/controles/reglas", pedido)[0], 200)
        self.assertEqual(len(self.auditoria()), previos + 1)

    def test_categoria_con_override_se_ve_en_la_lista(self):
        self.assertEqual(self.admin.call("PATCH", "/api/controles/reglas",
                                         {"ambito": "categoria", "clave": "LLM01:2025", "estado": "deshabilitada"})[0], 200)
        categorias = {c["codigo"]: c for c in self.admin.call("GET", "/api/controles/reglas")[1]["categorias"]}
        self.assertEqual(categorias["LLM01:2025"]["override"], {"estado": "deshabilitada", "severidad": None})

    def test_requiere_ajustes_para_cambiar_y_leer_para_ver(self):
        pedido = {"ambito": "regla", "clave": NUEVA["id"], "estado": "deshabilitada"}
        for nombre in ("ana.reglas", "lec.reglas"):
            cliente = self.como(nombre)
            self.assertEqual(cliente.call("PATCH", "/api/controles/reglas", pedido)[0], 403)
        self.assertEqual(self.como("aud.reglas").call("GET", "/api/controles/reglas?limit=1")[0], 200)
        self.assertEqual(self.como("lec.reglas").call("GET", "/api/controles/reglas?limit=1")[0], 403)  # sin alcance, como /api/v3/controls
        self.assertEqual(Client(self.base).call("GET", "/api/controles/reglas")[0], 401)
        with data.connect() as con:
            self.assertEqual(con.execute("SELECT count(*) FROM regla_estados").fetchone()[0], 0)

    def test_rechaza_pedidos_invalidos(self):
        casos = [
            {"ambito": "otro", "clave": NUEVA["id"], "estado": "bloqueante"},
            {"ambito": "regla", "clave": "no-existe", "estado": "bloqueante"},
            {"ambito": "regla", "clave": 7, "estado": "bloqueante"},
            {"ambito": "categoria", "clave": "A99:2021", "estado": "bloqueante"},
            {"ambito": "regla", "clave": NUEVA["id"], "estado": "roto"},
            {"ambito": "regla", "clave": NUEVA["id"], "estado": "bloqueante", "severidad": "enorme"},
            {"ambito": "regla", "clave": NUEVA["id"], "estado": "deshabilitada", "severidad": "alta"},
            {"ambito": "regla", "clave": NUEVA["id"], "estado": None, "severidad": "alta"},
            {"ambito": "regla", "clave": HEREDADA, "estado": "informativa"},
        ]
        previos = len(self.auditoria())
        for caso in casos:
            with self.subTest(caso=caso):
                self.assertEqual(self.admin.call("PATCH", "/api/controles/reglas", caso)[0], 400)
        self.assertEqual(len(self.auditoria()), previos)
        with data.connect() as con:
            self.assertEqual(con.execute("SELECT count(*) FROM regla_estados").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
