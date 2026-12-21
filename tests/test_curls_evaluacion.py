"""Pruebas curl dentro de la evaluación (etapa 3): ejecución en el Core, resultados, hallazgos, API y borrado."""
import json
import sqlite3
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from omega import analisis, api, reporting, auth, catalog, data, defectdojo, informes_guardados, respaldo, worker
from omega.curls import almacen, evaluacion
from omega.web import report, schedules
from auth_apoyo import aceptar_clave_inicial
from curls_servidor import ServidorBase, TOKEN
from test_identidad_informes import ADMIN_PASSWORD, Client


def prueba(nombre, ruta, igual=200, host="", severidad="media", pasos=None):
    return {"version": 1, "nombre": nombre, "hosts_permitidos": [host], "severidad": severidad,
            "pasos": pasos or [{"id": "uno", "curl": f"curl http://{host}{ruta}",
                                "criterio": {"tipo": "estado", "igual": igual}}]}


class Evaluacion(ServidorBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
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
        informes_guardados.initialize()
        defectdojo.initialize()
        schedules.initialize()
        cls.core = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.core.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.core.server_address[1]
        cls.admin = Client(cls.base)
        assert cls.admin.login("admin", ADMIN_PASSWORD)[0] == 200

    @classmethod
    def tearDownClass(cls):
        cls.core.shutdown()
        cls.core.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        with data.connect() as con:
            for t in ("curl_pruebas", "curl_resultados", "evaluations", "evaluation_context", "catalog_nodes"):
                con.execute(f"DELETE FROM {t}")
        inst = catalog.add("institution", "Banco")
        prod = catalog.add("product", "Producto", inst["id"])
        comp = catalog.add("component", "Componente", prod["id"])
        self.repo = catalog.add("repository", "repo", comp["id"])["id"]
        self.componente = comp["id"]
        almacen.guardar_hosts_globales([self.host])
        self.eid = self.nueva()

    def nueva(self):
        eid = data.create("demo", "normal", self.repo, source_name="repo", branch="main", checks=["sast"])
        data.set_state(eid, "running")
        return eid

    def token(self, eid):
        with data.connect() as con:
            return con.execute("SELECT token FROM evaluations WHERE id=?", (eid,)).fetchone()[0]

    def pedir_al_core(self, eid, token):
        req = urllib.request.Request(self.base + "/internal/curls/" + eid, data=b"", method="POST",
                                     headers={"Authorization": "Bearer " + token})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as exc:
            return exc.code, None

    def cargar(self, *pruebas, objeto=None):
        return [almacen.guardar(objeto or self.repo, p, "ana") for p in pruebas]

    def test_sin_pruebas_no_se_abre_red_ni_se_guarda_nada(self):
        antes = len(self.servidor.estado.get("peticiones", []))
        self.assertFalse(evaluacion.hay_pruebas(self.eid))
        self.assertEqual(evaluacion.ejecutar_evaluacion(self.eid)["pruebas"], 0)
        self.assertEqual(len(self.servidor.estado.get("peticiones", [])), antes)
        self.assertEqual(evaluacion.resultados(self.eid), [])
        informe = analisis.analyze(self.eid, enrich=False)
        self.assertNotIn("Pruebas HTTP ad-hoc", informe["coverage"])
        self.assertFalse([f for f in informe["findings"] if f["engine"] == "curls"])

    def test_cumple_no_cumple_y_error_se_guardan_por_prueba_y_paso(self):
        self.cargar(prueba("Cumple", "/json", host=self.host),
                    prueba("No cumple", "/json", igual=500, host=self.host, severidad="alta"),
                    prueba("Con error", "/json", host=self.host, pasos=[
                        {"id": "uno", "curl": "curl http://127.0.0.1:1/x", "criterio": {"tipo": "estado", "igual": 200}}]))
        resumen = evaluacion.ejecutar_evaluacion(self.eid)
        self.assertEqual(resumen, {"pruebas": 3, "cumplen": 1, "no_cumplen": 1, "errores": 1})
        por_nombre = {r["nombre"]: r for r in evaluacion.resultados(self.eid)}
        self.assertEqual({n: r["veredicto"] for n, r in por_nombre.items()},
                         {"Cumple": "cumple", "No cumple": "no_cumple", "Con error": "error"})
        fallo = por_nombre["No cumple"]
        self.assertEqual((fallo["severidad"], fallo["pasos"][0]["paso"], len(fallo["captura_hash"])), ("alta", "uno", 64))
        self.assertTrue(fallo["asercion"] and fallo["esperado"] and fallo["obtenido"])
        self.assertTrue(por_nombre["Con error"]["motivo"])

    def test_hallazgo_estable_entre_corridas_con_respuesta_distinta(self):
        def login(clave):
            return prueba("Login", "", host=self.host, pasos=[{
                "id": "login", "curl": f"curl -X POST http://{self.host}/login -d '{{\"clave\":\"{clave}\"}}'",
                "criterio": {"tipo": "estado", "igual": 500}}])
        (creada,) = self.cargar(login("mala"))
        evaluacion.ejecutar_evaluacion(self.eid)
        a = [f for f in analisis.analyze(self.eid, enrich=False)["findings"] if f["engine"] == "curls"]
        # La misma prueba, ahora con otra respuesta del servidor (200 en lugar de 401).
        almacen.guardar(self.repo, login("Clave-Muy-Secreta-77"), "ana", id_=creada["id"])
        otra = self.nueva()
        evaluacion.ejecutar_evaluacion(otra)
        b = [f for f in analisis.analyze(otra, enrich=False)["findings"] if f["engine"] == "curls"]
        (ra,), (rb,) = evaluacion.resultados(self.eid), evaluacion.resultados(otra)
        self.assertNotEqual(ra["pasos"][0]["obtenido"], rb["pasos"][0]["obtenido"])
        self.assertEqual(len(a), 1)
        self.assertEqual((a[0]["capability"], a[0]["rule"], a[0]["severity"]), ("Pruebas HTTP ad-hoc", "curl-prueba", "media"))
        self.assertIn("Login", a[0]["message"])
        self.assertEqual([f["id"] for f in a], [f["id"] for f in b])

    def test_error_nunca_aprueba_y_se_informa(self):
        self.cargar(prueba("Caída", "/x", host=self.host, pasos=[
            {"id": "uno", "curl": "curl http://127.0.0.1:1/x", "criterio": {"tipo": "estado", "igual": 200}}]))
        evaluacion.ejecutar_evaluacion(self.eid)
        with data.connect() as con:
            con.execute("UPDATE evaluations SET state='succeeded' WHERE id=?", (self.eid,))
        informe = analisis.analyze(self.eid, enrich=False)
        hallazgo = [f for f in informe["findings"] if f["engine"] == "curls"]
        self.assertEqual([f["severity"] for f in hallazgo], ["informativa"])
        self.assertIn("no se pudo ejecutar", hallazgo[0]["message"])
        self.assertEqual(informe["status"], "parcial")
        self.assertEqual(informe["coverage"]["Pruebas HTTP ad-hoc"]["estado"], "sin_evidencia")
        # No se infla la severidad, pero el hecho es visible: contador, mensaje con la severidad declarada y motivo del riesgo.
        self.assertEqual(informe["curls_no_ejecutadas"], 1)
        self.assertIn("severidad declarada: media", hallazgo[0]["message"])
        self.assertIn("1 pruebas HTTP no pudieron ejecutarse", " ".join(informe["limitations"]))
        self.assertIn("1 pruebas HTTP no pudieron ejecutarse", reporting.motivo_riesgo(informe))
        self.assertEqual(informe["risk_level"], "Bajo")
        resumen = report.render(reporting.report(self.eid, "tecnico")).decode()
        self.assertIn("Pruebas HTTP sin ejecutar", resumen)

    def test_secreto_faltante_es_error_sin_abrir_red(self):
        self.cargar(prueba("Con secreto", "/perfil", host=self.host, pasos=[
            {"id": "uno", "curl": f"curl http://{self.host}/perfil -H 'Authorization: Bearer ${{SECRETO:token_x}}'",
             "criterio": {"tipo": "estado", "igual": 200}}]))
        evaluacion.ejecutar_evaluacion(self.eid)
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual(r["veredicto"], "error")
        self.assertIn("token_x", r["motivo"])
        self.assertNotIn("/perfil", self.servidor.estado.get("peticiones", []))

    def test_pruebas_de_un_ancestro_aplican_al_repositorio(self):
        self.cargar(prueba("Del componente", "/json", host=self.host), objeto=self.componente)
        evaluacion.ejecutar_evaluacion(self.eid)
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual((r["nombre"], r["veredicto"], r["objeto"]), ("Del componente", "cumple", self.componente))

    def test_ruta_interna_rechaza_token_ajeno_y_ejecuta_con_el_propio(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        otra = self.nueva()
        self.assertEqual(self.pedir_al_core(self.eid, self.token(otra))[0], 403)
        self.assertEqual(self.pedir_al_core(self.eid, "x")[0], 403)
        self.assertEqual(evaluacion.resultados(self.eid), [])
        estado, cuerpo = self.pedir_al_core(self.eid, self.token(self.eid))
        self.assertEqual((estado, cuerpo["cumplen"]), (200, 1))
        with data.connect() as con:
            acciones = [f["action"] for f in con.execute("SELECT action FROM audit_log")]
        self.assertIn("curls.evaluacion", acciones)

    def test_ruta_interna_no_sirve_con_la_evaluacion_terminada(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        data.set_state(self.eid, "failed")
        self.assertEqual(self.pedir_al_core(self.eid, self.token(self.eid))[0], 403)
        self.assertEqual(evaluacion.resultados(self.eid), [])

    def test_api_de_lectura_y_sin_secretos(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        evaluacion.ejecutar_evaluacion(self.eid)
        estado, cuerpo = self.admin.call("GET", f"/api/evaluations/{self.eid}/curls")
        self.assertEqual(estado, 200)
        self.assertEqual(cuerpo["resultados"][0]["veredicto"], "cumple")
        self.assertNotIn("captura_svg", json.dumps(cuerpo))
        self.assertEqual(self.admin.call("GET", "/api/evaluations/ev-" + "0" * 20 + "/curls")[0], 404)

    def test_ningun_secreto_en_resultados_ni_en_la_api(self):
        self.cargar(prueba("Login", "/login", host=self.host, pasos=[
            {"id": "login", "curl": f"curl -X POST http://{self.host}/login -d '{{\"clave\":\"Clave-Muy-Secreta-77\"}}'",
             "extraer": [{"desde": "json", "ruta": "$.data.token", "como": "tok"}],
             "criterio": {"tipo": "estado", "igual": 500}}]))
        evaluacion.ejecutar_evaluacion(self.eid)
        with data.connect() as con:
            volcado = json.dumps([tuple(f) for f in con.execute("SELECT * FROM curl_resultados")])
        estado, cuerpo = self.admin.call("GET", f"/api/evaluations/{self.eid}/curls")
        informe = json.dumps(analisis.analyze(self.eid, enrich=False)["findings"])
        for texto in (volcado, json.dumps(cuerpo), informe):
            self.assertNotIn(TOKEN, texto)
            self.assertNotIn("Clave-Muy-Secreta-77", texto)

    def test_borrar_la_evaluacion_borra_sus_resultados(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        evaluacion.ejecutar_evaluacion(self.eid)
        data.set_state(self.eid, "failed")
        data.delete_evaluation(self.eid, "admin")
        with data.connect() as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM curl_resultados").fetchone()[0], 0)

    def test_respaldo_incluye_los_resultados(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        evaluacion.ejecutar_evaluacion(self.eid)
        import io
        buffer = io.BytesIO()
        respaldo.respaldar(buffer)
        buffer.seek(0)
        with tempfile.TemporaryDirectory() as destino, tarfile.open(fileobj=buffer, mode="r:gz") as tar:
            tar.extractall(destino, filter="data")
            con = sqlite3.connect(Path(destino) / "omega-v2.sqlite3")
            self.assertEqual(con.execute("SELECT COUNT(*) FROM curl_resultados WHERE evaluation_id=?",
                                         (self.eid,)).fetchone()[0], 2)
            con.close()
            self.assertEqual(respaldo.verificar(Path(destino))["conteos"]["curl_resultados"], 2)

    def test_el_worker_no_llama_al_core_sin_pruebas_y_registra_el_fallo_con_pruebas(self):
        evaluacion_dict = {"id": self.eid, "token": self.token(self.eid), "core_url": "http://127.0.0.1:1"}
        with patch("urllib.request.urlopen", side_effect=AssertionError("no debía abrir red")):
            worker.pedir_curls(evaluacion_dict)
        self.cargar(prueba("Cumple", "/json", host=self.host))
        worker.pedir_curls(evaluacion_dict)  # el Core no responde: la prueba queda en error, no ausente
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual(r["veredicto"], "error")
        self.assertIn("Core", r["motivo"])

    def test_el_fallo_del_worker_no_pisa_resultados_reales_ni_el_409_los_borra(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        evaluacion.ejecutar_evaluacion(self.eid)
        evaluacion.registrar_fallo(self.eid, "tarde")
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual(r["veredicto"], "cumple")
        error409 = urllib.error.HTTPError("http://x", 409, "Conflict", {}, None)
        with patch("urllib.request.urlopen", side_effect=error409):
            worker.pedir_curls({"id": self.eid, "token": self.token(self.eid), "core_url": "http://127.0.0.1:1"})
        self.assertEqual(evaluacion.resultados(self.eid)[0]["veredicto"], "cumple")

    def test_los_resultados_reales_reemplazan_el_error_del_worker(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        evaluacion.registrar_fallo(self.eid, "se rindió")
        self.assertEqual(evaluacion.resultados(self.eid)[0]["veredicto"], "error")
        evaluacion.ejecutar_evaluacion(self.eid)
        self.assertEqual(evaluacion.resultados(self.eid)[0]["veredicto"], "cumple")

    def test_la_espera_del_worker_cubre_el_peor_caso_del_core(self):
        from omega.curls import limites
        self.assertGreaterEqual(evaluacion.ESPERA_MAX_S, evaluacion.TOTAL_MAX_S + limites.PRUEBA_MAX_S + limites.PASO_MAX_S)

    def test_cancelada_durante_la_fase_no_ejecuta_mas_ni_guarda(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        antes = len(self.servidor.estado.get("peticiones", []))
        data.set_state(self.eid, "cancelling")
        resumen = evaluacion.ejecutar_evaluacion(self.eid)
        self.assertTrue(resumen.get("descartado"))
        self.assertEqual(evaluacion.resultados(self.eid), [])
        self.assertEqual(len(self.servidor.estado.get("peticiones", [])), antes)

    def test_la_primera_prueba_guardada_avisa_que_red_necesita_y_la_segunda_no(self):
        cuerpo = {"prueba": prueba("Una", "/json", host=self.host)}
        estado, primera = self.admin.call("POST", f"/api/objetos/{self.repo}/curls", cuerpo)
        self.assertEqual(estado, 201)
        self.assertIn("Worker", primera["aviso"])
        self.assertIn("8080", primera["aviso"])
        self.assertIn("curls-evaluacion-red.md", primera["aviso"])
        estado, segunda = self.admin.call("POST", f"/api/objetos/{self.repo}/curls",
                                          {"prueba": prueba("Otra", "/json", host=self.host)})
        self.assertEqual(estado, 201)
        self.assertNotIn("aviso", segunda)

    def test_varias_aserciones_fallidas_en_un_paso_se_indican(self):
        self.cargar(prueba("Doble", "/json", host=self.host, pasos=[
            {"id": "uno", "curl": f"curl http://{self.host}/json", "criterio": {"tipo": "todas", "de": [
                {"tipo": "estado", "igual": 500}, {"tipo": "estado", "igual": 501}]}}]))
        evaluacion.ejecutar_evaluacion(self.eid)
        (r,) = evaluacion.resultados(self.eid)
        self.assertIn("y 1 más", r["obtenido"])

    def test_el_worker_pide_al_core_con_la_credencial_de_la_evaluacion(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        worker.pedir_curls({"id": self.eid, "token": self.token(self.eid), "core_url": self.base})
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual(r["veredicto"], "cumple")


if __name__ == "__main__":
    unittest.main()
