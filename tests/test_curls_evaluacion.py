"""Pruebas curl dentro de la evaluación (etapa 3): ejecución en el Core, resultados, hallazgos, API y borrado."""
import http.client
import json
import socket
import sqlite3
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from omega import analisis, api, gate, reporting, auth, catalog, data, defectdojo, informes_guardados, respaldo, worker
from omega.curls import almacen, cliente, evaluacion
from omega.web import report, schedules
from auth_apoyo import aceptar_clave_inicial
from curls_servidor import ServidorBase, TOKEN
from test_identidad_informes import ADMIN_PASSWORD, Client


evaluar_gate = gate.evaluar  # el real: ServidorBase reemplaza omega.gate.evaluar en cada prueba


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

    def _sin_conexion(self, **extra):
        return prueba("Sin conexión", "/x", host=self.host, severidad="alta", pasos=[
            {"id": "uno", "curl": "curl http://127.0.0.1:1/x", "criterio": {"tipo": "estado", "igual": 200}}]) | extra

    @staticmethod
    def _sin_red(*_, **__):
        raise cliente.ErrorCliente("red", "No se pudo completar el pedido al destino")

    def _cerrar(self, eid):
        with data.connect() as con:
            con.execute("UPDATE evaluations SET state='succeeded' WHERE id=?", (eid,))

    def test_error_que_no_cuenta_queda_informativo_pero_el_gate_rechaza_si_es_bloqueante(self):
        # el error de conexión no es un veredicto sobre el sistema probado (informativo), pero una prueba bloqueante
        # que no se pudo ejecutar no pasa el gate: falla cerrado y el mensaje cita la prueba
        self.cargar(self._sin_conexion(bloqueante=True))
        evaluacion.ejecutar_evaluacion(self.eid)
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual((r["veredicto"], r["bloqueante"], r["error_cuenta"]), ("error", True, False))
        self._cerrar(self.eid)
        informe = analisis.analyze(self.eid, enrich=False)
        (h,) = [f for f in informe["findings"] if f["engine"] == "curls"]
        self.assertEqual((h["severity"], h.get("bloqueante")), ("informativa", True))
        self.assertTrue(h.get("sin_ejecutar"))
        motivos = evaluar_gate(gate.manifiesto(informe, self.eid, "critica"))
        self.assertEqual(len(motivos), 1)
        self.assertIn("bloqueante no se pudo ejecutar: curl:", motivos[0])

    def test_error_que_cuenta_es_incumplimiento_con_su_severidad_y_bloquea_el_gate(self):
        self.cargar(self._sin_conexion(bloqueante=True, error_cuenta_incumplimiento=True))
        resumen = evaluacion.ejecutar_evaluacion(self.eid, ejecutar_pedido=self._sin_red)
        self.assertEqual((resumen["no_cumplen"], resumen["errores"]), (1, 0))
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual((r["veredicto"], r["severidad"], r["bloqueante"], r["error_cuenta"]), ("no_cumple", "alta", True, True))
        self.assertEqual(r["pasos"][0]["veredicto"], "no_cumple")
        self.assertTrue(r["pasos"][0]["asercion"] and r["pasos"][0]["obtenido"])
        self._cerrar(self.eid)
        informe = analisis.analyze(self.eid, enrich=False)
        (h,) = [f for f in informe["findings"] if f["engine"] == "curls"]
        self.assertEqual((h["severity"], h["bloqueante"]), ("alta", True))
        self.assertEqual(informe["curls_no_ejecutadas"], 0, "el error contado es un resultado, no cobertura incompleta")
        # el gate rechaza aunque el umbral no se alcance (umbral crítica, hallazgo alto)
        motivos = evaluar_gate(gate.manifiesto(informe, self.eid, "critica"))
        self.assertEqual(len(motivos), 1)
        self.assertIn("prueba curl bloqueante no cumple", motivos[0])

    def test_solo_cuentan_los_errores_de_conexion_no_los_de_politica(self):
        self.cargar(self._sin_conexion(error_cuenta_incumplimiento=True))
        evaluacion.ejecutar_evaluacion(self.eid, ejecutar_pedido=lambda *_, **__: (_ for _ in ()).throw(
            cliente.ErrorCliente("politica", "Gate OPA: la URL debe usar https://")))
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual((r["veredicto"], r["error_cuenta"]), ("error", True))

    def test_incumplimiento_no_bloqueante_sale_como_hallazgo_y_no_rechaza(self):
        self.cargar(prueba("Falla", "/json", igual=500, host=self.host, severidad="critica"))
        evaluacion.ejecutar_evaluacion(self.eid)
        self._cerrar(self.eid)
        informe = analisis.analyze(self.eid, enrich=False)
        (h,) = [f for f in informe["findings"] if f["engine"] == "curls"]
        self.assertEqual((h["severity"], h.get("bloqueante")), ("critica", None))
        self.assertEqual(evaluar_gate(gate.manifiesto(informe, self.eid, "baja"))[0].split(" alcanza")[0][:8], "hallazgo")
        self.assertFalse([m for m in evaluar_gate(gate.manifiesto(informe, self.eid, "")) if "bloqueante" in m])

    def test_informe_html_y_pdf_muestran_severidad_y_marca_bloqueante(self):
        self.cargar(prueba("Falla bloqueante", "/json", igual=500, host=self.host, severidad="alta") | {"bloqueante": True},
                    prueba("Falla común", "/json", igual=500, host=self.host, severidad="baja"))
        evaluacion.ejecutar_evaluacion(self.eid)
        self._cerrar(self.eid)
        item = reporting.report(self.eid, "tecnico")
        html = report.render(item).decode()
        self.assertIn("Alta · BLOQUEANTE", html)
        self.assertIn("<td>Baja</td>", html)
        self.assertIn(b"Alta \\267 BLOQUEANTE".replace(b"\\267", b"\xb7"), reporting.as_pdf(item).replace(b"\\267", b"\xb7"))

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

    def test_el_fallo_del_worker_no_pisa_resultados_reales(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        evaluacion.ejecutar_evaluacion(self.eid)
        evaluacion.registrar_fallo(self.eid, "tarde")
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual(r["veredicto"], "cumple")
        data.set_state(self.eid, "succeeded")  # el Core ya no acepta el pedido: el fallo del Worker no pisa lo guardado
        worker.pedir_curls({"id": self.eid, "token": self.token(self.eid), "core_url": self.base})
        self.assertEqual(evaluacion.resultados(self.eid)[0]["veredicto"], "cumple")

    def test_los_resultados_reales_reemplazan_el_error_del_worker(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        evaluacion.registrar_fallo(self.eid, "se rindió")
        self.assertEqual(evaluacion.resultados(self.eid)[0]["veredicto"], "error")
        evaluacion.ejecutar_evaluacion(self.eid)
        self.assertEqual(evaluacion.resultados(self.eid)[0]["veredicto"], "cumple")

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
    # ---- coordinación Worker/Core con el servidor lento local ----

    def lentas(self, cantidad, ms):
        return self.cargar(*[prueba(f"Lenta {n}", f"/lento?ms={ms}", host=self.host) for n in range(cantidad)])

    def pedidos_lentos(self):
        return [r for r in self.servidor.estado.get("peticiones", []) if r == "/lento"]

    def esperar(self, condicion, tope=10):
        fin = time.monotonic() + tope
        while time.monotonic() < fin:
            if condicion():
                return True
            time.sleep(0.02)
        return False

    def esperar_fin_del_core(self):
        self.assertTrue(self.esperar(lambda: self.eid not in evaluacion._EN_CURSO))

    def test_cancelada_a_mitad_de_fase_hace_solo_los_pedidos_previstos_y_no_guarda(self):
        self.lentas(6, 400)
        resumen = {}
        hilo = threading.Thread(target=lambda: resumen.update(evaluacion.ejecutar_evaluacion(self.eid)))
        hilo.start()
        self.assertTrue(self.esperar(lambda: len(self.pedidos_lentos()) >= 1))
        data.set_state(self.eid, "cancelling")
        hilo.join(15)
        self.assertTrue(resumen.get("descartado"))
        self.assertLessEqual(len(self.pedidos_lentos()), evaluacion.CONCURRENCIA)  # los 4 restantes no salieron
        self.assertEqual(evaluacion.resultados(self.eid), [])

    def test_dos_ejecuciones_concurrentes_la_segunda_recibe_409_y_la_primera_termina_bien(self):
        self.lentas(1, 600)
        token = self.token(self.eid)
        primera = {}
        hilo = threading.Thread(target=lambda: primera.update(r=self.pedir_al_core(self.eid, token)))
        hilo.start()
        self.assertTrue(self.esperar(lambda: len(self.pedidos_lentos()) >= 1))
        self.assertEqual(self.pedir_al_core(self.eid, token)[0], 409)
        hilo.join(15)
        self.assertEqual(primera["r"][0], 200)
        self.assertEqual(primera["r"][1]["cumplen"], 1)
        self.assertEqual([r["veredicto"] for r in evaluacion.resultados(self.eid)], ["cumple"])
        self.assertEqual(len(self.pedidos_lentos()), 1)

    def test_core_caido_deja_una_fila_de_error_y_la_evaluacion_parcial(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        muerto = socket.socket()
        muerto.bind(("127.0.0.1", 0))
        puerto = muerto.getsockname()[1]
        muerto.close()  # nadie escucha: conexión rechazada
        with patch.object(worker, "PAUSA_REINTENTO_S", 0.01):
            worker.pedir_curls({"id": self.eid, "token": self.token(self.eid), "core_url": f"http://127.0.0.1:{puerto}"})
        (r,) = evaluacion.resultados(self.eid)
        self.assertEqual((r["veredicto"], r["paso"]), ("error", "*"))
        with data.connect() as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM curl_resultados WHERE evaluation_id=?",
                                         (self.eid,)).fetchone()[0], 1)
            con.execute("UPDATE evaluations SET state='succeeded' WHERE id=?", (self.eid,))
        self.assertEqual(analisis.analyze(self.eid, enrich=False)["status"], "parcial")

    def test_un_corte_de_conexion_se_reintenta_una_vez(self):
        self.cargar(prueba("Cumple", "/json", host=self.host))
        conectar = http.client.HTTPConnection.connect
        intentos = []

        def conectar_con_un_corte(conn):
            if type(conn) is not http.client.HTTPConnection:  # las conexiones del cliente curl del Core no cuentan
                return conectar(conn)
            intentos.append(conn.timeout)
            if len(intentos) == 1:
                raise ConnectionRefusedError("corte breve")
            return conectar(conn)

        with patch.object(http.client.HTTPConnection, "connect", conectar_con_un_corte), \
                patch.object(worker, "PAUSA_REINTENTO_S", 0.01):
            worker.pedir_curls({"id": self.eid, "token": self.token(self.eid), "core_url": self.base})
        self.assertEqual(len(intentos), 2)
        self.assertEqual(set(intentos), {worker.CONEXION_CORE_S})  # conexión con su propio timeout, no con el de lectura
        self.assertEqual(evaluacion.resultados(self.eid)[0]["veredicto"], "cumple")

    def test_el_timeout_de_lectura_no_se_reintenta_ni_aprueba(self):
        self.lentas(1, 1500)
        with patch.object(evaluacion, "ESPERA_MAX_S", 0.3):
            worker.pedir_curls({"id": self.eid, "token": self.token(self.eid), "core_url": self.base})
        self.assertEqual(len(self.pedidos_lentos()), 1)  # un solo pedido: no se duplicó la ejecución
        self.esperar_fin_del_core()
        (r,) = evaluacion.resultados(self.eid)
        self.assertIn(r["veredicto"], ("error", "cumple"))  # el error del Worker no pisa lo que el Core guardó después

    def test_stop_corta_la_espera_en_segundos(self):
        self.lentas(1, 3000)
        with patch.object(worker, "SONDEO_S", 0.05):
            hilo = threading.Thread(target=lambda: worker.pedir_curls(
                {"id": self.eid, "token": self.token(self.eid), "core_url": self.base}))
            inicio = time.monotonic()
            hilo.start()
            self.assertTrue(self.esperar(lambda: len(self.pedidos_lentos()) >= 1))
            worker.STOP.set()
            try:
                hilo.join(10)
            finally:
                worker.STOP.clear()
            self.assertFalse(hilo.is_alive())
            self.assertLess(time.monotonic() - inicio, 2.5)  # no esperó la respuesta lenta (3 s) ni los 850 s
        self.esperar_fin_del_core()

    def test_la_cancelacion_de_la_evaluacion_corta_la_espera(self):
        self.lentas(1, 3000)
        with patch.object(worker, "SONDEO_S", 0.05):
            hilo = threading.Thread(target=lambda: worker.pedir_curls(
                {"id": self.eid, "token": self.token(self.eid), "core_url": self.base}))
            inicio = time.monotonic()
            hilo.start()
            self.assertTrue(self.esperar(lambda: len(self.pedidos_lentos()) >= 1))
            data.set_state(self.eid, "cancelling")
            hilo.join(10)
            self.assertFalse(hilo.is_alive())
            self.assertLess(time.monotonic() - inicio, 2.5)
        self.esperar_fin_del_core()
        self.assertEqual(evaluacion.resultados(self.eid), [])  # cancelada: nada guardado, tampoco un error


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
