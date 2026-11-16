import importlib
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime
from pathlib import Path
from unittest import mock

from escaner import programacion as prog

LUNES = datetime(2026, 11, 16, 10, 0)  # lunes


def programa(**datos):
    base = {"repo": "mi-org/pagos", "hora": "02:30", "activo": True, "creado": "2026-11-14T20:00", "id": "a1"}
    base.update(datos)
    return base


class CalculoDeFechas(unittest.TestCase):
    def test_semanal_toma_el_proximo_dia_indicado(self):
        p = programa(frecuencia="semanal", dia_semana=2)  # miércoles
        self.assertEqual(prog.proxima(p, LUNES), datetime(2026, 11, 18, 2, 30))

    def test_semanal_el_mismo_dia_pasada_la_hora_va_a_la_semana_siguiente(self):
        p = programa(frecuencia="semanal", dia_semana=0)
        self.assertEqual(prog.proxima(p, LUNES), datetime(2026, 11, 23, 2, 30))

    def test_cada_15_dias_desde_la_primera_fecha(self):
        p = programa(frecuencia="quincenal", desde="2026-11-01")
        self.assertEqual(prog.proxima(p, LUNES), datetime(2026, 12, 1, 2, 30))
        self.assertEqual(prog.proxima(p, datetime(2026, 10, 1)), datetime(2026, 11, 1, 2, 30))

    def test_mensual_pasa_al_mes_y_al_anio_siguiente(self):
        p = programa(frecuencia="mensual", dia_mes=10)
        self.assertEqual(prog.proxima(p, LUNES), datetime(2026, 12, 10, 2, 30))
        self.assertEqual(prog.proxima(p, datetime(2026, 12, 20)), datetime(2027, 1, 10, 2, 30))

    def test_vence_cuando_paso_la_hora_y_no_antes(self):
        p = programa(frecuencia="semanal", dia_semana=0, ultima="2026-11-09T02:30")
        self.assertTrue(prog.vence(p, LUNES))
        self.assertFalse(prog.vence({**p, "ultima": "2026-11-16T02:30"}, LUNES))
        self.assertFalse(prog.vence({**p, "activo": False}, LUNES))

    def test_un_repo_nuevo_espera_su_primera_fecha(self):
        p = programa(frecuencia="semanal", dia_semana=0, creado="2026-11-16T09:00")
        self.assertFalse(prog.vence(p, LUNES))


class Validacion(unittest.TestCase):
    def test_limpia_un_programa_valido(self):
        limpio = prog.validar_programa({"repo": " mi-org/pagos.git ", "frecuencia": "mensual",
                                        "dia_mes": "5", "hora": "03:15", "activo": "1"}, date(2026, 11, 14))
        self.assertEqual(limpio, {"repo": "mi-org/pagos", "frecuencia": "mensual", "hora": "03:15",
                                  "activo": True, "dia_mes": 5})

    def test_rechaza_datos_invalidos(self):
        malos = [{"repo": "../etc", "frecuencia": "semanal", "dia_semana": "0", "hora": "02:00"},
                 {"repo": "a/b", "frecuencia": "diaria", "hora": "02:00"},
                 {"repo": "a/b", "frecuencia": "semanal", "dia_semana": "9", "hora": "02:00"},
                 {"repo": "a/b", "frecuencia": "mensual", "dia_mes": "31", "hora": "02:00"},
                 {"repo": "a/b", "frecuencia": "semanal", "dia_semana": "0", "hora": "25:00"}]
        for datos in malos:
            with self.subTest(datos=datos), self.assertRaises(prog.ErrorProgramacion):
                prog.validar_programa(datos, date(2026, 11, 14))

    def test_no_permite_el_mismo_repo_dos_veces(self):
        programas = []
        nuevo = {"repo": "a/b", "frecuencia": "semanal", "dia_semana": 0, "hora": "02:00", "activo": True}
        prog.agregar(programas, nuevo, LUNES)
        with self.assertRaises(prog.ErrorProgramacion):
            prog.agregar(programas, dict(nuevo), LUNES)

    def test_ajustes_exigen_https(self):
        with self.assertRaises(prog.ErrorProgramacion):
            prog.validar_ajustes({"dd_url": "http://dd.interno"})
        self.assertEqual(prog.validar_ajustes({"dd_url": "https://dd.interno/"})["dd_url"], "https://dd.interno")


class Programador(unittest.TestCase):
    def setUp(self):
        self.datos = Path(tempfile.mkdtemp())
        with mock.patch.dict(os.environ, {"OMEGA_DATOS": str(self.datos)}):
            import programador
            self.modulo = importlib.reload(programador)
        self.config = self.datos / "config"
        self.config.mkdir()

    def tearDown(self):
        shutil.rmtree(self.datos, ignore_errors=True)

    def test_corre_lo_vencido_y_lo_pedido_a_mano(self):
        programas = [programa(id="v", repo="a/vencido", frecuencia="semanal", dia_semana=0, ultima="2026-11-01T02:30"),
                     programa(id="m", repo="a/manual", frecuencia="mensual", dia_mes=1, ultima="2026-11-15T02:30",
                              ahora=True),
                     programa(id="n", repo="a/no-toca", frecuencia="mensual", dia_mes=1, ultima="2026-11-15T02:30")]
        prog.guardar_programas(self.config, programas)
        elegidos = [(p["id"], motivo) for p, motivo in self.modulo.pendientes(LUNES)]
        self.assertEqual(elegidos, [("v", "programado"), ("m", "manual")])

    def test_ejecuta_los_pasos_y_registra_la_corrida(self):
        llamadas = []

        def correr(paso, comando, variables, entrada, log):
            llamadas.append((paso, comando, entrada, variables.get("DD_URL")))
            if paso == "escanear":
                carpeta = self.datos / "informes" / "pagos"
                carpeta.mkdir(parents=True)
                (carpeta / "ultimo.txt").write_text("20261116-023000_abc1234\n")
            return True

        (self.datos / "secretos").mkdir()
        (self.datos / "secretos" / "github.token").write_text("gh-secreto\n")
        (self.datos / "secretos" / "defectdojo.token").write_text("dd-secreto\n")
        ajustes = {**prog.AJUSTES_POR_DEFECTO, "dd_url": "https://dd.interno", "consultar_kev": False}
        with mock.patch.object(self.modulo, "correr", correr):
            registro = self.modulo.ejecutar(programa(frecuencia="semanal", dia_semana=0), ajustes, "programado", LUNES)
        self.assertEqual([c[0] for c in llamadas], ["clonar", "escanear", "enviar"])
        self.assertEqual(llamadas[0][2], "gh-secreto\n")
        self.assertIn("-k", llamadas[1][1])
        self.assertEqual(llamadas[2][2], "dd-secreto\n")
        self.assertEqual(llamadas[2][3], "https://dd.interno")
        self.assertTrue(registro["enviado"])
        guardado = json.loads((self.datos / "historial" / "corridas.jsonl").read_text())
        self.assertEqual(guardado["informe"], "pagos/20261116-023000_abc1234")
        self.assertNotIn("secreto", (self.datos / "historial" / "corridas.jsonl").read_text())

    def test_sin_envio_no_llama_a_defectdojo(self):
        def correr(paso, *_):
            if paso == "escanear":
                (self.datos / "informes" / "pagos").mkdir(parents=True)
                (self.datos / "informes" / "pagos" / "ultimo.txt").write_text("x\n")
            return paso != "enviar"

        ajustes = {**prog.AJUSTES_POR_DEFECTO, "enviar_defectdojo": False}
        with mock.patch.object(self.modulo, "correr", correr):
            registro = self.modulo.ejecutar(programa(frecuencia="semanal", dia_semana=0), ajustes, "manual", LUNES)
        self.assertEqual(registro["resultado"], "ok")
        self.assertFalse(registro["enviado"])

    def test_una_falla_corta_la_corrida(self):
        with mock.patch.object(self.modulo, "correr", lambda paso, *_: paso != "clonar"):
            registro = self.modulo.ejecutar(programa(frecuencia="semanal", dia_semana=0),
                                            dict(prog.AJUSTES_POR_DEFECTO), "programado", LUNES)
        self.assertEqual((registro["resultado"], registro["paso_fallido"]), ("falla", "clonar"))


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raiz = Path(tempfile.mkdtemp())
        for carpeta in ("config", "historial", "informes/pagos/esc1"):
            (cls.raiz / carpeta).mkdir(parents=True)
        (cls.raiz / "informes" / "pagos" / "esc1" / "informe.html").write_text("<p>informe</p>")
        (cls.raiz / "secreto.txt").write_text("no")
        entorno = {"OMEGA_WEB_CONFIG": str(cls.raiz / "config"), "OMEGA_WEB_HISTORIAL": str(cls.raiz / "historial"),
                   "OMEGA_WEB_INFORMES": str(cls.raiz / "informes")}
        with mock.patch.dict(os.environ, entorno):
            from escaner import web
            cls.web = importlib.reload(web)
        from http.server import ThreadingHTTPServer
        cls.servidor = ThreadingHTTPServer(("127.0.0.1", 0), cls.web.Manejador)
        cls.base = f"http://127.0.0.1:{cls.servidor.server_port}"
        threading.Thread(target=cls.servidor.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        shutil.rmtree(cls.raiz, ignore_errors=True)

    def pedir(self, ruta, datos=None):
        cuerpo = urllib.parse.urlencode(datos).encode() if datos is not None else None
        try:
            with urllib.request.urlopen(self.base + ruta, data=cuerpo) as respuesta:
                return respuesta.status, respuesta.read().decode(), respuesta.headers
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(), error.headers

    def test_agregar_pausar_y_pedir_escaneo(self):
        token = self.web.TOKEN_FORMULARIOS
        estado, cuerpo, _ = self.pedir("/programas/guardar", {"token": token, "repo": "mi-org/pagos",
                                                               "frecuencia": "semanal", "dia_semana": "4",
                                                               "hora": "01:45", "activo": "1"})
        self.assertEqual(estado, 200)
        self.assertIn("quedó programado", cuerpo)
        guardado = prog.cargar_programas(self.raiz / "config")[0]
        self.assertEqual((guardado["repo"], guardado["dia_semana"], guardado["hora"]), ("mi-org/pagos", 4, "01:45"))
        self.pedir("/programas/accion", {"token": token, "id": guardado["id"], "accion": "ahora"})
        self.pedir("/programas/accion", {"token": token, "id": guardado["id"], "accion": "pausar"})
        guardado = prog.cargar_programas(self.raiz / "config")[0]
        self.assertTrue(guardado["ahora"])
        self.assertFalse(guardado["activo"])

    def test_rechaza_formularios_sin_token(self):
        estado, _, _ = self.pedir("/ajustes", {"enviar_defectdojo": "1"})
        self.assertEqual(estado, 403)

    def test_errores_de_validacion_vuelven_como_mensaje(self):
        _, cuerpo, _ = self.pedir("/programas/guardar", {"token": self.web.TOKEN_FORMULARIOS, "repo": "../x",
                                                         "frecuencia": "semanal", "hora": "01:00"})
        self.assertIn("dueño/repo", cuerpo)

    def test_ajustes_cambian_el_envio(self):
        self.pedir("/ajustes", {"token": self.web.TOKEN_FORMULARIOS, "dd_url": "https://dd.interno",
                                "dd_tipo_producto": "SecOps Repos", "consultar_kev": "1"})
        ajustes = prog.cargar_ajustes(self.raiz / "config")
        self.assertFalse(ajustes["enviar_defectdojo"])
        self.assertEqual(ajustes["dd_url"], "https://dd.interno")

    def test_informes_aislados_y_sin_salir_de_la_carpeta(self):
        estado, cuerpo, cabeceras = self.pedir("/ver/informes/pagos/esc1/informe.html")
        self.assertEqual((estado, cuerpo), (200, "<p>informe</p>"))
        self.assertEqual(cabeceras["Content-Security-Policy"], "sandbox allow-scripts")
        estado, _, _ = self.pedir("/ver/informes/..%2F..%2Fsecreto.txt")
        self.assertEqual(estado, 404)

    def test_paginas_con_cabeceras_de_seguridad(self):
        estado, cuerpo, cabeceras = self.pedir("/")
        self.assertEqual(estado, 200)
        self.assertIn("Agregar un repo", cuerpo)
        self.assertIn("frame-ancestors 'none'", cabeceras["Content-Security-Policy"])
        self.assertEqual(self.pedir("/historial")[0], 200)


class ProgramadorServicio(unittest.TestCase):
    """Dentro del contenedor de servicio las tareas corren como procesos, sin scripts de Docker."""

    def setUp(self):
        self.datos = Path(tempfile.mkdtemp())
        self.montados = self.datos / "run-secrets"
        self.montados.mkdir()
        entorno = {"OMEGA_MODO": "servicio", "OMEGA_DATOS": str(self.datos),
                   "OMEGA_SECRETOS_MONTADOS": str(self.montados), "OMEGA_TAREA": "/x/omega"}
        with mock.patch.dict(os.environ, entorno):
            import programador
            self.modulo = importlib.reload(programador)
        (self.datos / "config").mkdir()

    def tearDown(self):
        shutil.rmtree(self.datos, ignore_errors=True)
        import programador
        importlib.reload(programador)

    def test_pasos_como_procesos_con_informe_unico(self):
        llamadas = []

        def correr(paso, comando, variables, entrada, log):
            llamadas.append((paso, comando, variables))
            if paso == "escanear":
                carpeta = self.datos / "informes" / "pagos"
                carpeta.mkdir(parents=True)
                (carpeta / "ultimo.txt").write_text("esc1\n")
            return paso != "consolidado"   # el informe único falla: la corrida igual vale

        ajustes = {**prog.AJUSTES_POR_DEFECTO, "dd_url": "https://dd.interno"}
        with mock.patch.object(self.modulo, "correr", correr):
            registro = self.modulo.ejecutar(programa(frecuencia="semanal", dia_semana=0), ajustes, "manual", LUNES)
        self.assertEqual([c[0] for c in llamadas], ["clonar", "escanear", "consolidado", "enviar"])
        self.assertEqual(llamadas[0][1], ["/x/omega", "clonar", "--token-stdin", "mi-org/pagos"])
        self.assertEqual(llamadas[1][1][:3], ["/x/omega", "escanear", str(self.datos / "repos" / "mi-org" / "pagos")])
        self.assertEqual(llamadas[3][1], ["/x/omega", "enviar", "--token-stdin", str(self.datos / "informes" / "pagos" / "esc1")])
        self.assertEqual(llamadas[1][2]["SECOPS_BASES"], str(self.datos / "bases"))
        self.assertEqual(registro["resultado"], "ok")
        self.assertTrue(registro["enviado"])

    def test_secreto_montado_tiene_prioridad(self):
        (self.datos / "secretos").mkdir()
        (self.datos / "secretos" / "github.token").write_text("del-archivo\n")
        self.assertEqual(self.modulo.token("github"), "del-archivo\n")
        (self.montados / "github").write_text("montado\n")
        self.assertEqual(self.modulo.token("github"), "montado\n")
        self.assertEqual(self.modulo.token("defectdojo"), "\n")


class BasesDelServicio(unittest.TestCase):
    def test_vencidas_si_faltan_estan_incompletas_o_son_viejas(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"OMEGA_DATOS": tmp}):
                from escaner import servicio
                servicio = importlib.reload(servicio)
            bases = Path(tmp) / "bases"
            self.assertTrue(servicio.bases_vencidas())
            (bases / "trivy" / "db").mkdir(parents=True)
            (bases / "trivy" / "db" / "trivy.db").write_text("x")
            registro = bases / "bases.json"
            registro.write_text('{"completo": false}')
            self.assertTrue(servicio.bases_vencidas())
            registro.write_text('{"completo": true}')
            self.assertTrue(servicio.bases_vencidas(), "registro de antes de 1.4.0: faltan las bases de OSV")
            registro.write_text('{"completo": true, "osv": {"ecosistemas": {"npm": {"ok": true}}}}')
            self.assertFalse(servicio.bases_vencidas())
            viejo = registro.stat().st_mtime - 25 * 3600
            os.utime(registro, (viejo, viejo))
            self.assertTrue(servicio.bases_vencidas())


if __name__ == "__main__":
    unittest.main()
