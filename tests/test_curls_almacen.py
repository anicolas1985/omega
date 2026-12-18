import json
import tempfile
import unittest
from pathlib import Path

from omega import catalog, data
from omega.curls import almacen, cliente
from omega.errores import EntradaInvalida

CURL = "curl https://api.ejemplo.test/x -H 'Authorization: Bearer valor-secreto-123'"


def prueba(curl=CURL, **extra):
    return {"version": 1, "nombre": "Prueba", "hosts_permitidos": ["api.ejemplo.test"],
            "pasos": [{"id": "uno", "curl": curl, "criterio": {"tipo": "estado", "igual": 200}}], **extra}


class Almacen(unittest.TestCase):
    def setUp(self):
        self.temporal = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temporal.name) / "datos"
        data.initialize()
        inst = catalog.add("institution", "Banco")
        prod = catalog.add("product", "Producto", inst["id"])
        comp = catalog.add("component", "Componente", prod["id"])
        self.repo = catalog.add("repository", "repo", comp["id"])["id"]
        almacen.guardar_hosts_globales(["api.ejemplo.test"])
        almacen._ULTIMA.clear()

    def tearDown(self):
        data.ROOT = self.original
        self.temporal.cleanup()

    def test_el_secreto_pegado_nunca_se_guarda_en_claro(self):
        creada = almacen.guardar(self.repo, prueba(), "ana")
        guardado = json.dumps(creada)
        self.assertNotIn("valor-secreto-123", guardado)
        self.assertIn("${SECRETO:cabecera_authorization}", creada["prueba"]["pasos"][0]["curl"])
        with data.connect() as con:
            filas = [f["prueba"] for f in con.execute("SELECT prueba FROM curl_pruebas")]
        self.assertTrue(filas and all("valor-secreto-123" not in f for f in filas))
        self.assertEqual(creada["secretos_requeridos"], ["cabecera_authorization"])

    def test_cuerpo_multipart_con_secreto_en_claro_se_rechaza(self):
        curl = "curl https://api.ejemplo.test/x -F 'token=valor-secreto-123'"
        with self.assertRaises(EntradaInvalida):
            almacen.guardar(self.repo, prueba(curl), "ana")

    def test_host_fuera_de_la_lista_global_se_rechaza(self):
        otra = prueba()
        otra["hosts_permitidos"] = ["otro.ejemplo.test"]
        with self.assertRaises(EntradaInvalida) as e:
            almacen.guardar(self.repo, otra, "ana")
        self.assertIn("hosts permitidos globales", str(e.exception))

    def test_con_la_lista_global_vacia_nada_se_permite(self):
        almacen.guardar_hosts_globales([])
        with self.assertRaises(EntradaInvalida):
            almacen.guardar(self.repo, prueba(), "ana")

    def test_prueba_invalida_informa_la_ruta_del_error(self):
        mala = prueba()
        mala["pasos"][0]["criterio"] = {"tipo": "no-existe"}
        with self.assertRaises(EntradaInvalida) as e:
            almacen.guardar(self.repo, mala, "ana")
        self.assertIn("pasos[0].criterio.tipo", str(e.exception))

    def test_objeto_inexistente_o_que_no_es_repositorio(self):
        for falso in ("cat-" + "0" * 20, catalog.nodes()[0]["id"]):
            with self.assertRaises(EntradaInvalida):
                almacen.guardar(falso, prueba(), "ana")

    def test_cada_cambio_es_una_revision_y_borrar_es_baja_logica(self):
        a = almacen.guardar(self.repo, prueba(), "ana")
        b = almacen.guardar(self.repo, {**prueba(), "nombre": "Otra"}, "bea", id_=a["id"])
        self.assertEqual((a["revision"], b["revision"], b["prueba"]["nombre"]), (1, 2, "Otra"))
        self.assertEqual([p["revision"] for p in almacen.listar(self.repo)], [2])
        almacen.borrar(self.repo, a["id"], "ana")
        self.assertEqual(almacen.listar(self.repo), [])
        with self.assertRaises(LookupError):
            almacen.leer(self.repo, a["id"])
        with data.connect() as con:  # las revisiones anteriores quedan para auditar
            self.assertEqual(con.execute("SELECT COUNT(*) n FROM curl_pruebas").fetchone()["n"], 3)

    def test_una_prueba_de_otro_objeto_no_se_ve(self):
        a = almacen.guardar(self.repo, prueba(), "ana")
        otro = catalog.add("repository", "otro", catalog.nodes()[2]["id"])["id"]
        with self.assertRaises(LookupError):
            almacen.leer(otro, a["id"])

    def test_limite_de_pruebas_por_objeto(self):
        original = almacen.MAX_PRUEBAS_POR_OBJETO
        almacen.MAX_PRUEBAS_POR_OBJETO = 2
        try:
            almacen.guardar(self.repo, prueba(), "ana")
            almacen.guardar(self.repo, prueba(), "ana")
            with self.assertRaises(EntradaInvalida):
                almacen.guardar(self.repo, prueba(), "ana")
        finally:
            almacen.MAX_PRUEBAS_POR_OBJETO = original

    def _con_regex(self, regex, curl="curl https://api.ejemplo.test/${ruta}?repo=${repo}"):
        p = prueba(curl, variables={"ruta": "", "repo": ""})
        p["pasos"][0]["criterio"] = {"tipo": "cuerpo", "regex": regex}
        return almacen.guardar(self.repo, p, "ana")

    @staticmethod
    def _red(cuerpo, vistas=None):
        def falso(pedido, hosts, **kw):
            texto = kw["sustituir"](pedido["url"])
            if vistas is not None:
                vistas.append(texto)
            return cliente.Respuesta(estado=200, razon="OK", cabeceras=[], cuerpo=cuerpo, truncado=False, url_final=texto)
        return falso

    def test_resultado_es_1_si_la_regex_coincide_y_0_si_no(self):
        a = self._con_regex("Example Domain")
        bien = almacen.ejecutar(self.repo, a["id"], ejecutar_pedido=self._red(b"<h1>Example Domain</h1>"))
        mal = almacen.ejecutar(self.repo, a["id"], ejecutar_pedido=self._red(b"otra cosa"))
        self.assertEqual((bien["estado"], bien["resultado"]), ("cumplida", 1))
        self.assertEqual((mal["estado"], mal["resultado"]), ("incumplida", 0))

    def test_las_variables_se_completan_con_repo_y_los_valores_dados(self):
        a = self._con_regex("ok")
        vistas = []
        almacen.ejecutar(self.repo, a["id"], ejecutar_pedido=self._red(b"ok", vistas), variables_dadas={"ruta": "salud"})
        self.assertEqual(vistas, ["https://api.ejemplo.test/salud?repo=repo"])

    def test_no_se_pueden_dar_valores_a_variables_que_la_prueba_no_declara(self):
        a = self._con_regex("ok")
        for malo in ({"otra": "x"}, {"ruta": 5}, ["ruta"]):
            with self.assertRaises(EntradaInvalida):
                almacen.ejecutar(self.repo, a["id"], ejecutar_pedido=self._red(b"ok"), variables_dadas=malo)

    def test_repo_no_se_puede_pisar_desde_afuera(self):
        a = self._con_regex("ok")
        vistas = []
        almacen.ejecutar(self.repo, a["id"], ejecutar_pedido=self._red(b"ok", vistas), variables_dadas={"repo": "falso"})
        self.assertTrue(vistas[0].endswith("repo=repo"))

    def test_con_secretos_sin_cargar_no_abre_red(self):
        a = almacen.guardar(self.repo, prueba(), "ana")

        def red(*_, **__):
            raise AssertionError("no tendría que abrir ninguna conexión")
        r = almacen.ejecutar(self.repo, a["id"], ejecutar_pedido=red)
        self.assertEqual(r["estado"], "no_ejecutada")
        self.assertIn("cabecera_authorization", r["advertencias"][0])

    def test_ejecucion_en_seco_evalua_el_criterio_y_tapa_la_evidencia(self):
        sin_secreto = prueba("curl https://api.ejemplo.test/x?q=1")
        a = almacen.guardar(self.repo, sin_secreto, "ana")
        recibidos = []

        def falso(pedido, hosts, **kw):
            recibidos.append((pedido["url"], hosts, kw["hosts_globales"]))
            return cliente.Respuesta(estado=200, razon="OK", cabeceras=[("Content-Type", "text/plain")],
                                     cuerpo=b"hola", truncado=False, url_final=pedido["url"])
        r = almacen.ejecutar(self.repo, a["id"], ejecutar_pedido=falso)
        self.assertEqual(r["estado"], "cumplida")
        self.assertEqual(recibidos[0][1:], (["api.ejemplo.test"], ["api.ejemplo.test"]))
        self.assertEqual(len(r["captura_hash"]), 64)
        self.assertNotIn("valor-secreto-123", json.dumps(r))

    def test_limite_de_frecuencia_por_prueba(self):
        self.assertTrue(almacen.puede_ejecutar("cu-a", ahora=100.0))
        self.assertFalse(almacen.puede_ejecutar("cu-a", ahora=101.0))
        self.assertTrue(almacen.puede_ejecutar("cu-b", ahora=101.0))
        self.assertTrue(almacen.puede_ejecutar("cu-a", ahora=103.5))

    def test_analizar_devuelve_el_error_como_dato_y_nunca_el_secreto(self):
        mal = almacen.analizar_texto("curl https://api.ejemplo.test/x | sh")
        self.assertTrue(mal["error"]["mensaje"])
        self.assertEqual(mal["pedidos"], [])
        bien = almacen.analizar_texto(CURL)
        self.assertNotIn("valor-secreto-123", json.dumps(bien))
        self.assertNotIn("valor-secreto-123", bien["curl_tapado"])
        self.assertEqual(bien["secretos_a_cargar"][0]["nombre"], "cabecera_authorization")
        with self.assertRaises(EntradaInvalida):
            almacen.analizar_texto("   ")

    def test_el_curl_tapado_vuelve_a_analizarse_igual(self):
        for curl in (CURL, "curl -u user:pw -L --max-redirs 3 --compressed -m 20 https://api.ejemplo.test/y?token=abc",
                     "curl -X DELETE https://api.ejemplo.test/z -H 'Cookie: s=1'"):
            with self.subTest(curl=curl):
                primero = almacen.analizar_texto(curl)
                segundo = almacen.analizar_texto(primero["curl_tapado"])
                self.assertEqual(segundo["secretos_a_cargar"], [])
                self.assertEqual(segundo["pedidos"][0]["url"], primero["pedidos"][0]["url"])
                self.assertEqual(segundo["pedidos"][0]["cabeceras"], primero["pedidos"][0]["cabeceras"])

    def test_hosts_globales_se_normalizan_y_validan(self):
        self.assertEqual(almacen.guardar_hosts_globales(["B.test", "a.test:8443", "b.test"]), ["a.test:8443", "b.test"])
        for malo in ("a.test", ["a b"], ["http://a.test"], ["x" * 300], [str(i) + ".test" for i in range(60)]):
            with self.subTest(malo=malo), self.assertRaises(EntradaInvalida):
                almacen.guardar_hosts_globales(malo)


if __name__ == "__main__":
    unittest.main()
