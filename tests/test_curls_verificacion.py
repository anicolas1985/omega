"""Pruebas curl por fila: verificación precargada, parámetros por prueba, variables del sistema y migración de variables manuales."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from omega import catalog, data, migraciones
from omega.curls import almacen, criterios, importar, migracion, variables
from omega.errores import EntradaInvalida


def prueba(curl="curl https://api.ejemplo.test/x", **extra):
    return {"version": 1, "nombre": "Prueba", "hosts_permitidos": ["api.ejemplo.test"],
            "pasos": [{"id": "uno", "curl": curl, "criterio": {"tipo": "estado", "igual": 200}}], **extra}


class Base(unittest.TestCase):
    def setUp(self):
        self.temporal = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temporal.name) / "datos"
        data.initialize()
        inst = catalog.add("institution", "Banco")
        self.prod = catalog.add("product", "Pagos", inst["id"])["id"]
        self.comp = catalog.add("component", "Comp", self.prod)["id"]
        self.repo = catalog.add("repository", "api", self.comp)["id"]
        almacen.guardar_hosts_globales(["api.ejemplo.test"])
        almacen._lenguaje_de_entrada.cache_clear()

    def tearDown(self):
        data.ROOT = self.original
        self.temporal.cleanup()


class ParametrosPorPrueba(Base):
    def test_valores_por_defecto_y_validacion(self):
        creada = almacen.guardar(self.repo, prueba(), "ana")["prueba"]
        self.assertNotIn("bloqueante", creada)  # ausente = no bloqueante, severidad media, el error no cuenta
        ok = almacen.guardar(self.repo, prueba(severidad="critica", bloqueante=True, error_cuenta_incumplimiento=True), "ana")
        self.assertTrue(ok["prueba"]["bloqueante"] and ok["prueba"]["error_cuenta_incumplimiento"])
        for malo in ({"bloqueante": "si"}, {"error_cuenta_incumplimiento": 1}, {"severidad": "grave"}):
            with self.assertRaises(EntradaInvalida, msg=malo):
                almacen.guardar(self.repo, prueba(**malo), "ana")

    def test_la_revision_nueva_conserva_los_parametros(self):
        a = almacen.guardar(self.repo, prueba(bloqueante=True), "ana")
        b = almacen.guardar(self.repo, prueba(bloqueante=True, severidad="alta"), "ana", id_=a["id"])
        self.assertEqual((b["revision"], b["prueba"]["bloqueante"], b["prueba"]["severidad"]), (2, True, "alta"))


class VerificacionDeLasPlantillas(Base):
    def test_las_18_pruebas_traen_verificacion_y_parametros_validos(self):
        sonar = next(p for p in importar.catalogo() if p["id"] == "sonarqube")
        self.assertEqual(len(sonar["pruebas"]), 18)
        for t in sonar["pruebas"]:
            p = t["prueba"]
            self.assertIn(p["severidad"], ("critica", "alta", "media", "baja"), p["nombre"])
            self.assertIs(p["bloqueante"], False)
            self.assertIs(p["error_cuenta_incumplimiento"], False)
            self.assertNotIn("catalogo", p, "las variables del sistema no se declaran")
            ultimo = p["pasos"][-1]
            self.assertTrue(ultimo.get("criterio"), p["nombre"])
            self.assertEqual(criterios.validar(ultimo["criterio"]), [], p["nombre"])
            hojas = ultimo["criterio"]["de"]
            self.assertEqual(hojas[0], {"tipo": "estado", "igual": 200}, "código HTTP esperado en todas")
            self.assertGreaterEqual(len(hojas), 2, "además del código, una condición sobre el contenido")

    def test_importar_crea_18_pruebas_independientes_que_se_pueden_editar_una_por_una(self):
        r = importar.importar("sonarqube", self.comp, "sonar.banco.test", agregar_host=True)
        self.assertEqual(r["creadas"], 18)
        todas = almacen.listar(self.comp)
        self.assertEqual(len({p["id"] for p in todas}), 18)
        una = todas[0]
        cambio = json.loads(json.dumps(una["prueba"]))
        cambio["pasos"][0]["criterio"]["de"].append({"tipo": "tiempo_maximo", "ms": 2000})
        cambio["bloqueante"] = True
        nueva = almacen.guardar(self.comp, cambio, "ana", id_=una["id"])
        self.assertEqual(nueva["revision"], 2)
        otras = [p for p in almacen.listar(self.comp) if p["id"] != una["id"]]
        self.assertTrue(all(p["revision"] == 1 and not p["prueba"].get("bloqueante") for p in otras))

    def test_perfil_se_obtiene_en_un_paso_previo_y_no_es_una_variable_manual(self):
        sonar = next(p for p in importar.catalogo() if p["id"] == "sonarqube")
        con_perfil = [t["prueba"] for t in sonar["pruebas"] if "${perfil}" in json.dumps(t["prueba"])]
        self.assertEqual(len(con_perfil), 3)
        for p in con_perfil:
            self.assertEqual(p["pasos"][0]["extraer"][0]["como"], "perfil")
            self.assertNotIn("variables", p)


class VariablesDelSistema(Base):
    def _escaneo(self, fuente="https://usuario:clave@git.banco.test:8443/grupo/api.git"):
        import io
        import zipfile
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, "w") as z:
            z.writestr("a.py", "x=1")
        entrada = data.store_input(blob.getvalue())
        with data.connect() as con:
            con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)", (entrada, fuente, "abc123", "master"))
        return data.create(entrada, "normal", self.repo, branch="master")

    def test_url_ruta_evaluacion_y_fecha_salen_del_escaneo_sin_credenciales(self):
        eid = self._escaneo()
        v = almacen.variables_catalogo(self.repo)
        self.assertEqual(v["url"], "https://git.banco.test:8443/grupo/api")
        self.assertEqual(v["ruta"], "grupo/api")
        self.assertEqual((v["rama"], v["commit"], v["evaluacion"]), ("master", "abc123", eid))
        self.assertRegex(v["fecha"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertNotIn("clave", json.dumps(v))
        # el de una evaluación concreta se pide por su id
        self.assertEqual(almacen.variables_catalogo(self.repo, eid)["evaluacion"], eid)

    def test_el_editor_ve_nombre_y_valor_de_ejemplo_del_ultimo_escaneo(self):
        self._escaneo()
        filas = {f["nombre"]: f for f in almacen.variables_sistema(self.repo)}
        for nombre in variables.DEL_SISTEMA:
            self.assertIn(nombre, filas)
        self.assertEqual((filas["ruta"]["valor"], filas["ruta"]["estado"]), ("grupo/api", "efectivo"))
        self.assertEqual(filas["repo"]["valor"], "api")

    def test_una_fuente_que_no_es_url_deja_url_y_ruta_sin_valor(self):
        self._escaneo(fuente="repo-local")
        v = almacen.variables_catalogo(self.repo)
        self.assertNotIn("url", v)
        self.assertNotIn("ruta", v)

    def test_ip_host_y_puerto_literales_en_el_curl_y_la_rama_del_escaneo(self):
        self._escaneo()
        p = almacen.guardar(self.repo, prueba("curl https://api.ejemplo.test:443/${repo}/${rama}?ip=10.0.0.5"), "ana")
        vistas = []

        def red(pedido, *_, sustituir, **__):
            vistas.append(sustituir(pedido["url"]))
            from omega.curls import cliente
            return cliente.Respuesta(200, "OK", [], b"", False, pedido["url"])
        almacen.ejecutar(self.repo, p["id"], ejecutar_pedido=red, repo=self.repo)
        self.assertEqual(vistas, ["https://api.ejemplo.test:443/api/master?ip=10.0.0.5"])

    def test_una_variable_fija_con_nombre_de_sistema_de_una_prueba_anterior_conserva_su_valor(self):
        p = almacen.guardar(self.repo, prueba("curl https://api.ejemplo.test/${ruta}", variables={"ruta": "salud"}), "ana")
        vistas = []

        def red(pedido, *_, sustituir, **__):
            vistas.append(sustituir(pedido["url"]))
            from omega.curls import cliente
            return cliente.Respuesta(200, "OK", [], b"", False, pedido["url"])
        almacen.ejecutar(self.repo, p["id"], ejecutar_pedido=red)
        self.assertEqual(vistas, ["https://api.ejemplo.test/salud"])


class MigracionDeVariablesManuales(unittest.TestCase):
    """Base de la versión anterior: tabla curl_variables con valores y pruebas que las usan."""

    def setUp(self):
        self.con = sqlite3.connect(":memory:")
        self.con.row_factory = sqlite3.Row
        self.con.executescript("""
        CREATE TABLE catalog_nodes(id TEXT PRIMARY KEY, kind TEXT, name TEXT, parent_id TEXT);
        CREATE TABLE storage_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE curl_pruebas(id TEXT NOT NULL, revision INTEGER NOT NULL, objeto TEXT NOT NULL, prueba TEXT NOT NULL,
          creada TEXT NOT NULL, creada_por TEXT NOT NULL, borrada INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(id, revision));
        CREATE TABLE curl_variables(objeto TEXT NOT NULL, nombre TEXT NOT NULL, valor TEXT NOT NULL, PRIMARY KEY(objeto, nombre));
        INSERT INTO catalog_nodes VALUES('inst','institution','Banco',NULL),('prod','product','Pagos','inst'),
          ('comp','component','Comp','prod'),('repoA','repository','a','comp'),('repoB','repository','b','comp');
        """)

    def _prueba(self, id_, objeto, curl, **extra):
        p = {"version": 1, "nombre": "P " + id_, "hosts_permitidos": ["h.test"], "variables": {"ip": ""}, "catalogo": ["ip"],
             "pasos": [{"id": "uno", "curl": curl, "criterio": {"tipo": "cuerpo", "contiene": "${ip}"}}], **extra}
        self.con.execute("INSERT INTO curl_pruebas VALUES(?,?,?,?,?,?,0)", (id_, 1, objeto, json.dumps(p), "t", "ana"))

    def _actual(self, id_):
        f = self.con.execute("SELECT * FROM curl_pruebas WHERE id=? ORDER BY revision DESC LIMIT 1", (id_,)).fetchone()
        return f["revision"], json.loads(f["prueba"])

    def test_el_valor_del_nodo_mas_cercano_pasa_a_la_prueba_como_literal(self):
        self.con.executemany("INSERT INTO curl_variables VALUES(?,?,?)",
                             [("inst", "ip", "10.0.0.1"), ("comp", "ip", "10.0.0.9"), ("comp", "puerto", "8443")])
        self._prueba("cu-1", "prod", "curl https://${ip}:8443/x", hosts_permitidos=["10.0.0.1"])  # prod hereda de inst
        self._prueba("cu-2", "repoA", "curl https://${ip}/x", hosts_permitidos=["10.0.0.9"])  # comp está en su línea
        migracion.migrar_variables_manuales(self.con)
        rev, p = self._actual("cu-1")
        self.assertEqual((rev, p["pasos"][0]["curl"], p["pasos"][0]["criterio"]["contiene"]),
                         (2, "curl https://10.0.0.1:8443/x", "10.0.0.1"))
        self.assertNotIn("variables", p)
        self.assertNotIn("catalogo", p)
        self.assertEqual(self._actual("cu-2")[1]["pasos"][0]["curl"], "curl https://10.0.0.9/x")
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM curl_pruebas WHERE id='cu-1'").fetchone()[0], 2, "la revisión anterior queda")
        self.assertIsNone(self.con.execute("SELECT 1 FROM sqlite_master WHERE name='curl_variables'").fetchone())
        avisos = json.loads(self.con.execute("SELECT value FROM storage_settings").fetchone()[0])
        self.assertEqual([a["tipo"] for a in avisos], ["sin_uso"], "el puerto no lo usaba ninguna prueba")
        self.assertIn("Comp · puerto = 8443", avisos[0]["texto"])

    def test_valor_solo_en_nodos_de_abajo_deja_la_prueba_como_esta_y_avisa(self):
        self.con.executemany("INSERT INTO curl_variables VALUES(?,?,?)", [("repoA", "ip", "10.1.1.1"), ("repoB", "ip", "10.2.2.2")])
        self._prueba("cu-3", "comp", "curl https://${ip}/x")
        migracion.migrar_variables_manuales(self.con)
        self.assertEqual(self._actual("cu-3")[0], 1)
        (aviso,) = json.loads(self.con.execute("SELECT value FROM storage_settings").fetchone()[0])
        self.assertEqual((aviso["tipo"], aviso["prueba"], aviso["variable"]), ("prueba", "cu-3", "ip"))
        for texto in ("a = 10.1.1.1", "b = 10.2.2.2", "${ip}"):
            self.assertIn(texto, aviso["texto"])

    def test_un_valor_con_caracteres_que_romperian_el_curl_no_se_escribe_solo(self):
        self.con.execute("INSERT INTO curl_variables VALUES('comp','ip',?)", ("10.0.0.1' ; rm x",))
        self._prueba("cu-4", "comp", "curl https://h.test/${ip}")
        migracion.migrar_variables_manuales(self.con)
        self.assertEqual(self._actual("cu-4")[0], 1)
        (aviso,) = json.loads(self.con.execute("SELECT value FROM storage_settings").fetchone()[0])
        self.assertIn("rm x", aviso["texto"])
        self.assertIn("P cu-4", aviso["texto"])

    def test_un_secreto_no_se_migra_ni_se_muestra_y_el_aviso_nombra_la_prueba(self):
        self.con.executemany("INSERT INTO curl_variables VALUES(?,?,?)", [
            ("comp", "token", "abcDEF123456"), ("repoA", "ip", "Zq8x1Lm9Pw3Rt5Yu7Io2Ab4Cd6")])
        self._prueba("cu-6", "comp", "curl -H 'X: ${token}' https://h.test/x", variables={"token": ""}, catalogo=["token"])
        self._prueba("cu-7", "repoA", "curl https://h.test/${ip}")
        self.con.execute("INSERT INTO curl_variables VALUES('inst','clave_api','sinuso-secreto-9')")
        migracion.migrar_variables_manuales(self.con)
        self.assertEqual((self._actual("cu-6")[0], self._actual("cu-7")[0]), (1, 1), "no se escribe ningún secreto en pruebas")
        guardado = self.con.execute("SELECT value FROM storage_settings").fetchone()[0]
        for valor in ("abcDEF123456", "Zq8x1Lm9Pw3Rt5Yu7Io2Ab4Cd6", "sinuso-secreto-9"):
            self.assertNotIn(valor, guardado)
        textos = [a["texto"] for a in json.loads(guardado)]
        self.assertTrue(any("P cu-6" in t and "secreto" in t for t in textos))
        self.assertTrue(any("P cu-7" in t for t in textos))

    def test_variable_de_nodo_con_nombre_ahora_reservado_se_escribe_literal(self):
        self.con.execute("INSERT INTO curl_variables VALUES('comp','url','10.5.5.5')")
        self._prueba("cu-8", "comp", "curl https://${url}/x", variables={"url": ""}, catalogo=["url"],
                     hosts_permitidos=["10.5.5.5"])
        migracion.migrar_variables_manuales(self.con)
        self.assertEqual(self._actual("cu-8")[1]["pasos"][0]["curl"], "curl https://10.5.5.5/x")

    def test_host_nuevo_fuera_de_hosts_permitidos_se_avisa(self):
        self.con.execute("INSERT INTO curl_variables VALUES('comp','ip','10.7.7.7')")
        self._prueba("cu-9", "comp", "curl https://${ip}/x")
        migracion.migrar_variables_manuales(self.con)
        (aviso,) = json.loads(self.con.execute("SELECT value FROM storage_settings").fetchone()[0])
        self.assertEqual(aviso["tipo"], "host")
        self.assertIn("10.7.7.7", aviso["texto"])
        self.assertIn("P cu-9", aviso["texto"])

    def test_variables_del_sistema_no_se_tocan_y_sin_tabla_no_hace_nada(self):
        self.con.execute("INSERT INTO curl_variables VALUES('comp','repo','x')")
        self._prueba("cu-5", "comp", "curl https://h.test/${repo}", variables={"repo": ""}, catalogo=["repo"])
        migracion.migrar_variables_manuales(self.con)
        self.assertEqual(self._actual("cu-5")[0], 1)
        migracion.migrar_variables_manuales(self.con)  # idempotente

    def test_se_aplica_en_la_migracion_y_la_base_nueva_ya_no_tiene_la_tabla(self):
        self.assertIn("curl_variables", {r[0] for r in self.con.execute("SELECT name FROM sqlite_master")})
        migraciones._10_curls_verificacion(self.con)
        self.assertNotIn("curl_variables", {r[0] for r in self.con.execute("SELECT name FROM sqlite_master")})
        self.assertNotIn("curl_variables", migraciones.TABLAS)


class AvisosVigentes(Base):
    def test_el_aviso_de_una_prueba_desaparece_cuando_se_corrige(self):
        p = almacen.guardar(self.repo, prueba("curl https://api.ejemplo.test/x"), "ana")
        texto = "La prueba usa ${ip}"
        with data.connect() as con:
            con.execute("INSERT INTO storage_settings VALUES(?,?)", (migracion.CLAVE_AVISOS, json.dumps([
                {"tipo": "prueba", "prueba": p["id"], "variable": "ip", "texto": texto},
                {"tipo": "sin_uso", "variable": "x", "texto": "sin uso"}])))
        self.assertEqual(migracion.avisos_vigentes(), ["sin uso"], "la prueba ya no usa ${ip}")
        con_ip = json.loads(json.dumps(p["prueba"]))
        con_ip["pasos"][0]["criterio"] = {"tipo": "cuerpo", "contiene": "${ip}"}
        with data.connect() as con:  # una revisión que todavía la usa, escrita como la dejó la migración
            con.execute("INSERT INTO curl_pruebas VALUES(?,?,?,?,?,?,0)",
                        (p["id"], 2, self.repo, json.dumps(con_ip), "t", "ana"))
        self.assertEqual(migracion.avisos_vigentes(), [texto, "sin uso"])


if __name__ == "__main__":
    unittest.main()
