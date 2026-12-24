import tempfile
import unittest
import unittest.mock
from pathlib import Path

from omega import catalog, data
from omega.curls import almacen, cliente, importar
from omega.errores import EntradaInvalida


class PlantillaSonarqube(unittest.TestCase):
    def setUp(self):
        self.temporal = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temporal.name) / "datos"
        data.initialize()
        prod = catalog.add("product", "Pagos", catalog.add("institution", "Banco")["id"])
        self.comp = catalog.add("component", "Transferencias", prod["id"])["id"]
        self.repo = catalog.add("repository", "api", self.comp)["id"]
        almacen._ULTIMA.clear()

    def tearDown(self):
        data.ROOT = self.original
        self.temporal.cleanup()

    def test_sin_host_global_pide_confirmacion(self):
        with self.assertRaises(EntradaInvalida):
            importar.importar("sonarqube", self.comp, "sonar.banco.test")
        self.assertEqual(almacen.listar(self.comp), [])

    def test_carga_un_item_por_llamada_y_no_duplica(self):
        r = importar.importar("sonarqube", self.comp, "sonar.banco.test", agregar_host=True)
        self.assertEqual((r["creadas"], r["salteadas"]), (18, 0))
        self.assertEqual(importar.importar("sonarqube", self.comp, "sonar.banco.test")["creadas"], 0)
        for p in almacen.listar(self.comp):
            self.assertEqual(p["prueba"]["hosts_permitidos"], ["sonar.banco.test"])
            self.assertEqual(p["secretos_requeridos"], ["sonar-token"])

    def test_el_catalogo_lista_la_plantilla_y_se_carga_solo_lo_elegido(self):
        sonar = next(p for p in importar.catalogo() if p["id"] == "sonarqube")
        self.assertEqual(len(sonar["pruebas"]), 18)
        self.assertEqual({p["pasos"] for p in sonar["pruebas"]}, {1, 2}, "una llamada por prueba; 13, 15 y 17 antes obtienen la clave del perfil")
        elegidas = [sonar["pruebas"][0]["nombre"], sonar["pruebas"][5]["nombre"]]
        r = importar.importar("sonarqube", self.comp, "sonar.banco.test", True, elegidas)
        self.assertEqual(r["creadas"], 2)
        self.assertEqual(sorted(p["prueba"]["nombre"] for p in almacen.listar(self.comp)), sorted(elegidas))
        with self.assertRaises(EntradaInvalida):
            importar.importar("../secretos", self.comp, "sonar.banco.test", True)

    def test_quality_gate_se_evalua_con_las_variables_del_catalogo(self):
        importar.importar("sonarqube", self.comp, "sonar.banco.test", agregar_host=True)
        gate = next(p for p in almacen.listar(self.comp) if "GEN-11" in p["prueba"]["nombre"])
        urls = []

        def pedido(p, *_, sustituir, **__):
            urls.append(sustituir(p["url"]))
            return cliente.Respuesta(200, "OK", [("Content-Type", "application/json")],
                                     b'{"component":{"measures":[{"metric":"alert_status","value":"OK"}]}}', False, p["url"])
        with unittest.mock.patch("omega.curls.variables.SecretosDeBoveda.obtener", return_value="squ_x"):
            r = almacen.ejecutar(self.comp, gate["id"], ejecutar_pedido=pedido, repo=self.repo)
        self.assertEqual(r["estado"], "cumplida", r)
        self.assertIn("component=Pagos.api", urls[0])


class VariablesDelEscaneo(unittest.TestCase):
    def setUp(self):
        self.temporal = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temporal.name) / "datos"
        data.initialize()
        prod = catalog.add("product", "Pagos", catalog.add("institution", "Banco")["id"])
        self.repo = catalog.add("repository", "api", catalog.add("component", "Comp", prod["id"])["id"])["id"]
        almacen._lenguaje_de_entrada.cache_clear()

    def tearDown(self):
        data.ROOT = self.original
        self.temporal.cleanup()

    def test_rama_commit_y_lenguaje_salen_del_ultimo_escaneo(self):
        import io
        import zipfile
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, "w") as z:
            z.writestr("a.py", "x=1")
            z.writestr("b.py", "x=1")
            z.writestr("c.js", "x=1")
        entrada = data.store_input(blob.getvalue())
        with data.connect() as con:
            con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)", (entrada, "repo", "abc123", "main"))
        data.create(entrada, "normal", self.repo, branch="main")
        v = almacen.variables_catalogo(self.repo)
        self.assertEqual((v["commit"], v["lenguaje"], v["lenguaje_sonar"], v["producto"], v["repo"]),
                         ("abc123", "python", "py", "Pagos", "api"))
        self.assertEqual(v["rama"], "main")

    @staticmethod
    def _zip(nombre):
        import io
        import zipfile
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, "w") as z:
            z.writestr(nombre, "texto")
        return blob.getvalue()

    def test_variables_del_sistema_muestran_el_escaneo_efectivo_y_nunca_un_vacio(self):
        entrada = data.store_input(self._zip("LEEME.txt"))
        with data.connect() as con:
            con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)", (entrada, "repo", "abc123", "main"))
        data.create(entrada, "normal", self.repo, branch="main")
        v = {f["nombre"]: f for f in almacen.variables_sistema(self.repo)}
        self.assertEqual((v["rama"]["valor"], v["rama"]["origen"], v["rama"]["estado"]), ("main", "Último escaneo", "efectivo"))
        self.assertEqual((v["commit"]["valor"], v["commit"]["estado"]), ("abc123", "efectivo"))
        # el ZIP no tiene código: sin lenguaje, la variable queda pendiente y no "efectiva" con ""
        self.assertEqual((v["lenguaje"]["valor"], v["lenguaje"]["estado"]), (None, "al_evaluar"))
        otra = data.store_input(self._zip("OTRO.txt"))
        with data.connect() as con:
            con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)", (otra, "repo", "", ""))
        data.create(otra, "normal", self.repo)
        v = {f["nombre"]: f for f in almacen.variables_sistema(self.repo)}
        for nombre in ("rama", "commit"):
            self.assertEqual((v[nombre]["valor"], v[nombre]["estado"]), (None, "al_evaluar"), nombre)

    def test_nodos_superiores_muestran_el_ultimo_escaneo_de_sus_repositorios(self):
        entrada = data.store_input(self._zip("LEEME.txt"))
        with data.connect() as con:
            con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)",
                        (entrada, "https://github.com/banco/repo", "abc123", "main"))
        data.create(entrada, "normal", self.repo, branch="main")
        for nodo in almacen._linea(self.repo):
            v = {f["nombre"]: f for f in almacen.variables_sistema(nodo["id"])}
            self.assertEqual((v["rama"]["valor"], v["rama"]["estado"]), ("main", "efectivo"), nodo["kind"])
            self.assertEqual((v["commit"]["valor"], v["commit"]["estado"]), ("abc123", "efectivo"), nodo["kind"])
            self.assertEqual(v["repo"]["valor"], "api", nodo["kind"])
            repos = almacen.repositorios_para_mostrar(almacen.repositorios_con_escaneo(nodo["id"]))
            self.assertEqual([(r["nombre"], r["rama"], r["commit"], r["url"]) for r in repos],
                             [("api", "main", "abc123", "https://github.com/banco/repo")], nodo["kind"])

    def test_un_repositorio_escaneado_entre_varios_no_se_presenta_como_efectivo(self):
        comp = almacen._linea(self.repo)[1]["id"]
        catalog.add("repository", "hermano", comp)  # sin escaneo
        entrada = data.store_input(self._zip("LEEME.txt"))
        with data.connect() as con:
            con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)", (entrada, "https://github.com/banco/repo", "abc123", "main"))
        data.create(entrada, "normal", self.repo, branch="main")
        v = {f["nombre"]: f for f in almacen.variables_sistema(comp)}
        for nombre in ("rama", "commit"):
            self.assertEqual((v[nombre]["valor"], v[nombre]["estado"]), (None, "por_repositorio"), nombre)
            self.assertIn("1 de 2", v[nombre]["origen"])
        # el repositorio escaneado sigue mostrando su valor
        r = {f["nombre"]: f for f in almacen.variables_sistema(self.repo)}
        self.assertEqual((r["rama"]["valor"], r["rama"]["estado"]), ("main", "efectivo"))

    def test_el_escaneo_se_resuelve_una_vez_por_request(self):
        from unittest import mock
        comp = almacen._linea(self.repo)[1]["id"]
        for n in ("rep-a", "rep-b", "rep-c"):
            catalog.add("repository", n, comp)
        entrada = data.store_input(self._zip("LEEME.txt"))
        with data.connect() as con:
            con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)", (entrada, "https://github.com/banco/repo", "abc123", "main"))
        data.create(entrada, "normal", self.repo, branch="main")
        almacen._lenguaje_de_entrada.cache_clear()
        with mock.patch("omega.web.source.profile_archive", side_effect=Exception("x")) as perfil, \
                mock.patch.object(almacen, "variables_escaneo", side_effect=AssertionError("consulta por repositorio")):
            repos = almacen.repositorios_con_escaneo(comp)
            almacen.variables_sistema(comp, repos)
            almacen.repositorios_para_mostrar(repos)
        self.assertEqual(perfil.call_count, 1)  # un perfilado por entrada escaneada, no por función ni por repositorio

    def test_sin_escaneo_la_variable_falta_con_un_mensaje_claro(self):
        almacen.guardar_hosts_globales(["api.ejemplo.test"])
        p = almacen.guardar(self.repo, {"version": 1, "nombre": "x", "hosts_permitidos": ["api.ejemplo.test"],
                                        "variables": {"commit": ""}, "catalogo": ["commit"],
                                        "pasos": [{"id": "a", "curl": "curl https://api.ejemplo.test/${commit}",
                                                   "criterio": {"tipo": "estado", "igual": 200}}]}, "ana")
        with self.assertRaises(EntradaInvalida) as e:
            almacen.ejecutar(self.repo, p["id"])
        self.assertIn("sale del escaneo", str(e.exception))


if __name__ == "__main__":
    unittest.main()
