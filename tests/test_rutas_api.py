"""Tabla de rutas de la API: cobertura, unicidad y foto del control de acceso."""
import json
import re
import unittest

import rutas_muestra
from omega import api, auth


class TablaDeRutas(unittest.TestCase):
    def test_no_hay_rutas_repetidas(self):
        claves = [(r.metodo, r.patron if isinstance(r.patron, str) else r.patron.pattern) for r in api.RUTAS]
        self.assertEqual(len(claves), len(set(claves)))

    def test_cada_acceso_es_conocido(self):
        permisos = set().union(*auth.PERMISSIONS.values())
        for r in api.RUTAS:
            self.assertIn(r.acceso, permisos | {api.PUBLICO, api.INTERNO, api.CI_O_LEER}, r)
            self.assertIn(r.metodo, ("GET", "POST", "PATCH"), r)

    def test_toda_ruta_tiene_muestra_y_cada_muestra_una_sola_ruta(self):
        cubiertas = set()
        for metodo, ruta in rutas_muestra.MUESTRAS:
            candidatas = [r for r in api.RUTAS if r.metodo == metodo and (
                r.patron == ruta if isinstance(r.patron, str) else r.patron.fullmatch(ruta))]
            self.assertLessEqual(len(candidatas), 1, (metodo, ruta, candidatas))
            if candidatas:
                self.assertIs(api.buscar(metodo, ruta)[0], candidatas[0])
                cubiertas.add(id(candidatas[0]))
        sin_muestra = [r for r in api.RUTAS if id(r) not in cubiertas]
        self.assertEqual(sin_muestra, [], "Toda ruta nueva necesita una muestra en tests/rutas_muestra.py")

    def test_las_rutas_internas_son_las_de_los_jobs(self):
        for r in api.RUTAS:
            if r.acceso == api.INTERNO:
                self.assertTrue(r.patron.pattern.startswith("^/internal/"), r)

    def test_sin_compuertas_ocultas_en_el_despacho(self):
        # La protección sale de la tabla, no del orden: ningún handler vuelve a pedir permiso por su cuenta.
        import inspect
        fuente = inspect.getsource(api.Handler)
        for nombre, funcion in inspect.getmembers(api.Handler, inspect.isfunction):
            if any(funcion is r.atender for r in api.RUTAS):
                self.assertNotIn("self.require(", inspect.getsource(funcion), nombre)
                self.assertNotIn("self.authorized(", inspect.getsource(funcion), nombre)
        self.assertEqual(len(re.findall(r"if path ==", fuente)), 0)

    def test_el_core_http_no_escribe_sql(self):
        # Las consultas viven en data o en el módulo de su área; api.py solo atiende y responde.
        import inspect
        fuente = inspect.getsource(api)
        self.assertNotIn("data.connect(", fuente)
        self.assertNotIn(".execute(", fuente)


class FotoDeAcceso(unittest.TestCase):
    def test_el_acceso_de_cada_ruta_coincide_con_la_foto(self):
        # Si un cambio de acceso es deliberado, regenerar con: python3 tests/rutas_muestra.py --escribir
        esperada = json.loads(rutas_muestra.FOTO.read_text())
        obtenida = rutas_muestra.sacar_foto()
        diferencias = {k: (esperada.get(k), obtenida.get(k)) for k in set(esperada) | set(obtenida)
                       if esperada.get(k) != obtenida.get(k)}
        self.assertEqual(diferencias, {})

    def test_la_foto_protege_lo_que_debe(self):
        foto = json.loads(rutas_muestra.FOTO.read_text())
        for clave, valor in foto.items():
            pedido, identidad = clave.split(" | ")
            metodo, ruta = pedido.split(" ", 1)
            encontrada, _ = api.buscar(metodo, ruta)
            if identidad == "sin_csrf" and (encontrada is None or encontrada.acceso != api.INTERNO):
                self.assertEqual(valor, "csrf", clave)
            if encontrada is None or encontrada.acceso == api.PUBLICO:
                continue
            if identidad == "anonimo" and encontrada.acceso != api.INTERNO:
                self.assertEqual(valor, "sesion", clave)
            if encontrada.acceso == api.INTERNO:
                self.assertIn(valor, ("interna", "csrf"), clave)


if __name__ == "__main__":
    unittest.main()
