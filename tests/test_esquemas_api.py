"""Esquemas de la API: cobertura por ruta, clasificación de datos y contrato contra un Core real."""
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from auth_apoyo import aceptar_clave_inicial
from test_identidad_informes import ADMIN_PASSWORD, Client
from validador_esquemas import validar
from omega import api, auth, data, esquemas_api, informes_guardados, openapi

# Salidas clasificadas «credencial» que se aceptan porque el secreto se muestra una sola vez al usuario
# que lo pidió. Clave: (método, camino, código). El valor es el motivo.
CREDENCIAL_EN_SALIDA: dict[tuple[str, str, str], str] = {}


def rutas_de_la_api():
    for r in api.RUTAS:
        camino, _ = openapi.plantilla(r.patron)
        if openapi.es_de_la_api(camino):
            yield (r.metodo, camino)


def hojas_sin_clasificar(esquema, ruta="$"):
    """Caminos de las propiedades hoja que no declaran una clase de datos válida."""
    if not isinstance(esquema, dict):
        return []
    faltan = []
    tipo = esquema.get("type")
    clase = esquema.get(esquemas_api.CLAVE)
    if tipo in ("object", "array") and not (tipo == "object" and esquema.get("additionalProperties") is True):
        if clase is not None and clase not in esquemas_api.DATOS:
            faltan.append(ruta)
        for nombre, sub in esquema.get("properties", {}).items():
            faltan += hojas_sin_clasificar(sub, f"{ruta}.{nombre}")
        if isinstance(esquema.get("additionalProperties"), dict):
            faltan += hojas_sin_clasificar(esquema["additionalProperties"], ruta + ".*")
        if "items" in esquema:
            faltan += hojas_sin_clasificar(esquema["items"], ruta + "[]")
    elif clase not in esquemas_api.DATOS:
        faltan.append(ruta)
    return faltan


def esquemas_declarados():
    for clave, esquema in esquemas_api.ESQUEMAS.items():
        if esquema["entrada"]["cuerpo"] is not None:
            yield clave, "entrada", esquema["entrada"]["cuerpo"]
        for codigo, salida in esquema["salida"].items():
            yield clave, "salida " + codigo, salida


class Cobertura(unittest.TestCase):
    def test_toda_ruta_tiene_esquema_exencion_o_figura_pendiente(self):
        for clave in rutas_de_la_api():
            estados = [clave in esquemas_api.ESQUEMAS, clave in esquemas_api.EXENTAS,
                       clave in esquemas_api.PENDIENTES]
            self.assertEqual(sum(estados), 1, f"{clave} debe estar en exactamente una lista: {estados}")

    def test_no_hay_esquemas_de_rutas_inexistentes(self):
        existentes = set(rutas_de_la_api())
        for lista in (esquemas_api.ESQUEMAS, esquemas_api.EXENTAS, esquemas_api.PENDIENTES):
            self.assertLessEqual(set(lista), existentes)

    def test_las_exenciones_se_justifican(self):
        for clave, motivo in esquemas_api.EXENTAS.items():
            self.assertGreater(len(motivo.strip()), 15, clave)

    def test_las_credenciales_en_la_salida_estan_justificadas(self):
        def clases(esquema):
            yield esquema.get(esquemas_api.CLAVE)
            for sub in esquema.get("properties", {}).values():
                yield from clases(sub)
            if "items" in esquema:
                yield from clases(esquema["items"])
        for (metodo, camino), parte, esquema in esquemas_declarados():
            if parte.startswith("salida") and "credencial" in set(clases(esquema)):
                self.assertIn((metodo, camino, parte.split()[1]), CREDENCIAL_EN_SALIDA)


class Clasificacion(unittest.TestCase):
    def test_toda_propiedad_declarada_lleva_su_clase(self):
        for clave, parte, esquema in esquemas_declarados():
            self.assertEqual(hojas_sin_clasificar(esquema), [], (clave, parte))

    def test_el_detector_encuentra_una_propiedad_sin_clasificar(self):
        malo = {"type": "object", "properties": {"a": {"type": "string"}, "b": esquemas_api.cadena("operativo")}}
        self.assertEqual(hojas_sin_clasificar(malo), ["$.a"])
        self.assertEqual(hojas_sin_clasificar({"type": "string", esquemas_api.CLAVE: "inventada"}), ["$"])

    def test_los_helpers_rechazan_una_clase_fuera_del_vocabulario(self):
        with self.assertRaises(ValueError):
            esquemas_api.cadena("secreto")

    def test_la_especificacion_publica_los_esquemas_con_ref(self):
        spec = openapi.especificacion()
        esquemas = spec["components"]["schemas"]
        operacion = spec["paths"]["/api/session"]["post"]
        ref = operacion["requestBody"]["content"]["application/json"]["schema"]["$ref"]
        self.assertEqual(esquemas[ref.rsplit("/", 1)[1]]["properties"]["password"][esquemas_api.CLAVE], "credencial")
        ok = operacion["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
        self.assertIn(ok.rsplit("/", 1)[1], esquemas)
        self.assertNotIn("2XX", operacion["responses"])
        self.assertEqual(spec["paths"]["/api/openapi.json"]["get"]["x-omega-acceso"], "ajustes")

    def test_toda_ref_de_la_especificacion_existe(self):
        texto = json.dumps(openapi.especificacion())
        esquemas = openapi.especificacion()["components"]["schemas"]
        import re
        for nombre in re.findall(r'"#/components/schemas/([^"]+)"', texto):
            self.assertIn(nombre, esquemas)


class ContratoConCore(unittest.TestCase):
    """Levanta un Core con datos propios y valida respuestas reales contra los esquemas."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = root / "datos"
        secreto = root / "admin-password"
        secreto.write_text(ADMIN_PASSWORD + "\n")
        auth.BOOTSTRAP_FILE = secreto
        auth.ITERATIONS = 2_000
        data.initialize()
        auth.initialize()
        aceptar_clave_inicial()
        informes_guardados.initialize()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()

    def comprobar(self, metodo, camino, codigo, cuerpo):
        esquema = esquemas_api.ESQUEMAS[(metodo, camino)]["salida"][str(codigo)]
        self.assertEqual(validar(cuerpo, esquema), [], (metodo, camino, codigo, cuerpo))

    def test_salud(self):
        estado, cuerpo = Client(self.base).call("GET", "/salud")
        self.assertEqual(estado, 200)
        self.comprobar("GET", "/salud", 200, cuerpo)

    def test_sesion_ingreso_consulta_y_cierre(self):
        cliente = Client(self.base)
        pedido = esquemas_api.ESQUEMAS[("POST", "/api/session")]["entrada"]["cuerpo"]
        entrada = {"username": "admin", "password": ADMIN_PASSWORD}
        self.assertEqual(validar(entrada, pedido), [])
        estado, cuerpo = cliente.call("POST", "/api/session", entrada)
        self.assertEqual(estado, 200, cuerpo)
        self.comprobar("POST", "/api/session", 200, cuerpo)
        estado, cuerpo = cliente.call("GET", "/api/session")
        self.assertEqual(estado, 200)
        self.comprobar("GET", "/api/session", 200, cuerpo)
        estado, spec = cliente.call("GET", "/api/openapi.json")
        self.assertEqual(estado, 200)
        self.comprobar("GET", "/api/openapi.json", 200, spec)
        estado, cuerpo = cliente.call("POST", "/api/session/logout", {})
        self.assertEqual(estado, 200)
        self.comprobar("POST", "/api/session/logout", 200, cuerpo)

    def test_ingreso_fallido_responde_error(self):
        estado, cuerpo = Client(self.base).call("POST", "/api/session", {"username": "admin", "password": "mala"})
        self.assertEqual(estado, 401)
        self.comprobar("POST", "/api/session", 401, cuerpo)

    def test_la_especificacion_sigue_exigiendo_ajustes(self):
        estado, _ = Client(self.base).call("GET", "/api/openapi.json")
        self.assertEqual(estado, 401)

    def test_una_salida_que_no_cumple_se_detecta(self):
        esquema = esquemas_api.ESQUEMAS[("GET", "/salud")]["salida"]["200"]
        self.assertTrue(validar({"status": "ok"}, esquema))
        self.assertTrue(validar({"status": 1, "component": "x", "release": "y"}, esquema))


if __name__ == "__main__":
    unittest.main()
