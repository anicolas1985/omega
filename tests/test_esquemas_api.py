"""Esquemas de la API: cobertura por ruta, clasificación de datos y contrato contra un Core real."""
import contextlib
import importlib.util
import io
import json
import re
import unittest
from pathlib import Path

from test_identidad_informes import Client
from validador_esquemas import validar
from omega import api, esquemas_api, openapi

RAIZ = Path(__file__).resolve().parents[1]

# Salidas clasificadas «credencial» que se aceptan porque el secreto se muestra una sola vez al usuario
# que lo pidió. Clave: (método, camino, código). El valor es el motivo.
CREDENCIAL_EN_SALIDA: dict[tuple[str, str, str], str] = {
    ("POST", "/api/session/mfa/setup", "200"):
        "El secreto TOTP se muestra al enrolar, para cargarlo en la app de autenticación del propio usuario.",
    ("POST", "/api/session/mfa/enable", "200"):
        "Los códigos de recuperación se entregan una sola vez, al confirmar el segundo factor.",
    ("POST", "/api/v3/pipeline-token", "200"):
        "El token de CI se muestra una sola vez, al emitirlo; en la base queda solo su huella.",
}

# Rutas con esquema que el escenario sembrado no puede recorrer con éxito, con el motivo.
NO_ALCANZABLES: dict[tuple[str, str], str] = {
    ("POST", "/api/boveda"): "Necesita age y una identidad montada; lo cubre tests/test_boveda.py.",
    ("POST", "/api/boveda/{alias}/{valor}"): "Necesita age y una identidad montada; lo cubre tests/test_boveda.py.",
}

# Códigos que toda ruta puede devolver con el esquema genérico de error.
CODIGOS_DE_ERROR = {"400", "401", "403", "404", "500"}

# Nombres de propiedad que suelen llevar secretos: ningún valor de texto bajo ellos puede viajar en una respuesta
# salvo en las rutas de CREDENCIAL_EN_SALIDA.
SECRETO = re.compile(r"(^|[_-])(password|passwd|secret|hash|token|totp|recovery|otpauth|api_key|salt|cookie)([_-]|$)", re.I)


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
    abierto = tipo == "object" and esquema.get("additionalProperties") is True and "properties" not in esquema
    if tipo in ("object", "array") and not abierto:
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

    def test_no_quedan_rutas_pendientes(self):
        self.assertEqual(esquemas_api.PENDIENTES, ())

    def test_las_exentas_son_solo_las_que_no_tienen_cuerpo_json(self):
        self.assertEqual(sorted(esquemas_api.EXENTAS), [
            ("GET", "/api/evaluations/{evaluacion}/curls/{prueba}/captura.svg"), ("GET", "/api/oidc/callback"), ("GET", "/api/oidc/login"), ("GET", "/internal/input/{evaluacion}")])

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

    def test_la_clase_de_los_campos_sensibles_conocidos_esta_fijada(self):
        esquemas = esquemas_api.ESQUEMAS
        entrada = lambda clave: esquemas[clave]["entrada"]["cuerpo"]["properties"]
        self.assertEqual(entrada(("POST", "/api/session"))["password"][esquemas_api.CLAVE], "credencial")
        self.assertEqual(entrada(("POST", "/api/session"))["code"][esquemas_api.CLAVE], "credencial")
        self.assertEqual(entrada(("POST", "/api/session"))["username"][esquemas_api.CLAVE], "personal")
        evento = esquemas[("GET", "/api/audit")]["salida"]["200"]["properties"]["events"]["items"]["properties"]
        for campo in ("actor", "resource", "detail"):
            self.assertEqual(evento[campo][esquemas_api.CLAVE], "personal", campo)
        callback = esquemas_api.CONSULTA_EXENTAS[("GET", "/api/oidc/callback")]
        self.assertEqual(callback["code"], "credencial")
        self.assertEqual(callback["state"], "credencial")

    def test_los_parametros_de_consulta_de_rutas_exentas_estan_clasificados(self):
        spec = openapi.especificacion()
        for (metodo, camino) in esquemas_api.EXENTAS:
            operacion = spec["paths"][camino][metodo.lower()]
            for parametro in operacion.get("parameters", []):
                if parametro["in"] == "query":
                    self.assertIn(parametro["schema"].get(esquemas_api.CLAVE), esquemas_api.DATOS, (camino, parametro["name"]))

    def test_el_error_generico_no_admite_campos_extra(self):
        self.assertIs(esquemas_api.ERROR["additionalProperties"], False)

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


def cargar_inferidor():
    spec = importlib.util.spec_from_file_location("inferir_esquemas", RAIZ / "ops/omega/inferir_esquemas.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def claves_secretas(valor, ruta=""):
    """(camino, clave) de las propiedades con nombre de secreto y un valor de texto no vacío."""
    if isinstance(valor, dict):
        for clave, sub in valor.items():
            if SECRETO.search(clave) and (isinstance(sub, str) and sub or isinstance(sub, list) and any(sub)):
                yield f"{ruta}.{clave}"
            yield from claves_secretas(sub, f"{ruta}.{clave}")
    elif isinstance(valor, list):
        for sub in valor:
            yield from claves_secretas(sub, ruta + "[]")


class ContratoConCore(unittest.TestCase):
    """Recorre las rutas de un Core con datos sembrados y valida lo real contra los esquemas declarados."""

    @classmethod
    def setUpClass(cls):
        cls.inferidor = cargar_inferidor()
        cls.observaciones = []
        with contextlib.redirect_stdout(io.StringIO()):  # El Core imprime su log y sus eventos.
            cls.core = cls.inferidor.CoreSembrado().__enter__()
            cls.inferidor.recorrer(cls.core.base, lambda *datos: cls.observaciones.append(datos))

    @classmethod
    def tearDownClass(cls):
        with contextlib.redirect_stdout(io.StringIO()):
            cls.core.__exit__(None, None, None)

    def test_toda_respuesta_json_cumple_el_esquema_de_su_ruta(self):
        for metodo, plantilla, _entrada, resp in self.observaciones:
            esquemas = esquemas_api.ESQUEMAS.get((metodo, plantilla))
            if esquemas is None or "json" not in resp.tipo:
                continue
            codigo = str(resp.codigo)
            if codigo in esquemas["salida"]:
                esquema = esquemas["salida"][codigo]
            else:
                self.assertIn(codigo, CODIGOS_DE_ERROR, f"{metodo} {plantilla} respondió {codigo} sin declararlo")
                esquema = esquemas_api.ERROR
            self.assertEqual(validar(resp.json, esquema), [], (metodo, plantilla, codigo, resp.contenido[:300]))

    def test_toda_entrada_aceptada_cumple_el_esquema_de_su_cuerpo(self):
        for metodo, plantilla, entrada, resp in self.observaciones:
            esquemas = esquemas_api.ESQUEMAS.get((metodo, plantilla))
            if esquemas is None or resp.codigo >= 400 or not entrada["cuerpo"]:
                continue  # Sin cuerpo, o con «{}» en las rutas que no leen nada del cuerpo.
            cuerpo = esquemas["entrada"]["cuerpo"]
            self.assertIsNotNone(cuerpo, f"{metodo} {plantilla} acepta un cuerpo JSON sin esquema")
            self.assertEqual(validar(entrada["cuerpo"], cuerpo), [], (metodo, plantilla))

    def test_los_parametros_de_consulta_usados_estan_declarados(self):
        for metodo, plantilla, entrada, _resp in self.observaciones:
            esquemas = esquemas_api.ESQUEMAS.get((metodo, plantilla))
            if esquemas is not None:
                self.assertLessEqual(set(entrada["consulta"]), set(esquemas["entrada"]["consulta"]), (metodo, plantilla))

    def test_cada_ruta_con_esquema_se_recorre_con_exito(self):
        con_exito = {(m, p) for m, p, _e, r in self.observaciones if r.codigo < 400}
        for clave, esquema in esquemas_api.ESQUEMAS.items():
            if clave in NO_ALCANZABLES or not any(c.startswith("2") for c in esquema["salida"]):
                continue
            self.assertIn(clave, con_exito, f"El escenario sembrado no recorre {clave}")

    def test_cada_codigo_exitoso_declarado_se_observa(self):
        vistos = {(m, p, str(r.codigo)) for m, p, _e, r in self.observaciones}
        for clave, esquema in esquemas_api.ESQUEMAS.items():
            if clave in NO_ALCANZABLES:
                continue
            for codigo in esquema["salida"]:
                if codigo.startswith("2"):
                    self.assertIn((*clave, codigo), vistos, f"{clave} nunca respondió {codigo} en el escenario")

    def test_ninguna_respuesta_real_trae_un_secreto_fuera_de_lo_justificado(self):
        for metodo, plantilla, _entrada, resp in self.observaciones:
            if "json" not in resp.tipo:
                continue
            if (metodo, plantilla, str(resp.codigo)) in CREDENCIAL_EN_SALIDA:
                continue
            self.assertEqual(list(claves_secretas(resp.json)), [], (metodo, plantilla, resp.codigo))

    def test_la_especificacion_sigue_exigiendo_ajustes(self):
        estado, _ = Client(self.core.base).call("GET", "/api/openapi.json")
        self.assertEqual(estado, 401)

    def test_una_salida_que_no_cumple_se_detecta(self):
        esquema = esquemas_api.ESQUEMAS[("GET", "/salud")]["salida"]["200"]
        self.assertTrue(validar({"status": "ok"}, esquema))
        self.assertTrue(validar({"status": 1, "component": "x", "release": "y"}, esquema))


if __name__ == "__main__":
    unittest.main()
