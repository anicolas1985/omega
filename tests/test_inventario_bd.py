"""El inventario de la base (docs/seguridad/inventario-datos-bd.md) tiene que coincidir con el esquema real."""
import json
import pathlib
import sqlite3
import unittest
from unittest import mock

from omega import esquemas_api, inventario_bd, inventario_bd_registro as registro, openapi


class InventarioDeLaBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.esquema = inventario_bd.esquema_real()

    def test_el_documento_versionado_coincide_con_el_generado(self):
        self.assertEqual(
            inventario_bd.ARCHIVO.read_text(encoding="utf-8"), inventario_bd.documento(self.esquema),
            f"docs/seguridad/inventario-datos-bd.md quedó desactualizado. Regeneralo con: {inventario_bd.COMANDO} (o los tres: python3 -m omega.openapi todo)")

    def test_la_generacion_es_deterministica(self):
        self.assertEqual(inventario_bd.documento(self.esquema), inventario_bd.documento(inventario_bd.esquema_real()))

    def test_toda_columna_esta_clasificada_y_no_hay_huerfanas(self):
        self.assertEqual(inventario_bd.diferencias(self.esquema), [])

    def test_las_clases_pertenecen_al_vocabulario_de_la_api(self):
        usadas = {inventario_bd.clase_de(t, c) for t, d in registro.TABLAS.items() for c in d["columnas"]}
        self.assertLessEqual(usadas, set(esquemas_api.DATOS))

    def test_una_columna_nueva_sin_clasificar_hace_fallar(self):
        esquema = json.loads(json.dumps(self.esquema))
        esquema["tablas"]["users"]["columnas"].append({"nombre": "nueva", "tipo": "TEXT", "obligatoria": False,
                                                       "defecto": None, "pk": 0})
        self.assertIn("Columna sin clasificar: users.nueva", inventario_bd.diferencias(esquema))
        with self.assertRaises(ValueError):
            inventario_bd.documento(esquema)

    def test_una_clasificacion_huerfana_hace_fallar(self):
        esquema = json.loads(json.dumps(self.esquema))
        esquema["tablas"]["users"]["columnas"] = [c for c in esquema["tablas"]["users"]["columnas"]
                                                  if c["nombre"] != "recovery"]
        self.assertTrue(any("huérfana" in p and "users.recovery" in p for p in inventario_bd.diferencias(esquema)))

    def test_una_clase_fuera_del_vocabulario_hace_fallar(self):
        with mock.patch.dict(registro.TABLAS["kev"]["columnas"], {"cve": "secreto"}):
            self.assertTrue(any("fuera del vocabulario" in p for p in inventario_bd.diferencias(self.esquema)))

    def test_una_tabla_sin_registrar_hace_fallar(self):
        esquema = json.loads(json.dumps(self.esquema))
        esquema["tablas"]["tabla_nueva"] = esquema["tablas"]["kev"]
        self.assertIn("Tabla sin registrar: tabla_nueva", inventario_bd.diferencias(esquema))

    def test_los_nombres_de_secreto_son_credencial_salvo_excepcion_justificada(self):
        for tabla, detalle in self.esquema["tablas"].items():
            for columna in detalle["columnas"]:
                nombre = columna["nombre"]
                if any(p in nombre for p in inventario_bd.NOMBRES_DE_SECRETO):
                    excepcion = registro.EXCEPCIONES_DE_NOMBRE.get((tabla, nombre))
                    if excepcion is None:
                        self.assertEqual(inventario_bd.clase_de(tabla, nombre), "credencial", f"{tabla}.{nombre}")
                    else:
                        self.assertGreater(len(excepcion.strip()), 15, f"{tabla}.{nombre}: excepción sin motivo")
                        self.assertNotEqual(inventario_bd.clase_de(tabla, nombre), "credencial",
                                            f"{tabla}.{nombre}: la excepción sobra")

    def test_las_excepciones_apuntan_a_columnas_que_existen(self):
        for tabla, columna in registro.EXCEPCIONES_DE_NOMBRE:
            self.assertIn(columna, {c["nombre"] for c in self.esquema["tablas"][tabla]["columnas"]})

    def test_las_credenciales_conocidas_estan_marcadas(self):
        for tabla, columna in (("users", "pw_hash"), ("users", "salt"), ("users", "totp_secret"), ("users", "recovery"),
                               ("sessions", "token_hash"), ("evaluations", "token"), ("v3_pipeline_tokens", "digest"),
                               ("settings", "value"), ("oidc_pending", "verifier")):
            self.assertEqual(inventario_bd.clase_de(tabla, columna), "credencial", f"{tabla}.{columna}")

    def test_cada_tabla_tiene_metadatos_completos(self):
        for tabla, datos in registro.TABLAS.items():
            for campo in ("proposito", "retencion", "proteccion"):
                self.assertTrue(datos[campo].strip(), f"{tabla}.{campo}")

    def test_los_endpoints_citados_existen_en_la_especificacion(self):
        rutas = {f"{m.upper()} {camino}" for camino, metodos in openapi.especificacion()["paths"].items() for m in metodos}
        for tabla, datos in registro.TABLAS.items():
            for ruta in (*datos["lee"], *datos["escribe"]):
                self.assertIn(ruta, rutas, f"{tabla}: {ruta}")

    def test_las_relaciones_apuntan_a_columnas_que_existen(self):
        for origen, destino in registro.RELACIONES:
            for extremo in (origen, destino):
                tabla, columna = extremo.split(".")
                self.assertIn(columna, {c["nombre"] for c in self.esquema["tablas"][tabla]["columnas"]}, extremo)

    def test_el_documento_incluye_hallazgos_y_cada_tabla(self):
        texto = inventario_bd.documento(self.esquema)
        for tabla in self.esquema["tablas"]:
            self.assertIn(f"### `{tabla}`", texto)
        self.assertIn("## Hallazgos del relevamiento", texto)
        self.assertEqual(texto.count("### H"), len(registro.HALLAZGOS))

    def test_el_generador_solo_usa_una_base_vacia_y_temporal(self):
        # El esquema sale de un subproceso con su propio OMEGA_DATA; no abre la base de la instalación.
        abiertas = []
        original = sqlite3.connect

        def espia(base, *args, **kwargs):
            abiertas.append(str(base))
            return original(base, *args, **kwargs)

        with mock.patch.object(sqlite3, "connect", espia):
            esquema = inventario_bd.esquema_real()
        self.assertEqual(len(abiertas), 1)
        self.assertIn("omega-inventario-", abiertas[0])
        self.assertFalse(pathlib.Path(abiertas[0].split("?")[0].removeprefix("file:")).exists())  # ya se borró
        texto = inventario_bd.documento(esquema)
        self.assertNotIn("omega-inventario-", texto)

    def test_el_mensaje_de_deriva_nombra_el_comando(self):
        self.assertEqual(inventario_bd.COMANDO, "python3 -m omega.inventario_bd")


if __name__ == "__main__":
    unittest.main()
