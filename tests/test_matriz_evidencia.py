"""Matriz de datos: cobertura no es evidencia de control y presencia no es exposición."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from escaner.analisis import CATEGORIAS, construir, vista_datos
from escaner.informe_completo import _datos
from escaner.modelo import Hallazgo
from escaner.web_diagramas import vista_datos as html_web, cargar_modelo


def hallazgo(tipo, regla, titulo="Posible dato", herramienta="presidio", prioridad="P4"):
    return Hallazgo(tipo=tipo, regla=regla, titulo=titulo, severidad="info",
                    herramientas=(herramienta,), archivo="src/app.py", linea=12, prioridad=prioridad)


def matriz(hallazgos=None, evidencias=None, datos_archivo=None, fichas=None):
    return vista_datos(hallazgos or [], fichas or [], evidencias or {}, datos_archivo or {}, [], {}, True)


class MatrizDeProteccion(unittest.TestCase):
    def test_muestra_todo_el_catalogo_sin_inventar_datos_presentes(self):
        d = matriz()
        self.assertEqual({f["id"] for f in d["filas"]}, set(CATEGORIAS))
        self.assertTrue(all(not f["detectada"] for f in d["filas"]))
        self.assertTrue(all(f["cumple"] == 0 for f in d["filas"]))
        self.assertTrue(all(r["estado"] == "nose" for f in d["filas"] for r in f["requisitos"]))

    def test_bearer_sin_hallazgos_no_prueba_log_ni_terceros(self):
        filas = matriz(datos_archivo={"src/app.py": {"email"}})["filas"]
        email = next(x for x in filas if x["id"] == "email")
        self.assertTrue(email["detectada"])
        self.assertIn("bearer-dataflow", email["fuentes"])
        self.assertEqual(email["estados"]["logs"], "nose")
        self.assertEqual(email["estados"]["terceros"], "nose")
        self.assertEqual(email["cumple"], 0)

    def test_https_no_prueba_cifrado_de_todos_los_flujos(self):
        d = matriz(datos_archivo={"src/app.py": {"token"}},
                   evidencias={"https": [{"archivo": "src/app.py", "linea": 1}]})
        token = next(f for f in d["filas"] if f["id"] == "token")
        self.assertEqual(token["estados"]["viajar"], "aviso")
        self.assertEqual(token["cumple"], 0)

    def test_hash_no_prueba_proteccion_de_todas_las_claves(self):
        d = matriz(datos_archivo={"src/app.py": {"credencial"}},
                   evidencias={"hash_claves": [{"archivo": "src/app.py", "linea": 3, "texto": "bcrypt"}]})
        clave = next(f for f in d["filas"] if f["id"] == "credencial")
        self.assertEqual(clave["estados"]["guardar"], "aviso")
        self.assertEqual(clave["cumple"], 0)

    def test_gestor_de_secretos_no_prueba_cobertura_total(self):
        d = matriz(hallazgos=[hallazgo("secreto", "secretKey", herramienta="trivy", prioridad="P1")],
                   evidencias={"gestor_secretos": [{"archivo": "src/app.py", "linea": 2}]})
        secreto = next(f for f in d["filas"] if f["id"] == "secreto")
        self.assertEqual(secreto["estados"]["guardar"], "aviso")
        self.assertEqual(secreto["estados"]["codigo"], "mal")

    def test_sin_respuesta_analizada_no_prueba_acceso_correcto(self):
        d = matriz(datos_archivo={"src/app.py": {"credencial"}})
        clave = next(f for f in d["filas"] if f["id"] == "credencial")
        self.assertEqual(clave["estados"]["acceso"], "nose")

    def test_presidio_detecta_categoria_sin_que_haya_exposicion(self):
        casos = [("EMAIL_ADDRESS", "email"), ("PHONE_NUMBER", "personal"),
                 ("CREDIT_CARD", "tarjeta"), ("AR_CUIT", "personal"),
                 ("AR_CBU", "financiero"), ("AR_DNI", "personal")]
        for entidad, cat in casos:
            with self.subTest(entidad=entidad):
                d = matriz(hallazgos=[hallazgo("datos", "PRESIDIO_" + entidad)])
                fila = next(f for f in d["filas"] if f["id"] == cat)
                self.assertTrue(fila["detectada"])
                self.assertIn("presidio", fila["fuentes"])
                self.assertEqual(fila["cumple"], 0)

    def test_privado_no_inventa_un_tipo_a_partir_de_hashes(self):
        d = matriz(hallazgos=[hallazgo("privacidad", "PRIVADO_THIRD_PARTIES_0123456789abcdefabcd",
                                      herramienta="privado-oss")])
        fila = next(f for f in d["filas"] if f["id"] == "sin_clasificar")
        self.assertTrue(fila["detectada"])
        self.assertEqual(fila["nivel"], "Por clasificar")
        self.assertIn("privado-oss", fila["fuentes"])
        self.assertEqual(fila["total"], 0)
        self.assertFalse(next(f for f in d["filas"] if f["id"] == "personal")["detectada"])

    def test_vista_web_filtra_y_vista_completa_muestra_todas(self):
        model = {"datos": matriz(hallazgos=[hallazgo("datos", "PRESIDIO_AR_DNI")])}
        corto = html_web("repo/escaneo", model, "", "", False)
        completo = html_web("repo/escaneo", model, "", "", True)
        self.assertIn("Solo identificados", corto)
        self.assertIn("Todas las categorías", corto)
        self.assertNotIn("<b>Tarjetas</b>", corto)
        self.assertIn("<b>Tarjetas</b>", completo)
        self.assertIn("Sin evidencia de presencia", completo)

    def test_informe_offline_incluye_categorias_sin_hallazgos(self):
        html = _datos({"datos": matriz()})
        self.assertIn("Vista completa", html)
        self.assertIn("Datos financieros", html)
        self.assertIn("Tarjetas", html)
        self.assertIn("No identificado no equivale a ausente", html)

    def test_modelo_version_dos(self):
        self.assertEqual(construir([], [], None, None, None, None)["version"], 2)

    def test_modelo_viejo_no_mantiene_verdes_sin_evidencia(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            carpeta = Path(d)
            (carpeta / "analisis.json").write_text(json.dumps({"version": 1, "datos": {"filas": [{"cumple": 9}]}}))
            (carpeta / "hallazgos.json").write_text('{"hallazgos":[]}')
            modelo = cargar_modelo(carpeta)
        self.assertEqual(modelo["version"], 2)
        self.assertTrue(all(f["cumple"] == 0 for f in modelo["datos"]["filas"]))


if __name__ == "__main__":
    unittest.main()
