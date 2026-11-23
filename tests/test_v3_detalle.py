"""1.2.0: progreso en vivo, contrato OpenAPI, datos sensibles y las páginas de detalle de la web."""

import importlib

import json

import os

import shutil

import tempfile

import threading

import unittest

import urllib.error

import urllib.request

from pathlib import Path

from unittest import mock

from omega_v2.v3.informe import contrato, datos_sensibles

from omega_v2.v3.informe.endpoints import Endpoint

from omega_v2.v3.informe.modelo import Hallazgo, ResultadoCarril

def hallazgo(tipo="sast", regla="r1", archivo="src/server.js", prioridad="P2", titulo="t", severidad="alta"):
    return Hallazgo(tipo=tipo, regla=regla, titulo=titulo, severidad=severidad, herramientas=("semgrep",),
                    archivo=archivo, linea=3, prioridad=prioridad)

class Contrato(unittest.TestCase):
    def test_une_especificacion_y_codigo(self):
        endpoints = [Endpoint("POST", "/api/pagos", "openapi.yaml", 9, "OpenAPI"),
                     Endpoint("POST", "/api/pagos", "src/server.js", 17, "Express"),
                     Endpoint("DELETE", "/api/clientes/:id", "src/server.js", 30, "Express"),
                     Endpoint("ANY", "/legacy/<int:id>", "app/vistas.py", 4, "Flask")]
        documento, resumen = contrato.construir("demo", "abc123", endpoints, [hallazgo(archivo="src/server.js")])
        self.assertEqual(documento["openapi"], "3.0.3")
        self.assertEqual(resumen["origen"], "especificacion-del-repo-y-codigo")
        borrar = documento["paths"]["/api/clientes/{id}"]["delete"]
        self.assertFalse(borrar["x-omega-documentado"])
        self.assertEqual(borrar["parameters"][0]["name"], "id")
        self.assertTrue(documento["paths"]["/legacy/{id}"]["get"]["x-omega-metodo-incierto"])
        self.assertEqual(resumen["sin_documentar"], 2)
        self.assertEqual(resumen["total"], 3)
        pagos = next(o for o in resumen["endpoints"] if o["ruta"] == "/api/pagos")
        self.assertTrue(pagos["documentado"])
        self.assertEqual(pagos["hallazgos"], 1)
        ids = [op["operationId"] for ops in documento["paths"].values() for op in ops.values()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_inferido_sin_especificacion(self):
        _, resumen = contrato.construir("demo", "", [Endpoint("GET", "/salud", "a.js", 1, "Express")], [])
        self.assertEqual((resumen["origen"], resumen["sin_documentar"]), ("inferido-del-codigo", 0))

class DatosSensibles(unittest.TestCase):
    def test_resume_datos_y_terceros(self):
        hallazgos = [hallazgo("datos", "reglas.pan-hardcodeado", prioridad="P1"),
                     hallazgo("datos", "reglas.pan-hardcodeado", prioridad="P3"),
                     hallazgo("secreto", "aws-key", prioridad="P1"),
                     hallazgo("sast", "sqli")]
        flujo = {"data_types": [{"name": "Email Address", "detectors": [{"name": "js", "locations": [{"filename": "a.js", "line_number": 2}]}]}],
                 "components": [{"name": "Stripe", "type": "third_party", "locations": [{"filename": "pagos.js", "line_number": 9}]}]}
        r = datos_sensibles.resumir(hallazgos, flujo)
        self.assertEqual(r["total_lugares"], 3)
        tarjeta = next(d for d in r["por_dato"] if d["dato"] == "Tarjeta")
        self.assertEqual((tarjeta["cantidad"], tarjeta["peor"]), (2, "P1"))
        self.assertEqual(r["terceros"][0]["nombre"], "Stripe")
        self.assertEqual(r["tipos_flujo"][0], {"nombre": "Email Address", "lugares": 1})
        self.assertFalse(datos_sensibles.resumir([], None)["hay_flujo"])
