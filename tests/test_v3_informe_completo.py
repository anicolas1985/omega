"""1.5.0: informe completo en un solo archivo, rearmado de informes viejos y tapado de secretos."""

import importlib

import json

import os

import re

import shutil

import tempfile

import threading

import unittest

import urllib.request

import zipfile

from pathlib import Path

from unittest import mock

from omega_v2.v3.informe import estructura, informe_completo

from omega_v2.v3.informe.archivos import comprimir

SECRETO = "AKIAQWERTYUIOP123456"

HALLAZGOS = [
    {"tipo": "secreto", "regla": "aws-access-key", "titulo": f"AWS key ({SECRETO})", "severidad": "alta",
     "herramientas": ["trivy"], "archivo": "config/app.yml", "linea": 3, "prioridad": "P1"},
    {"tipo": "sast", "regla": "python.lang.eval", "titulo": "eval con datos de afuera", "severidad": "media",
     "herramientas": ["semgrep"], "archivo": "app/main.py", "linea": 10, "prioridad": "P3"},
]

class Tapado(unittest.TestCase):
    def test_claves_a_la_vista_valores_tapados(self):
        self.assertEqual(estructura.tapar('secretProviderClass: "wrongsecrets-aws"', True), 'secretProviderClass: "wron********"')
        self.assertEqual(estructura.tapar("    volumeAttributes:", True), "    volumeAttributes:")
        self.assertEqual(estructura.tapar("GOOGLE_KEY=if_you_see_this", True), "GOOGLE_KEY=if_y********")
        self.assertEqual(estructura.tapar("hash $2b$10$AL/XPsWYU0cekug9KxIEBuSWbg", True), "hash $2b$********")
        self.assertEqual(estructura.tapar("ruta src/main/resources/application.properties:3", True),
                         "ruta src/main/resources/application.properties:3")

    def test_alrededor_del_secreto_no_se_tapa_de_mas(self):
        frag = {"marcada": 2, "lineas": [[1, "driver: secrets-store.csi.k8s.io"], [2, "token: abcdefgh12345678"],
                                         [3, "image: org/imagen-larga-de-nombre:1.2"]]}
        tapado = dict(estructura.tapar_fragmento(frag, True)["lineas"])
        self.assertEqual(tapado[1], "driver: secrets-store.csi.k8s.io")
        self.assertEqual(tapado[2], "token: abcd********")
        self.assertEqual(tapado[3], "image: org/imagen-larga-de-nombre:1.2")

    def test_un_secreto_conocido_se_tapa_tambien_en_otras_lineas(self):
        raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, raiz, True)
        (raiz / "a.yml").write_text(f'clave: "{SECRETO}"\notra: x\neco {SECRETO}\n')
        from omega_v2.v3.informe.modelo import Hallazgo
        hs = [Hallazgo(tipo="secreto", regla="r", titulo="t", severidad="alta", herramientas=("x",), archivo="a.yml", linea=1),
              Hallazgo(tipo="sast", regla="s", titulo="t", severidad="media", herramientas=("y",), archivo="a.yml", linea=3)]
        self.assertNotIn(SECRETO, json.dumps(estructura.fragmentos(raiz, hs)))
