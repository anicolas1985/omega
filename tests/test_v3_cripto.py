"""1.4.0: la CBOM en pantalla, y la descarga de la CBOM solo cuando se pidió."""

import importlib

import json

import os

import re

import shutil

import tempfile

import unittest

from pathlib import Path

from unittest import mock

from omega_v2.v3.informe import cripto

class Cripto(unittest.TestCase):
    def test_clasifica_claves_y_algoritmos(self):
        cbom = {"components": [
            {"name": "id_rsa", "cryptoProperties": {"assetType": "certificate"},
             "properties": [{"name": "SrcFile", "value": "/datos/trabajo/omega-x/repo/deploy/id_rsa"}]},
            {"name": "id_rsa.pub", "cryptoProperties": {"assetType": "certificate"}},
            {"name": "MD5", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
             "evidence": {"occurrences": [{"location": "src/A.java", "line": 7}]}},
            {"name": "SHA-256", "cryptoProperties": {"assetType": "algorithm"}},
            "basura"]}
        r = cripto.resumir(cbom)
        self.assertEqual((r["total"], r["privadas"], r["debiles"]), (4, 1, 1))
        activos = {a["nombre"]: a for g in r["grupos"] for a in g["activos"]}
        self.assertEqual((activos["id_rsa"]["riesgo"], activos["id_rsa"]["archivo"]), ("critico", "deploy/id_rsa"))
        self.assertEqual(activos["id_rsa.pub"]["riesgo"], "")
        self.assertEqual(activos["MD5"]["lugares"], [{"archivo": "src/A.java", "linea": 7}])
        self.assertEqual(activos["SHA-256"]["riesgo"], "")
        self.assertEqual(cripto.resumir(None)["total"], 0)
