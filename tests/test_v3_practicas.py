"""1.4.0: buenas prácticas del repo, con Scorecard en modo local y la lista de higiene de Omega."""

import importlib

import json

import os

import re

import shutil

import tempfile

import unittest

from pathlib import Path

from unittest import mock

from omega_v2.v3.informe import practicas

from omega_v2.v3.deteccion import Deteccion, detectar_repo

SCORECARD = {"score": 4.5, "checks": [
    {"name": "Dangerous-Workflow", "score": 0, "reason": "dangerous workflow patterns detected",
     "details": ["Warn: script injection with untrusted input ' github.event.pull_request.title ': .github/workflows/x.yml:189"]},
    {"name": "Security-Policy", "score": 10, "reason": "security policy file detected", "details": ["Info: SECURITY.md:1"]},
    {"name": "Pinned-Dependencies", "score": 6, "reason": "x", "details": ["Warn: third-party GitHubAction not pinned by hash: a.yml:3"]},
    {"name": "Packaging", "score": -1, "reason": "packaging workflow not detected", "details": None},
    {"name": "License", "score": 0, "reason": "license file not detected", "details": None},
    {"name": "Inventado", "score": 0, "reason": "?", "details": None}]}

def escribir(raiz: Path, archivos: dict) -> None:
    for ruta, texto in archivos.items():
        (raiz / ruta).parent.mkdir(parents=True, exist_ok=True)
        (raiz / ruta).write_text(texto)

class Higiene(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.raiz, True)

    def revisar(self, archivos: dict) -> dict:
        escribir(self.raiz, archivos)
        det, rutas = detectar_repo(self.raiz)
        return {c["id"]: c for c in practicas.higiene(self.raiz, rutas, det)}

    def test_lockfiles(self):
        r = self.revisar({"web/package.json": "{}", "api/Pipfile": "[packages]\n", "lib/go.mod": "module x\nrequire a v1\n",
                          "herramienta/go.mod": "module y\n\ngo 1.22\n", "ok/Gemfile": "", "ok/Gemfile.lock": "",
                          "app.py": "print(1)\n"})
        lock = r["lockfiles"]
        self.assertEqual(lock["estado"], "mal")
        texto = " ".join(lock["evidencia"])
        self.assertIn("web/package.json sin package-lock.json", texto)
        self.assertIn("api/Pipfile sin Pipfile.lock", texto)
        self.assertIn("lib/go.mod sin go.sum", texto)
        self.assertNotIn("herramienta", texto, "un go.mod sin require no necesita go.sum")
        self.assertNotIn("Gemfile", texto)

    def test_versiones(self):
        r = self.revisar({"requirements.txt": "django==4.2.1\nrequests>=2\nflask\n# comentario\n-r otro.txt\npkg[extra]==1.0\n",
                          "pom.xml": "<project><version>1.0-SNAPSHOT</version><dependencies>"
                                     "<dependency><artifactId>log4j-core</artifactId><version>[2.0,)</version></dependency>"
                                     "<dependency><artifactId>fija</artifactId><version>1.2.3</version></dependency>"
                                     "</dependencies></project>"})
        evidencia = " ".join(r["versiones"]["evidencia"])
        self.assertEqual(r["versiones"]["estado"], "aviso")
        self.assertIn("requests, flask", evidencia)
        self.assertNotIn("django", evidencia)
        self.assertIn("log4j-core [2.0,)", evidencia)
        self.assertNotIn("SNAPSHOT", evidencia, "la versión del propio proyecto no es una dependencia")

    def test_env_y_archivos_basicos(self):
        r = self.revisar({".env": "CLAVE=x", "config/.env.example": "CLAVE=", "src/a.js": "x", "README.md": "#"})
        self.assertEqual(r["env"]["evidencia"], [".env"])
        self.assertEqual((r["gitignore"]["estado"], r["codeowners"]["estado"], r["readme"]["estado"]), ("aviso", "aviso", "ok"))
