"""Pantalla «Novedades»: el generador de build y el endpoint que la sirve (sin red ni git en runtime)."""
import importlib.util
import json
import subprocess
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from omega import api, config

RAIZ = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("generar_novedades", RAIZ / "ops" / "omega" / "generar_novedades.py")
generador = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generador)


class Respuesta:
    def json(self, codigo, cuerpo):
        return cuerpo


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
                   check=True, capture_output=True)


class Generador(unittest.TestCase):
    def test_solo_merges_de_pr_con_su_titulo(self):
        s, r, f = generador.SEP_CAMPO, generador.SEP_REG, "%"
        salida = (f"aaaaaaa1111{s}2026-01-02T03:04:05-03:00{s}Merge pull request #12 from u/rama{s}feat: algo nuevo\n\ncuerpo{r}"
                  f"bbbbbbb2222{s}2026-01-01T00:00:00-03:00{s}Merge branch 'main' into x{s}{r}"
                  f"ccccccc3333{s}2026-01-01T00:00:00-03:00{s}Merge pull request #11 from u/otra{s}{r}")
        cambios = generador.interpretar(salida)
        self.assertEqual([c["pr"] for c in cambios], [12, 11])
        self.assertEqual(cambios[0], {"pr": 12, "titulo": "feat: algo nuevo", "fecha": "2026-01-02T03:04:05-03:00", "sha": "aaaaaaa"})
        self.assertEqual(cambios[1]["titulo"], "Merge pull request #11 from u/otra")

    def test_squash_con_sufijo_de_pr(self):
        s, r = generador.SEP_CAMPO, generador.SEP_REG
        cambios = generador.interpretar(f"abcdef12{s}2026-01-01T00:00:00Z{s}fix: arreglo (#42){s}{r}"
                                        f"1234567a{s}2026-01-01T00:00:00Z{s}chore: sin pr{s}{r}")
        self.assertEqual([(c["pr"], c["titulo"]) for c in cambios], [(42, "fix: arreglo")])

    def test_genera_squash_desde_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q", "-b", "desa")
            git(repo, "commit", "-q", "--allow-empty", "-m", "directo sin PR")
            git(repo, "commit", "-q", "--allow-empty", "-m", "feat: por squash (#9)")
            datos = generador.generar(5, "abc1234", repo)
        self.assertEqual([(c["pr"], c["titulo"]) for c in datos["cambios"]], [(9, "feat: por squash")])

    def test_genera_desde_un_repositorio_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q", "-b", "desa")
            git(repo, "commit", "-q", "--allow-empty", "-m", "base")
            git(repo, "checkout", "-q", "-b", "x")
            git(repo, "commit", "-q", "--allow-empty", "-m", "cambio")
            git(repo, "checkout", "-q", "desa")
            git(repo, "merge", "-q", "--no-ff", "x", "-m", "Merge pull request #7 from u/x", "-m", "feat: cambio visible")
            datos = generador.generar(5, "abc1234", repo)
        self.assertEqual(datos["commit"], "abc1234")
        self.assertEqual([(c["pr"], c["titulo"]) for c in datos["cambios"]], [(7, "feat: cambio visible")])


class Endpoint(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.archivo = Path(tmp.name) / "novedades.json"
        p = mock.patch.object(api, "NOVEDADES", self.archivo)
        p.start()
        self.addCleanup(p.stop)

    def test_sin_archivo_degrada(self):
        r = api.Handler._novedades(Respuesta(), None)
        self.assertFalse(r["disponible"])
        self.assertEqual(r["cambios"], [])
        self.assertEqual(r["entorno"], config.ENTORNO)

    def test_archivo_ilegible_degrada(self):
        self.archivo.write_text("no es json")
        self.assertFalse(api.Handler._novedades(Respuesta(), None)["disponible"])

    def test_forma_inesperada_degrada(self):
        self.archivo.write_text("[]")
        self.assertFalse(api.Handler._novedades(Respuesta(), None)["disponible"])

    def test_con_archivo(self):
        cambios = [{"pr": 1, "titulo": "feat: x", "fecha": "2026-01-01T00:00:00Z", "sha": "abc1234"}]
        self.archivo.write_text(json.dumps({"commit": "f" * 40, "generado": "2026-01-01T00:00:00Z", "cambios": cambios}))
        r = api.Handler._novedades(Respuesta(), None)
        self.assertTrue(r["disponible"])
        self.assertEqual(r["commit"], "f" * 40)
        self.assertEqual(r["cambios"], cambios)


if __name__ == "__main__":
    unittest.main()
