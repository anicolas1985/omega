"""Pruebas del plan con repositorios Git temporales. Nunca usan el origin del proyecto."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import consolidar


class Limpieza(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.remote = self.root / "local.git"
        self.git("init", "-q", "--bare", "--initial-branch=main", str(self.remote))
        self.git("init", "-q", "--initial-branch=main")
        self.git("remote", "add", "origin", str(self.remote))
        self.git("config", "user.name", "Prueba")
        self.git("config", "user.email", "prueba@example.invalid")
        self.git("commit", "-qm", "base", "--allow-empty")
        self.sha = self.git("rev-parse", "HEAD")
        self.git("push", "-q", "origin", "main", "HEAD:refs/heads/archive/v1", "HEAD:refs/heads/finalizada",
                 "HEAD:refs/heads/otra")
        self.plan = [("etiquetar", "archive/v1", self.sha), ("retirar", "finalizada", self.sha)]

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def refs(self):
        return self.git("ls-remote", "--refs", "origin")

    def ejecutar(self, abiertas=()):
        with patch.object(consolidar, "ROOT", self.root):
            consolidar.aplicar(self.plan, abiertas)

    def test_atomica_y_acotada(self):
        self.ejecutar()
        refs = self.refs()
        self.assertIn(self.sha + "\trefs/tags/archive/v1", refs)
        self.assertIn("refs/heads/main", refs)
        self.assertIn("refs/heads/otra", refs)
        self.assertNotIn("refs/heads/archive/v1", refs)
        self.assertNotIn("refs/heads/finalizada", refs)

    def test_cambio_o_pr_abierta_detiene_todo(self):
        for abiertas in (["finalizada"], ["archive/v1"], []):
            if not abiertas:
                self.git("commit", "-qm", "avance", "--allow-empty")
                self.git("push", "-q", "origin", "HEAD:refs/heads/finalizada")
            antes = self.refs()
            with self.assertRaises(ValueError):
                self.ejecutar(abiertas)
            self.assertEqual(antes, self.refs())

    def test_protege_main_y_etiquetas(self):
        self.plan.append(("retirar", "main", self.sha))
        with self.assertRaises(ValueError):
            self.ejecutar()
        self.plan.pop()
        self.git("push", "-q", "origin", "HEAD:refs/tags/archive/v1")
        with self.assertRaises(ValueError):
            self.ejecutar()

    def test_carrera_entre_lectura_y_push(self):
        self.git("commit", "-qm", "carrera", "--allow-empty")
        original = consolidar.git
        def concurrente(*args):
            if args[0] == "push":
                self.git("push", "-q", "origin", "HEAD:refs/heads/finalizada")
            return original(*args)
        with patch.object(consolidar, "git", concurrente), self.assertRaises(subprocess.CalledProcessError):
            self.ejecutar()
        refs = self.refs()
        self.assertIn("refs/heads/archive/v1", refs)
        self.assertIn(self.git("rev-parse", "HEAD") + "\trefs/heads/finalizada", refs)
        self.assertNotIn("refs/tags/", refs)

    def test_solo_despues_de_fusionar_la_pr_correcta(self):
        env = dict(GITHUB_EVENT_NAME="push", GITHUB_REF="refs/heads/main",
                   GITHUB_REPOSITORY=consolidar.REPO, GITHUB_SHA=self.sha, ANTES=self.sha)
        pr = {"merged_at": "2026-12-15", "merge_commit_sha": self.sha,
              "base": {"ref": "main"}, "head": {"ref": consolidar.RAMA_PR, "sha": self.sha,
                                                  "repo": {"full_name": consolidar.REPO}}}
        with patch.dict("os.environ", env), patch.object(consolidar, "ROOT", self.root), \
             patch.object(consolidar, "leer", return_value=self.plan), \
             patch.object(consolidar, "api", side_effect=[[], [pr], []]):
            with self.assertRaises(SystemExit):
                consolidar.main()
            self.assertIn("refs/heads/finalizada", self.refs())
            consolidar.main()
            self.assertNotIn("refs/heads/finalizada", self.refs())

    def test_plan_fijado(self):
        plan = consolidar.leer()
        self.assertEqual(len(plan), 17)
        self.assertEqual(sum(a == "etiquetar" for a, _, _ in plan), 7)
