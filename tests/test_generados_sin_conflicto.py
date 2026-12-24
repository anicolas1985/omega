"""#444: los archivos generados los regenera `publicar`; los PR no los tocan, así que no chocan al fusionar."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
GENERADOS = ("docs/api/openapi.json", "docs/seguridad/inventario-datos-api.md",
             "docs/seguridad/inventario-datos-bd.md")
ENTORNO = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=ENTORNO).stdout.strip()


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.origen = self.dir / "origen.git"
        git(self.dir, "init", "-q", "--bare", "-b", "desa", str(self.origen))
        self.repo = self.dir / "repo"
        git(self.dir, "clone", "-q", str(self.origen), str(self.repo))
        git(self.repo, "checkout", "-q", "-b", "desa")
        for ruta in GENERADOS:
            (self.repo / ruta).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / ruta).write_text("v1\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "base")
        git(self.repo, "push", "-q", "origin", "desa")


class SinGeneradosEnPr(Base):
    def correr(self, base="desa", origen=None):
        args = [base] + ([origen] if origen else [])
        return subprocess.run(["bash", str(RAIZ / "ops/omega/sin-generados-en-pr.sh"), *args], cwd=self.repo,
                              capture_output=True, text=True, env=ENTORNO)

    def test_pr_que_solo_cambia_codigo_pasa(self):
        git(self.repo, "checkout", "-q", "-b", "rama")
        (self.repo / "codigo.py").write_text("x\n")
        git(self.repo, "add", "."); git(self.repo, "commit", "-qm", "codigo")
        self.assertEqual(self.correr().returncode, 0)

    def test_pr_que_modifica_un_generado_falla_y_lo_nombra(self):
        git(self.repo, "checkout", "-q", "-b", "rama")
        (self.repo / GENERADOS[0]).write_text("v2\n")
        git(self.repo, "commit", "-qam", "api")
        r = self.correr()
        self.assertEqual(r.returncode, 1)
        self.assertIn(GENERADOS[0], r.stderr)

    def _rama_con_generado_cambiado(self):
        git(self.repo, "checkout", "-q", "-b", "rama")
        (self.repo / GENERADOS[0]).write_text("v2\n")
        git(self.repo, "commit", "-qam", "api")

    def test_pase_desa_a_main_se_saltea_y_explica_por_que(self):
        git(self.repo, "branch", "main")
        git(self.repo, "push", "-q", "origin", "main")
        git(self.repo, "checkout", "-q", "-b", "pase")
        (self.repo / GENERADOS[0]).write_text("v2\n")
        git(self.repo, "commit", "-qam", "api")
        r = self.correr("main", "desa")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("pase desa -> main", r.stdout)

    def test_pr_a_desa_con_generados_falla_aunque_se_pase_el_origen(self):
        self._rama_con_generado_cambiado()
        r = self.correr("desa", "rama")
        self.assertEqual(r.returncode, 1)
        self.assertIn(GENERADOS[0], r.stderr)

    def test_pr_a_main_desde_otra_rama_sigue_fallando(self):
        git(self.repo, "branch", "main")
        git(self.repo, "push", "-q", "origin", "main")
        git(self.repo, "checkout", "-q", "-b", "rama")
        (self.repo / GENERADOS[0]).write_text("v2\n")
        git(self.repo, "commit", "-qam", "api")
        r = self.correr("main", "rama")
        self.assertEqual(r.returncode, 1)
        self.assertIn("origin/main", r.stderr)

    def test_lo_que_trae_desa_al_unirlo_no_cuenta_como_cambio_del_pr(self):
        git(self.repo, "checkout", "-q", "-b", "rama")
        (self.repo / "codigo.py").write_text("x\n")
        git(self.repo, "add", "."); git(self.repo, "commit", "-qm", "codigo")
        git(self.repo, "checkout", "-q", "desa")
        (self.repo / GENERADOS[1]).write_text("v2\n")
        git(self.repo, "commit", "-qam", "docs: regenerar")
        git(self.repo, "push", "-q", "origin", "desa")
        git(self.repo, "checkout", "-q", "rama")
        git(self.repo, "merge", "-q", "--no-edit", "desa")
        self.assertEqual(self.correr().returncode, 0)


class RegenerarGenerados(Base):
    def correr(self, contenido):
        """Corre el script con un `python3` falso que escribe `contenido` en los tres archivos."""
        falso = self.dir / "bin"
        falso.mkdir(exist_ok=True)
        python = falso / "python3"
        python.write_text("#!/usr/bin/env bash\nfor f in %s; do printf '%%s\\n' '%s' > \"$f\"; done\n"
                          % (" ".join(GENERADOS), contenido))
        python.chmod(0o755)
        env = {**ENTORNO, "PATH": f"{falso}{os.pathsep}{os.environ['PATH']}"}
        return subprocess.run(["bash", str(RAIZ / "ops/omega/regenerar-generados.sh"), "desa"], cwd=self.repo,
                              capture_output=True, text=True, env=env)

    def test_sin_cambios_no_publica_nada(self):
        antes = git(self.origen, "rev-parse", "desa")
        self.assertEqual(self.correr("v1").returncode, 0)
        self.assertEqual(git(self.origen, "rev-parse", "desa"), antes)

    def test_con_cambios_publica_un_commit_solo_con_los_generados(self):
        antes = git(self.origen, "rev-parse", "desa")
        (self.repo / "otro.txt").write_text("no debe subir\n")
        r = self.correr("v2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(git(self.origen, "rev-parse", "desa~1"), antes)
        self.assertCountEqual(git(self.origen, "show", "--name-only", "--format=", "desa").split(), GENERADOS)

    def test_si_la_rama_avanzo_avisa_y_no_publica(self):
        otro = self.dir / "otro"
        git(self.dir, "clone", "-q", "-b", "desa", str(self.origen), str(otro))
        (otro / "x.txt").write_text("x\n")
        git(otro, "add", "."); git(otro, "commit", "-qm", "x"); git(otro, "push", "-q", "origin", "desa")
        avanzo = git(self.origen, "rev-parse", "desa")
        r = self.correr("v2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("avanzó", r.stdout)
        self.assertEqual(git(self.origen, "rev-parse", "desa"), avanzo)


class Flujo(unittest.TestCase):
    def test_los_pasos_estan_en_el_job_correcto(self):
        import yaml
        jobs = yaml.safe_load((RAIZ / ".github/workflows/omega-ci-cd.yml").read_text())["jobs"]

        def con(script):
            return [n for n, j in jobs.items() if any(script in p.get("run", "") for p in j.get("steps", []))]
        self.assertEqual(con("sin-generados-en-pr.sh"), ["probar"])
        self.assertEqual(con("regenerar-generados.sh"), ["publicar"])
        self.assertEqual(jobs["publicar"]["permissions"]["contents"], "write")

    def test_el_paso_recibe_base_y_origen_del_pr(self):
        import yaml
        pasos = yaml.safe_load((RAIZ / ".github/workflows/omega-ci-cd.yml").read_text())["jobs"]["probar"]["steps"]
        paso = next(p for p in pasos if "sin-generados-en-pr.sh" in p.get("run", ""))
        self.assertEqual(paso["env"]["BASE"], "${{ github.base_ref }}")
        self.assertEqual(paso["env"]["HEAD_REF"], "${{ github.head_ref }}")
        self.assertIn('"$BASE" "$HEAD_REF"', paso["run"])


if __name__ == "__main__":
    unittest.main()
