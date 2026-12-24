import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
SCRIPT = RAIZ / "ops/omega/registro-smoke.sh"
FLUJO = RAIZ / ".github/workflows/omega-ci-cd.yml"
DIGEST = "sha256:" + "a" * 64
OTRO = "sha256:" + "b" * 64
# gh falso: aplica el --jq real a los estados de STATUS y guarda las escrituras (-X POST) en LLAMADAS.
GH = """#!/usr/bin/env bash
if [[ "$2" == -X ]]; then printf '%s\\n' "$*" >> "$LLAMADAS"; exit 0; fi
jq -r "$4" "$STATUS"
"""


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})


class RegistroSmoke(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.repo = self.dir / "repo"
        (self.repo / "infra/k8s/omega-system").mkdir(parents=True)
        git(self.repo, "init", "-q")
        deployment = self.repo / "infra/k8s/omega-system/deployment.yaml"
        deployment.write_text(f"image: x/omega-backend@{DIGEST}\n")
        git(self.repo, "add", "."); git(self.repo, "commit", "-qm", "digest")
        (self.repo / "otro").write_text("x"); git(self.repo, "add", "."); git(self.repo, "commit", "-qm", "otro")
        gh = self.dir / "gh"
        gh.write_text(GH); gh.chmod(0o755)
        self.status = self.dir / "status.json"
        self.llamadas = self.dir / "llamadas"
        self.llamadas.touch()
        self.addCleanup(self.tmp.cleanup)

    def correr(self, *args, estados=(), alternativo=None):
        self.status.write_text(json.dumps([dict(zip(("context", "state", "description"), e)) for e in estados]))
        env = {**os.environ, "PATH": f"{self.dir}{os.pathsep}{os.environ['PATH']}",
               "STATUS": str(self.status), "LLAMADAS": str(self.llamadas)}
        env.pop("OMEGA_SMOKE_ALTERNATIVO", None)
        if alternativo is not None:
            env["OMEGA_SMOKE_ALTERNATIVO"] = alternativo
        return subprocess.run(["bash", str(SCRIPT), *args], cwd=self.repo, env=env, capture_output=True, text=True)

    def test_sin_registro_no_esta_aprobado(self):
        self.assertEqual(self.correr("verde", "o/r", DIGEST).returncode, 3)

    def test_smoke_verde_del_digest_esta_aprobado(self):
        r = self.correr("verde", "o/r", DIGEST, estados=[("omega/smoke-desa", "success", f"digest {DIGEST}")])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_smoke_rojo_o_pendiente_no_aprueba(self):
        for estado in ("failure", "pending", "error"):
            r = self.correr("verde", "o/r", DIGEST, estados=[("omega/smoke-desa", estado, f"digest {DIGEST}")])
            self.assertEqual(r.returncode, 3, estado)

    def test_gana_el_estado_mas_reciente(self):
        r = self.correr("verde", "o/r", DIGEST, estados=[("omega/smoke-desa", "failure", f"digest {DIGEST}"),
                                                         ("omega/smoke-desa", "success", f"digest {DIGEST}")])
        self.assertEqual(r.returncode, 3)

    def test_verde_de_otro_digest_o_de_otro_contexto_no_aprueba(self):
        self.assertEqual(self.correr("verde", "o/r", DIGEST, estados=[
            ("omega/smoke-desa", "success", f"digest {OTRO}")]).returncode, 3)
        self.assertEqual(self.correr("verde", "o/r", DIGEST, estados=[
            ("ci/otro", "success", f"digest {DIGEST}")]).returncode, 3)

    def test_digest_que_nadie_introdujo_no_esta_aprobado(self):
        self.assertEqual(self.correr("verde", "o/r", OTRO).returncode, 3)

    def test_commit_es_el_que_introdujo_el_digest(self):
        esperado = subprocess.run(["git", "rev-list", "--max-parents=0", "HEAD"], cwd=self.repo,
                                  capture_output=True, text=True).stdout.strip()
        self.assertEqual(self.correr("commit", DIGEST).stdout.strip(), esperado)

    def test_registrar_publica_el_estado(self):
        r = self.correr("registrar", "o/r", "f" * 40, DIGEST, "success")
        self.assertEqual(r.returncode, 0, r.stderr)
        llamada = self.llamadas.read_text()
        self.assertIn("repos/o/r/statuses/" + "f" * 40, llamada)
        self.assertIn("state=success", llamada)
        self.assertIn("context=omega/smoke-desa", llamada)

    def test_digest_invalido_se_rechaza(self):
        self.assertEqual(self.correr("verde", "o/r", "sha256:xyz").returncode, 2)
        self.assertEqual(self.correr("registrar", "o/r", "f" * 40, DIGEST, "cancelled").returncode, 2)

    EFIMERO = [("omega/smoke-efimero", "success", f"digest {DIGEST}")]

    def test_sin_la_variable_el_efimero_verde_no_aprueba(self):
        for valor in (None, "", "otro", "desa"):
            r = self.correr("verde", "o/r", DIGEST, estados=self.EFIMERO, alternativo=valor)
            self.assertEqual(r.returncode, 3, valor)

    def test_con_la_variable_el_efimero_verde_aprueba_e_informa_cual(self):
        r = self.correr("verde", "o/r", DIGEST, estados=self.EFIMERO, alternativo="efimero")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("aprobado-por: omega/smoke-efimero", r.stdout)

    def test_con_ambos_verdes_se_informa_el_smoke_real(self):
        r = self.correr("verde", "o/r", DIGEST, alternativo="efimero",
                        estados=[*self.EFIMERO, ("omega/smoke-desa", "success", f"digest {DIGEST}")])
        self.assertIn("aprobado-por: omega/smoke-desa", r.stdout)

    def test_smoke_desa_verde_sigue_aprobando_sin_la_variable(self):
        r = self.correr("verde", "o/r", DIGEST, estados=[("omega/smoke-desa", "success", f"digest {DIGEST}")])
        self.assertIn("aprobado-por: omega/smoke-desa", r.stdout)

    def test_efimero_rojo_o_de_otro_digest_no_aprueba_con_la_variable(self):
        for estado in (("omega/smoke-efimero", "failure", f"digest {DIGEST}"),
                       ("omega/smoke-efimero", "success", f"digest {OTRO}")):
            self.assertEqual(self.correr("verde", "o/r", DIGEST, estados=[estado], alternativo="efimero").returncode, 3)

    def test_consultar_mira_solo_el_contexto_pedido(self):
        self.assertEqual(self.correr("consultar", "o/r", DIGEST, "efimero", estados=self.EFIMERO).returncode, 0)
        self.assertEqual(self.correr("consultar", "o/r", DIGEST, "desa", estados=self.EFIMERO).returncode, 3)
        self.assertEqual(self.correr("consultar", "o/r", DIGEST, "otro").returncode, 2)

    def test_registrar_efimero_escribe_su_propio_contexto_y_nunca_el_de_desa(self):
        r = self.correr("registrar", "o/r", "f" * 40, DIGEST, "success", "efimero")
        self.assertEqual(r.returncode, 0, r.stderr)
        llamada = self.llamadas.read_text()
        self.assertIn("context=omega/smoke-efimero", llamada)
        self.assertNotIn("omega/smoke-desa", llamada)
        self.assertEqual(self.correr("registrar", "o/r", "f" * 40, DIGEST, "success", "omega/smoke-desa").returncode, 2)


class Flujo(unittest.TestCase):
    def test_publicar_consulta_el_registro_y_smoke_lo_escribe(self):
        import yaml
        jobs = yaml.safe_load(FLUJO.read_text())["jobs"]
        pasos = {n: [p.get("run", "") for p in j["steps"]] for n, j in jobs.items() if n in ("publicar", "smoke-desa")}
        self.assertTrue(any("registro-smoke.sh verde" in r for r in pasos["publicar"]))
        self.assertTrue(any("registro-smoke.sh registrar" in r for r in pasos["smoke-desa"]))
        self.assertEqual(jobs["smoke-desa"]["permissions"]["statuses"], "write")
        self.assertIn("digest_commit", jobs["publicar"]["outputs"])

    def test_el_registro_solo_se_exige_en_desa(self):
        run = next(p["run"] for p in __import__("yaml").safe_load(FLUJO.read_text())["jobs"]["publicar"]["steps"]
                   if "registro-smoke.sh verde" in p.get("run", ""))
        antes = run[:run.index("registro-smoke.sh verde")]
        self.assertIn('"$GITHUB_REF_NAME" == desa', antes)


if __name__ == "__main__":
    unittest.main()
