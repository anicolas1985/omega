"""Contrato de CI del registro: GHCR con GITHUB_TOKEN y permisos mínimos por job."""
from pathlib import Path
import re
import unittest

import yaml

RAIZ = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((RAIZ / ".github" / "workflows").glob("*.yml"))
ACCION = RAIZ / ".github" / "actions" / "omega-registry-auth" / "action.yml"
PUSH = re.compile(r"docker (?:buildx imagetools create|push)\b|publicar\.py")
AUTH = "./.github/actions/omega-registry-auth"


def trabajos():
    for ruta in WORKFLOWS:
        texto = ruta.read_text(encoding="utf-8")
        cfg = yaml.safe_load(texto)
        for nombre, job in cfg["jobs"].items():
            yield ruta.name, cfg, nombre, job


def permisos(cfg, job):
    return job.get("permissions", cfg.get("permissions", {}))


def dispara_en_pr(cfg):
    on = cfg.get(True, cfg.get("on"))  # YAML 1.1 lee `on` como True
    return isinstance(on, dict) and "pull_request" in on or on == "pull_request"


class AutenticacionConGithubToken(unittest.TestCase):
    def test_ningun_workflow_usa_credenciales_locales(self):
        for ruta in [*WORKFLOWS, ACCION]:
            texto = ruta.read_text(encoding="utf-8")
            self.assertNotIn("REGISTRY_PASSWORD", texto, ruta.name)
            self.assertNotIn("REGISTRY_USER", texto, ruta.name)
            self.assertNotIn("registry.env", texto, ruta.name)

    def test_la_accion_exige_ghcr_y_no_exporta_el_token(self):
        accion = yaml.safe_load(ACCION.read_text(encoding="utf-8"))
        self.assertTrue(accion["inputs"]["token"]["required"])
        texto = ACCION.read_text(encoding="utf-8")
        self.assertIn('[[ "$host" == ghcr.io ]]', texto)
        self.assertIn("docker login ghcr.io", texto)
        self.assertIn("--password-stdin", texto)
        self.assertIn("ghcr.io/${GITHUB_REPOSITORY_OWNER,,}/omega", texto)
        exportado = [l for l in texto.splitlines() if "GITHUB_ENV" in l or "printf 'OMEGA" in l or "printf 'REGISTRO" in l]
        self.assertFalse([l for l in exportado if "TOKEN" in l], exportado)

    def test_cada_uso_de_la_accion_pasa_token_y_registro(self):
        usos = 0
        for nombre, _cfg, job_id, job in trabajos():
            for paso in job.get("steps", []):
                if paso.get("uses") == AUTH:
                    usos += 1
                    self.assertEqual(paso["with"]["token"], "${{ secrets.GITHUB_TOKEN }}", (nombre, job_id))
                    self.assertEqual(paso["with"]["registro"], "${{ vars.OMEGA_REGISTRY }}", (nombre, job_id))
        self.assertGreaterEqual(usos, 9)


class PermisosMinimos(unittest.TestCase):
    def test_jobs_que_publican_tienen_packages_write(self):
        for nombre, cfg, job_id, job in trabajos():
            if any(PUSH.search(p.get("run", "")) for p in job.get("steps", [])):
                self.assertEqual(permisos(cfg, job).get("packages"), "write", (nombre, job_id))

    def test_jobs_que_usan_la_accion_declaran_packages(self):
        for nombre, cfg, job_id, job in trabajos():
            if any(p.get("uses") == AUTH for p in job.get("steps", [])):
                self.assertIn(permisos(cfg, job).get("packages"), ("read", "write"), (nombre, job_id))

    def test_packages_write_no_corre_en_pull_request_sin_guarda(self):
        for nombre, cfg, job_id, job in trabajos():
            if permisos(cfg, job).get("packages") == "write" and dispara_en_pr(cfg):
                guarda = str(job.get("if", ""))
                self.assertTrue("pull_request" in guarda and "!=" in guarda or "github.ref ==" in guarda, (nombre, job_id))

    def test_permisos_de_nivel_superior_son_solo_lectura(self):
        for ruta in WORKFLOWS:
            cfg = yaml.safe_load(ruta.read_text(encoding="utf-8"))
            for permiso, valor in cfg.get("permissions", {}).items():
                self.assertEqual(valor, "read", (ruta.name, permiso))


class Runners(unittest.TestCase):
    def runs_on(self, archivo, job):
        cfg = yaml.safe_load((RAIZ / ".github" / "workflows" / archivo).read_text(encoding="utf-8"))
        return cfg["jobs"][job]["runs-on"]

    def test_jobs_de_registro_corren_en_hosted(self):
        for archivo, job in (("omega-ci-cd.yml", "publicar"), ("omega-ci-cd.yml", "registro"),
                             ("omega-cdxgen-imagen.yml", "publicar"), ("omega-dast-imagen.yml", "publicar"),
                             ("omega-semgrep-imagen.yml", "publicar"), ("omega-base-legacy.yml", "construir"),
                             ("checkov-equivalence.yml", "equivalence-main")):
            self.assertEqual(self.runs_on(archivo, job), "ubuntu-24.04", (archivo, job))

    def test_jobs_de_laboratorio_siguen_en_el_runner_propio(self):
        for archivo, job in (("omega-ci-cd.yml", "cadena"), ("omega-ci-cd.yml", "desplegar"),
                             ("omega-ci-cd.yml", "smoke-desa"), ("omega-bases.yml", "construir")):
            self.assertEqual(self.runs_on(archivo, job), ["self-hosted", "linux", "omega"], (archivo, job))

    def test_motores_con_bases_persistentes_quedan_en_el_runner_propio(self):
        for archivo, job in (("omega-engine-contracts.yml", "contract"), ("omega-motores-adicionales.yml", "verificar")):
            expresion = self.runs_on(archivo, job)
            self.assertIn("matrix.engine == 'grype'", expresion)
            self.assertIn("matrix.engine == 'osv'", expresion)
            self.assertIn("ubuntu-24.04", expresion)

    def test_publicar_exige_el_job_registro(self):
        cfg = yaml.safe_load((RAIZ / ".github" / "workflows" / "omega-ci-cd.yml").read_text(encoding="utf-8"))
        self.assertIn("registro", cfg["jobs"]["publicar"]["needs"])
        pasos = " ".join(p.get("run", "") for p in cfg["jobs"]["registro"]["steps"])
        self.assertIn("ops/omega/verificar_registro.py", pasos)
        self.assertEqual(permisos(cfg, cfg["jobs"]["registro"]), {"contents": "read", "packages": "read"})


if __name__ == "__main__":
    unittest.main()
