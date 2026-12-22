"""Contrato de CI del registro: GHCR con GITHUB_TOKEN y permisos mínimos por job."""
from pathlib import Path
import re
import unittest

import yaml

RAIZ = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((RAIZ / ".github" / "workflows").glob("*.yml"))
ACCION = RAIZ / ".github" / "actions" / "omega-registry-auth" / "action.yml"
PUSH = re.compile(
    r"docker (?:buildx imagetools create|push)\b"
    r"|^\s*python3\s+(?:motores/adicionales/publicar\.py|-m motores\.adicionales\.publicar)\b"
    r"(?![^\n]*--verify-only)",
    re.MULTILINE,
)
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
    def test_detecta_publicacion_y_no_referencias_o_verificacion(self):
        self.assertIsNotNone(PUSH.search('python3 motores/adicionales/publicar.py --base "$base"'))
        self.assertIsNotNone(PUSH.search("python3 -m motores.adicionales.publicar --base image"))
        self.assertIsNone(PUSH.search("python3 -m motores.adicionales.publicar --verify-only"))
        self.assertIsNone(PUSH.search("git diff --quiet HEAD^1 HEAD -- motores/adicionales/publicar.py"))
        self.assertIsNone(PUSH.search("# publicar.py publica una imagen"))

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


class FirmaCosign(unittest.TestCase):
    """Spec v1 §5: toda imagen propia que se publica se firma con cosign keyless y CI exige la firma."""

    def test_cada_job_que_publica_firma_despues_del_push(self):
        publicadores = 0
        for nombre, cfg, job_id, job in trabajos():
            pasos = job.get("steps", [])
            if not any(PUSH.search(p.get("run", "")) for p in pasos):
                continue
            publicadores += 1
            self.assertEqual(permisos(cfg, job).get("id-token"), "write", (nombre, job_id))
            usos = [p.get("uses", "") for p in pasos]
            instalador = next(i for i, u in enumerate(usos) if u.startswith("sigstore/cosign-installer@"))
            self.assertLess(instalador, usos.index(AUTH), (nombre, job_id))
            texto = next(p["run"] for p in pasos if PUSH.search(p.get("run", "")))
            self.assertIn("ops/omega/firmar-imagen.sh", texto, (nombre, job_id))
            self.assertLess(PUSH.search(texto).start(), texto.index("ops/omega/firmar-imagen.sh"), (nombre, job_id))
        self.assertGreaterEqual(publicadores, 7)

    def test_el_job_registro_exige_las_firmas(self):
        cfg = yaml.safe_load((RAIZ / ".github" / "workflows" / "omega-ci-cd.yml").read_text(encoding="utf-8"))
        corridas = [p.get("run", "") for p in cfg["jobs"]["registro"]["steps"]]
        self.assertTrue(any("verificar_firmas.py --propias --exigir" in r for r in corridas))

    def test_el_script_firma_solo_por_digest_y_verifica(self):
        texto = (RAIZ / "ops" / "omega" / "firmar-imagen.sh").read_text(encoding="utf-8")
        self.assertIn("@sha256:[0-9a-f]{64}$", texto)
        self.assertLess(texto.index("cosign sign --yes"), texto.index("cosign verify "))


class Runners(unittest.TestCase):
    def test_push_no_repite_pruebas_costosas_de_la_pr(self):
        cfg = yaml.safe_load((RAIZ / ".github" / "workflows" / "omega-ci-cd.yml").read_text(encoding="utf-8"))
        pasos = {
            paso.get("name"): paso
            for paso in cfg["jobs"]["probar"]["steps"]
            if paso.get("name")
        }
        costosas = (
            "Espejo de Docker Hub",
            "Construcción local del Core",
            "Inventario del Core de OMEGA",
            "Ejecutar capacidades de Checkov sobre la fuente de prueba aislada",
            "HTTP smoke sin Kubernetes",
            "E2E de interfaz en Chrome (sesión, informes y administración)",
        )
        for nombre in costosas:
            self.assertEqual(pasos[nombre].get("if"), "github.event_name != 'push'", nombre)
        self.assertEqual(
            pasos["Capturas de la E2E de interfaz"].get("if"),
            "${{ github.event_name != 'push' && always() }}",
        )

    def test_vigia_de_smoke_desa_corre_en_hosted_con_la_misma_guarda(self):
        jobs = yaml.safe_load((RAIZ / ".github" / "workflows" / "omega-ci-cd.yml").read_text(encoding="utf-8"))["jobs"]
        vigia, smoke = jobs["smoke-desa-vigia"], jobs["smoke-desa"]
        self.assertEqual(vigia["runs-on"], "ubuntu-24.04")  # si corriera en el runner omega, no vigilaría nada
        self.assertEqual((vigia["if"], vigia["needs"]), (smoke["if"], smoke["needs"]))
        self.assertEqual(vigia["permissions"], {"actions": "write"})
        self.assertIn('select(.name == "smoke-desa")', vigia["steps"][0]["run"])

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
                             ("omega-ci-cd.yml", "smoke-desa"),):
            self.assertEqual(self.runs_on(archivo, job), ["self-hosted", "linux", "omega"], (archivo, job))

    def test_grype_y_osv_bajan_su_base_en_el_runner_alojado(self):
        for archivo, job in (("omega-engine-contracts.yml", "contract"), ("omega-motores-adicionales.yml", "verificar")):
            self.assertEqual(self.runs_on(archivo, job), "ubuntu-24.04", (archivo, job))
            cfg = yaml.safe_load((RAIZ / ".github" / "workflows" / archivo).read_text(encoding="utf-8"))
            pasos = " ".join(p.get("run", "") for p in cfg["jobs"][job]["steps"])
            self.assertIn("ops/omega/bases-temporales.sh", pasos, archivo)

    def test_publicar_exige_el_job_registro(self):
        cfg = yaml.safe_load((RAIZ / ".github" / "workflows" / "omega-ci-cd.yml").read_text(encoding="utf-8"))
        self.assertIn("registro", cfg["jobs"]["publicar"]["needs"])
        pasos = " ".join(p.get("run", "") for p in cfg["jobs"]["registro"]["steps"])
        self.assertIn("migrar_registro.py listar", pasos)
        self.assertIn("omega:1.5.6", pasos)  # la base se verifica siempre por etiqueta
        self.assertEqual(permisos(cfg, cfg["jobs"]["registro"]), {"contents": "read", "packages": "read"})

    def test_acciones_de_terceros_no_ven_la_sesion_del_registro(self):
        """Tras autenticar GHCR, ninguna acción de terceros corre sin un `docker logout` antes."""
        revisados = 0
        for nombre, _cfg, job_id, job in trabajos():
            autenticado = False
            for paso in job.get("steps", []):
                usa = paso.get("uses", "")
                if usa == AUTH:
                    autenticado = True
                elif "docker logout" in paso.get("run", "") and "if" not in paso:
                    autenticado = False
                elif autenticado and usa and not usa.startswith(("./", "actions/")):
                    self.fail(f"{nombre}:{job_id}: {usa} corre con la sesión de GHCR abierta")
                elif autenticado and usa:
                    continue
                revisados += 1
        self.assertGreater(revisados, 0)

    def test_sbom_de_checkov_y_contratos_usan_el_daemon_tras_cerrar_sesion(self):
        for archivo, job_id in (("checkov-equivalence.yml", "equivalence-main"), ("omega-engine-contracts.yml", "contract")):
            cfg = yaml.safe_load((RAIZ / ".github" / "workflows" / archivo).read_text(encoding="utf-8"))
            pasos = cfg["jobs"][job_id]["steps"]
            sbom = [i for i, p in enumerate(pasos) if p.get("uses", "").startswith("anchore/sbom-action@")]
            self.assertEqual(len(sbom), 1, archivo)
            self.assertTrue(pasos[sbom[0]]["with"]["image"].startswith("docker:"), archivo)
            self.assertIn("docker logout", pasos[sbom[0] - 1].get("run", ""), archivo)
            self.assertIn("docker logout", pasos[-1]["run"], archivo)
            self.assertEqual(pasos[-1]["if"], "always()", archivo)

    def test_contratos_liberan_la_imagen_solo_en_el_runner_propio_despues_del_sbom(self):
        cfg = yaml.safe_load((RAIZ / ".github" / "workflows" / "omega-engine-contracts.yml").read_text(encoding="utf-8"))
        pasos = cfg["jobs"]["contract"]["steps"]
        sbom = next(i for i, p in enumerate(pasos) if p.get("uses", "").startswith("anchore/sbom-action@"))
        limpieza = [i for i, p in enumerate(pasos) if "docker image rm" in p.get("run", "")]
        self.assertEqual(len(limpieza), 1)
        self.assertGreater(limpieza[0], sbom)
        paso = pasos[limpieza[0]]
        self.assertEqual(paso["if"], "always() && runner.environment == 'self-hosted'")
        self.assertIn("steps.image.outputs.ref", paso["env"]["IMAGE"])

    def test_cosign_se_instala_antes_de_autenticar(self):
        cfg = yaml.safe_load((RAIZ / ".github" / "workflows" / "checkov-equivalence.yml").read_text(encoding="utf-8"))
        usos = [p.get("uses", "") for p in cfg["jobs"]["equivalence-main"]["steps"]]
        indice = next(i for i, u in enumerate(usos) if u.startswith("sigstore/cosign-installer@"))
        self.assertLess(indice, usos.index(AUTH))


class DocumentacionDeCredenciales(unittest.TestCase):
    """README, BASES_OFFLINE y MIGRAR_REGISTRO describen lo que ops/instalar.sh guarda en registry.env."""

    def leer(self, ruta):
        return (RAIZ / ruta).read_text(encoding="utf-8")

    def test_el_instalador_guarda_credenciales_de_publicacion(self):
        instalador = self.leer("ops/instalar.sh")
        self.assertIn("REGISTRY_PASSWORD=%q", instalador)  # si esto cambia, hay que revisar las tres docs

    def test_readme_no_dice_que_solo_guarda_el_endpoint(self):
        readme = self.leer("README.md")
        self.assertIn("credenciales de publicación", readme)
        self.assertIn("`REGISTRY_PASSWORD`", readme)
        self.assertNotIn("el endpoint que usa `ops/omega/actualizar-bases.sh`", readme)

    def test_bases_offline_no_carga_registry_env_en_la_sesion(self):
        texto = self.leer("docs/BASES_OFFLINE.md")
        self.assertNotIn('source "$HOME/.config/omega/registry.env"', texto)
        self.assertRegex(texto, r"export OMEGA_REGISTRY=ghcr\.io/[a-z0-9-]+/omega")
        self.assertIn("REGISTRY_PASSWORD", texto)

    def test_migrar_registro_documenta_base_prs_externos_y_source(self):
        texto = self.leer("docs/MIGRAR_REGISTRO.md")
        self.assertIn("comprueba siempre la base `omega:1.5.6`", texto)
        self.assertIn("PRs de forks y Dependabot", texto)
        self.assertIn("No lo marques como check requerido", texto)
        self.assertIn("No hagas `source` de ese archivo", texto)


if __name__ == "__main__":
    unittest.main()
