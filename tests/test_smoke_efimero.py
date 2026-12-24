"""Smoke efímero (kind en runner alojado): manifiestos adaptados, perfil del smoke y cableado de los workflows."""
import importlib.util
import re
import unittest
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[1]
DIGEST = "sha256:" + "c" * 64
FLUJOS = RAIZ / ".github/workflows"


def cargar(ruta, nombre):
    spec = importlib.util.spec_from_file_location(nombre, RAIZ / ruta)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def flujo(archivo):
    return yaml.safe_load((FLUJOS / archivo).read_text(encoding="utf-8"))


class Manifiestos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modulo = cargar("ops/omega/manifiestos-efimero.py", "manifiestos_efimero")
        origen = (RAIZ / "infra/overlays/desa/omega-desa.yaml").read_text(encoding="utf-8")
        cls.salida, cls.descartados, _ = cls.modulo.transformar(origen, DIGEST)
        cls.docs = [d for d in yaml.safe_load_all(cls.salida) if d]

    def test_fija_el_digest_en_core_y_worker(self):
        self.assertEqual(len(re.findall(r"omega-backend@" + DIGEST, self.salida)), 3)
        self.assertNotRegex(self.salida, r"omega-backend@sha256:(?!c{64})")

    def test_descarta_solo_lo_que_kind_no_corre(self):
        tipos = {d["kind"] for d in self.docs}
        self.assertFalse(tipos & {"CiliumNetworkPolicy", "Ingress", "NetworkPolicy"})
        self.assertEqual({d.split("/")[0] for d in self.descartados}, {"CiliumNetworkPolicy", "Ingress", "NetworkPolicy"})

    def test_conserva_despliegues_rbac_cuotas_y_admision(self):
        tipos = {d["kind"] for d in self.docs}
        self.assertLessEqual({"Deployment", "Role", "RoleBinding", "ResourceQuota", "PersistentVolumeClaim",
                              "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}, tipos)
        nombres = {d["metadata"]["name"] for d in self.docs if d["kind"] == "Deployment"}
        self.assertEqual(nombres, {"omega-core", "omega-worker"})

    def test_unico_cambio_de_entorno_es_apagar_la_inteligencia_en_linea(self):
        core = next(d for d in self.docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "omega-core")
        env = {e["name"]: e["value"] for e in core["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(env["OMEGA_INTELIGENCIA_FONDO"], "0")
        self.assertEqual(env["OMEGA_ENTORNO"], "desa")

    def test_digest_invalido_se_rechaza(self):
        with self.assertRaises(ValueError):
            self.modulo.transformar("kind: Deployment\n", "sha256:xyz")


class Perfil(unittest.TestCase):
    def test_efimero_corre_lo_del_smoke_rapido_sin_la_prueba_de_red(self):
        plan = cargar("ops/omega/smoke-plan.py", "smoke_plan").plan
        self.assertNotIn("red", plan("efimero"))
        self.assertEqual(set(plan("efimero")), set(plan("rapido")) - {"red"})
        self.assertIn("red", plan("rapido"))  # el perfil real no cambia


class Cableado(unittest.TestCase):
    def test_el_efimero_corre_en_hosted_y_registra_su_propio_contexto(self):
        cfg = flujo("omega-smoke-efimero.yml")
        job = cfg["jobs"]["smoke"]
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        self.assertEqual(job["permissions"], {"contents": "read", "packages": "read", "statuses": "write"})
        self.assertLessEqual(job["timeout-minutes"], 40)
        texto = (FLUJOS / "omega-smoke-efimero.yml").read_text(encoding="utf-8")
        self.assertIn('"$estado" efimero', texto)
        registros = [l for l in texto.splitlines() if "registro-smoke.sh registrar" in l]
        self.assertEqual(len(registros), 1)
        self.assertTrue(registros[0].endswith(" efimero"), registros[0])  # nunca el contexto por defecto (desa)
        self.assertNotIn("self-hosted", texto)

    def test_no_registra_si_el_smoke_no_llego_a_correr_y_siempre_deja_diagnostico(self):
        pasos = {p.get("name"): p for p in flujo("omega-smoke-efimero.yml")["jobs"]["smoke"]["steps"]}
        condicion = pasos["Registrar el resultado en omega/smoke-efimero"]["if"]
        # Sin always() GitHub antepone success(): un smoke rojo no dejaría su `failure`.
        self.assertIn("always()", condicion)
        self.assertIn("steps.smoke.outcome == 'success'", condicion)
        self.assertIn("steps.smoke.outcome == 'failure'", condicion)
        self.assertNotIn("cancelled", condicion)
        self.assertIn("always()", pasos["Publicar diagnóstico"]["if"])
        self.assertIn("always()", pasos["Diagnóstico del clúster"]["if"])

    def test_concurrencia_propia_por_digest(self):
        grupo = flujo("omega-smoke-efimero.yml")["concurrency"]["group"]
        self.assertIn("inputs.digest", grupo)
        self.assertNotIn("omega-ci-cd", grupo)
        self.assertIn("workflow_dispatch", flujo("omega-smoke-efimero.yml").get(True, {}))

    def test_el_flujo_principal_lo_lanza_aparte_y_no_lo_espera(self):
        jobs = flujo("omega-ci-cd.yml")["jobs"]
        lanzar = jobs["lanzar-smoke-efimero"]
        self.assertEqual((lanzar["if"], lanzar["needs"]), (jobs["smoke-desa"]["if"], jobs["smoke-desa"]["needs"]))
        self.assertEqual(lanzar["permissions"]["actions"], "write")
        self.assertIn("gh workflow run omega-smoke-efimero.yml", lanzar["steps"][1]["run"])
        for nombre, job in jobs.items():  # nadie espera al lanzador: la corrida principal no depende del efímero
            needs = job.get("needs", [])
            self.assertNotIn("lanzar-smoke-efimero", [needs] if isinstance(needs, str) else needs, nombre)

    def test_smoke_desa_sigue_registrando_su_contexto_y_en_el_runner_propio(self):
        smoke = flujo("omega-ci-cd.yml")["jobs"]["smoke-desa"]
        self.assertEqual(smoke["runs-on"], ["self-hosted", "linux", "omega"])
        registrar = next(p["run"] for p in smoke["steps"] if "registro-smoke.sh registrar" in p.get("run", ""))
        self.assertNotIn("efimero", registrar)

    def test_publicar_pasa_la_variable_y_sin_ella_no_cambia(self):
        paso = next(p for p in flujo("omega-ci-cd.yml")["jobs"]["publicar"]["steps"] if "registro-smoke.sh verde" in p.get("run", ""))
        self.assertEqual(paso["env"]["OMEGA_SMOKE_ALTERNATIVO"], "${{ vars.OMEGA_SMOKE_ALTERNATIVO }}")

    def test_pass_to_main_informa_que_smoke_aprobo(self):
        texto = (FLUJOS / "pass-to-main.yml").read_text(encoding="utf-8")
        self.assertIn("registro-smoke.sh verde", texto)
        self.assertIn("OMEGA_SMOKE_ALTERNATIVO", texto)
        self.assertEqual(flujo("pass-to-main.yml")["jobs"]["promover"]["permissions"], {"contents": "read", "statuses": "read"})

    def test_kind_y_kubectl_van_fijados_por_checksum(self):
        texto = (RAIZ / ".github/actions/kind/instalar.sh").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r'_SHA256="[0-9a-f]{64}"', texto)), 2)
        self.assertEqual(texto.count("sha256sum -c -"), 2)
        self.assertRegex((RAIZ / "ops/omega/kind-efimero.yaml").read_text(encoding="utf-8"), r"image: kindest/node:v[\d.]+@sha256:[0-9a-f]{64}")

    def test_documentacion_cubre_variable_y_limites(self):
        doc = (RAIZ / "docs/RUNNER_OMEGA.md").read_text(encoding="utf-8")
        for clave in ("OMEGA_SMOKE_ALTERNATIVO", "omega/smoke-efimero", "Cilium", "Traefik", "cosign", "GitLab", "desplegar"):
            self.assertIn(clave, doc)


if __name__ == "__main__":
    unittest.main()
