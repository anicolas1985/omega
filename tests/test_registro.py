"""El registro de imágenes sale de OMEGA_REGISTRY: validación, patrones derivados y literales permitidos."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from omega import config, extended

RAIZ = Path(__file__).resolve().parents[1]
LITERAL = "anicolas1985"
# Archivos donde el dueño actual puede aparecer, y por qué:
#  - config.py: valor por defecto de OMEGA_REGISTRY (única definición en el código).
#  - engines.py y los lock: referencias por digest ya publicadas; migrar-registro las reescribe al migrar.
#  - manifiestos y overlay: la copia explícita del valor por defecto, que el overlay reemplaza desde omega-entorno.
#  - job-admission.yaml y bases-admission.yaml: la variable `registry`, único literal de cada política.
#  - overlay desa: manifiesto generado con generar-overlay-desa.py a partir de los anteriores.
#  - Dockerfile: origen del repositorio actual (etiqueta OCI).
#  - ops/argocd y ApplicationSet: repoURL actual, que se cambia con ops/omega/argocd-repo.sh.
#  - README y docs: historia, ejemplos y la guía de migración.
PERMITIDOS = {
    "omega/config.py", "omega/engines.py", "omega/engine_lock.json", "omega/extended_lock.json",
    "infra/k8s/omega-system/deployment.yaml", "infra/overlays/corporativo/kustomization.yaml",
    "infra/k8s/omega-exec/job-admission.yaml", "infra/k8s/omega-exec/bases-admission.yaml",
    "infra/overlays/desa/omega-desa.yaml", "Dockerfile",
    "ops/omega/argocd-applicationset.yaml", "ops/argocd/root.yaml", "ops/argocd/apps/defectdojo.yaml",
    "ops/argocd/apps/defectdojo-db.yaml", "ops/argocd/apps/defectdojo-project.yaml", "ops/argocd/apps/omega-applicationset.yaml", "ops/argocd/apps/omega-desa.yaml",
    "README.md", "docker/README.md", "tests/test_registro.py",
    "tests/test_registro_por_entorno.py",  # fija dónde está el registro de cada entorno (#443)
    "omega/web/home.html",  # enlace a la página del workflow; GitHub redirige el repositorio transferido
    "ops/omega/firmas.json",
    "ops/cosign/omega-propias.yaml", "ops/argocd/apps/cosign-admision.yaml",  # política de admisión Cosign: mismo registro e identidad  # identidad exacta del firmante cosign: si el repositorio se transfiere, se revisa a mano
}
PERMITIDOS_PREFIJOS = ("docs/",)


def _archivos():
    salida = subprocess.run(["git", "ls-files", "-z"], cwd=RAIZ, capture_output=True, check=True).stdout
    return [p for p in salida.decode().split("\0") if p]


class Literales(unittest.TestCase):
    def test_el_dueno_no_aparece_fuera_de_la_lista_permitida(self):
        sobrantes = []
        for ruta in _archivos():
            if ruta in PERMITIDOS or ruta.startswith(PERMITIDOS_PREFIJOS):
                continue
            try:
                texto = (RAIZ / ruta).read_text(encoding="utf-8")
            except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
                continue
            if LITERAL in texto.lower():
                sobrantes.append(ruta)
        self.assertEqual(sobrantes, [], "Usá config.REGISTRY o agregá el archivo a PERMITIDOS con su motivo")

    def test_la_politica_fija_el_registro_una_sola_vez(self):
        texto = (RAIZ / "infra/k8s/omega-exec/job-admission.yaml").read_text()
        politica = next(yaml.safe_load_all(texto))["spec"]["variables"]
        self.assertEqual(politica[0]["name"], "registry")
        # Un despliegue puede fijar su propio registro en la base: lo que importa es que figure una sola vez.
        literal = re.fullmatch(r"'([^']+)'", politica[0]["expression"])
        self.assertIsNotNone(literal)
        self.assertEqual(texto.count(literal[1]), 1)

    def test_el_codigo_solo_define_el_registro_en_config(self):
        codigo = [p for p in _archivos() if p.endswith(".py") and p.startswith("omega/")]
        con_literal = [p for p in codigo if config.DEFAULT_REGISTRY in (RAIZ / p).read_text()]
        # engines.py ya no fija imágenes propias: cdxgen, Semgrep y Trivy usan las oficiales por digest.
        self.assertEqual(sorted(con_literal), ["omega/config.py"])

    def test_los_lock_usan_el_registro_por_defecto(self):
        for archivo in (RAIZ / "omega/engine_lock.json", RAIZ / "omega/extended_lock.json"):
            for ref in re.findall(r"[a-z0-9./:-]+/omega-(?:v2-)?[a-z0-9-]+@sha256:[0-9a-f]{64}", archivo.read_text()):
                self.assertTrue(ref.startswith(config.DEFAULT_REGISTRY + "/omega-v2-"), ref)


class Formato(unittest.TestCase):
    def test_valores_validos(self):
        for valor in ("omega-registry.invalid/omega", "ghcr.io/mi-org", "registro.empresa.net:5000/equipo/omega",
                      "localhost:5000/omega", "ghcr.io/org_con.puntos"):
            self.assertTrue(config._FORMATO_REGISTRY.fullmatch(valor), valor)

    def test_valores_invalidos(self):
        for valor in ("", "ghcr.io", "https://ghcr.io/org", "ghcr.io/Org", "GHCR.io/org", "ghcr.io/org/",
                      "ghcr.io//org", "ghcr.io/org nuevo", "ghcr.io/org\n", "ghcr.io/org@sha256:" + "a" * 64,
                      "ghcr.io/org:latest", "-ghcr.io/org", "ghcr.io/org/../x", "ghcr.io/.org", "a" * 300 + "/x"):
            self.assertFalse(config._FORMATO_REGISTRY.fullmatch(valor), repr(valor))

    def test_errores_informa_el_valor_invalido(self):
        original = config.REGISTRY
        try:
            config.REGISTRY = "https://ghcr.io/Org"
            self.assertTrue(any("OMEGA_REGISTRY" in e for e in config.errores("worker")))
            config.REGISTRY = "ghcr.io/org"
            self.assertFalse(any("OMEGA_REGISTRY" in e for e in config.errores("worker")))
        finally:
            config.REGISTRY = original


class Patrones(unittest.TestCase):
    D = "sha256:" + "a" * 64

    def test_acepta_solo_el_registro_configurado_por_digest(self):
        patron = config.patron_imagen("backend", "ghcr.io/org")
        self.assertTrue(patron.fullmatch(f"ghcr.io/org/omega-backend@{self.D}"))
        for ajena in (f"ghcr.io/otra/omega-backend@{self.D}", f"ghcr.io/org2/omega-backend@{self.D}",
                      f"x.ghcr.io/org/omega-backend@{self.D}", f"ghcr.io/org/omega-v2-dast@{self.D}",
                      "ghcr.io/org/omega-backend:latest", f"ghcr.io/org/omega-backend@{self.D}\n",
                      f"ghcr.io/org/omega-backend@sha256:{'a' * 63}"):
            self.assertIsNone(patron.fullmatch(ajena), ajena)

    def test_los_caracteres_del_registro_no_son_metacaracteres(self):
        patron = config.patron_imagen("backend", "ghcr.io/org")
        self.assertIsNone(patron.fullmatch(f"ghcrXio/org/omega-backend@{self.D}"))
        self.assertIsNone(config.patron_imagen("backend", "a.b/c").fullmatch(f"aXb/c/omega-backend@{self.D}"))

    def test_motores_validan_contra_el_registro_de_config(self):
        from omega import engines, worker
        ref = f"{config.REGISTRY}/omega-v2-dast@{self.D}"
        self.assertTrue(engines.DAST_PATTERN.fullmatch(ref))
        self.assertIsNone(engines.DAST_PATTERN.fullmatch(ref.replace(config.REGISTRY, "ghcr.io/ajena")))
        self.assertTrue(worker.DIGEST_IMAGE.fullmatch(f"{config.REGISTRY}/omega-backend@{self.D}"))

    def test_otro_registro_reubica_los_lock_publicados(self):
        """Los digests propios se conservan y se reubican al registro de esta instalación."""
        codigo = ("from omega import config, extended, engines\n"
                  "print(all(i.startswith(config.REGISTRY + '/') for i in extended.images().values()))\n"
                  "print(config.REGISTRY, engines.TRIVY_PATTERN.pattern.startswith('ghcr\\\\.io/nueva'))")
        res = subprocess.run([sys.executable, "-c", codigo], cwd=RAIZ, capture_output=True, text=True,
                             env={**os.environ, "OMEGA_REGISTRY": "ghcr.io/nueva"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("True", res.stdout)
        self.assertIn("ghcr.io/nueva True", res.stdout)

    def test_catalogo_extendido_con_el_registro_por_defecto(self):
        self.assertEqual(set(extended.images()), set(json.loads(extended.LOCK.read_text())))


class ArgoCD(unittest.TestCase):
    def test_un_solo_comando_cambia_todas_las_repoURL(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            for ruta in ("ops/omega/argocd-repo.sh", "ops/omega/argocd-applicationset.yaml", "ops/argocd"):
                destino = raiz / ruta
                destino.parent.mkdir(parents=True, exist_ok=True)
                (shutil.copytree if (RAIZ / ruta).is_dir() else shutil.copy)(RAIZ / ruta, destino)
            nueva = "https://github.com/acme/omega.git"
            script = ["bash", str(raiz / "ops/omega/argocd-repo.sh")]
            simulacion = subprocess.run([*script, nueva], capture_output=True, text=True, cwd=raiz)
            self.assertEqual(simulacion.returncode, 0, simulacion.stderr)
            self.assertNotIn(nueva, (raiz / "ops/argocd/root.yaml").read_text())
            real = subprocess.run([*script, "--aplicar", nueva], capture_output=True, text=True, cwd=raiz)
            self.assertEqual(real.returncode, 0, real.stderr)
            for ruta in ("ops/argocd/root.yaml", "ops/omega/argocd-applicationset.yaml",
                         *[f"ops/argocd/apps/{n}" for n in os.listdir(raiz / "ops/argocd/apps")]):
                self.assertNotIn("anicolas1985", (raiz / ruta).read_text(), ruta)
            self.assertEqual((raiz / "ops/argocd/apps/defectdojo.yaml").read_text().count(nueva), 2)
            repetida = subprocess.run([*script, nueva], capture_output=True, text=True, cwd=raiz)
            self.assertEqual(repetida.returncode, 0, repetida.stderr)
            self.assertIn("ya apuntan", repetida.stdout)

    def test_rechaza_urls_que_no_son_https_de_un_repositorio(self):
        for url in ("http://github.com/a/b.git", "https://github.com/a.git", "git@github.com:a/b.git", ""):
            res = subprocess.run(["bash", str(RAIZ / "ops/omega/argocd-repo.sh"), url], capture_output=True, text=True)
            self.assertEqual(res.returncode, 2, url)


@unittest.skipUnless(importlib.util.find_spec("celpy"), "requiere cel-python (se prueba en el job de admisión)")
class PoliticaDeAdmision(unittest.TestCase):
    def correr(self, registro_politica, registro_jobs):
        politica = (RAIZ / "infra/k8s/omega-exec/job-admission.yaml").read_text()
        # La política fija el registro real en la variable `registry`: se reemplaza ese valor, no el placeholder.
        actual = re.search(r"name: registry\n\s+expression: \"'([^']+)'\"", politica).group(1)
        politica = politica.replace(f"\"'{actual}'\"", f"\"'{registro_politica}'\"")
        with tempfile.TemporaryDirectory() as tmp:
            archivo = Path(tmp) / "politica.yaml"
            archivo.write_text(politica)
            return subprocess.run([sys.executable, str(RAIZ / "tests/politica_admision.py"), str(archivo)],
                                  cwd=RAIZ, capture_output=True, text=True,
                                  env={**os.environ, "OMEGA_REGISTRY": registro_jobs})

    def test_otro_registro_en_la_politica_y_en_los_jobs(self):
        res = self.correr("registro.empresa.net:5000/equipo", "registro.empresa.net:5000/equipo")
        self.assertEqual(res.returncode, 0, res.stdout[-800:] + res.stderr[-400:])
        self.assertIn("ERRORES: 0", res.stdout)

    def test_politica_y_jobs_con_registros_distintos_deniegan_los_jobs_reales(self):
        res = self.correr("omega-registry.invalid/omega", "ghcr.io/otra")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("real cdxgen scan -> DENEGADO", res.stdout)


@unittest.skipUnless(shutil.which("kustomize"), "requiere kustomize")
class Overlay(unittest.TestCase):
    def test_un_solo_valor_cambia_core_worker_y_politica(self):
        with tempfile.TemporaryDirectory() as tmp:
            copia = Path(tmp) / "infra"
            shutil.copytree(RAIZ / "infra", copia)
            kust = copia / "overlays/corporativo/kustomization.yaml"
            kust.write_text(kust.read_text().replace(f"OMEGA_REGISTRY={config.DEFAULT_REGISTRY}",
                                                     "OMEGA_REGISTRY=reg.example.com/acme"))
            res = subprocess.run(["kustomize", "build", str(copia / "overlays/corporativo")],
                                 capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn(LITERAL, res.stdout.replace("anicolas1985/omega.git", ""))
        self.assertIn("'''reg.example.com/acme'''", res.stdout)
        self.assertIn("reg.example.com/acme/omega-backend@sha256:", res.stdout)


class SelectorDelBackend(unittest.TestCase):
    def test_el_selector_del_overlay_coincide_con_la_imagen_base(self):
        # Si no coincide, kustomize ignora `images` y el overlay hereda el backend fijado en el manifiesto base.
        docs = yaml.safe_load_all((RAIZ / "infra/k8s/omega-system/deployment.yaml").read_text())
        core = next(d for d in docs if d and d["kind"] == "Deployment" and d["metadata"]["name"] == "omega-core")
        imagen = next(c["image"] for c in core["spec"]["template"]["spec"]["containers"] if c["name"] == "core")
        overlay = yaml.safe_load((RAIZ / "infra/overlays/corporativo/kustomization.yaml").read_text())
        self.assertIn(imagen.split("@")[0], {i["name"] for i in overlay["images"]})


if __name__ == "__main__":
    unittest.main()
