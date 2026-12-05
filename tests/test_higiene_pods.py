"""Higiene de pods: permisos mínimos, no concurrencia y filtro que solo toca pods Failed viejos."""
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[1] / "infra" / "k8s"


def documentos(ruta):
    return [d for d in yaml.safe_load_all(ruta.read_text(encoding="utf-8")) if d]


class Higiene(unittest.TestCase):
    def setUp(self):
        self.docs = documentos(RAIZ / "omega-hygiene" / "limpieza.yaml")
        self.roles = [d for ns in ("omega-system", "omega-exec")
                      for d in documentos(RAIZ / ns / "limpieza-rbac.yaml") if d["kind"] == "Role"]

    def test_permisos_solo_sobre_pods_y_solo_leer_y_borrar(self):
        self.assertEqual(len(self.roles), 2)
        for role in self.roles:
            self.assertEqual(len(role["rules"]), 1)
            regla = role["rules"][0]
            self.assertEqual(regla["resources"], ["pods"], role["metadata"]["namespace"])
            self.assertEqual(set(regla["verbs"]), {"get", "list", "delete"})

    def test_los_roles_cubren_solo_los_namespaces_de_omega(self):
        ns = {r["metadata"]["namespace"] for r in self.roles}
        self.assertEqual(ns, {"omega-system", "omega-exec"})

    def test_cronjob_sin_solapamiento_y_con_limite_de_tiempo(self):
        cron = next(d for d in self.docs if d["kind"] == "CronJob")["spec"]
        self.assertEqual(cron["concurrencyPolicy"], "Forbid")
        self.assertLessEqual(cron["jobTemplate"]["spec"]["activeDeadlineSeconds"], 300)

    def test_el_applicationset_incluye_la_higiene(self):
        appset = pathlib.Path(RAIZ.parents[1] / "ops" / "omega" / "argocd-applicationset.yaml").read_text(encoding="utf-8")
        self.assertIn("path: infra/k8s/omega-hygiene", appset)
        self.assertIn("- namespace: omega-hygiene", appset)

    def test_la_imagen_queda_fijada_por_digest(self):
        imagen = next(c for c in next(d for d in self.docs if d["kind"] == "CronJob")["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"])["image"]
        self.assertIn("@sha256:", imagen)
        self.assertNotIn("REEMPLAZAR", imagen)

    def test_deployments_de_core_y_worker_limitan_el_historial(self):
        for d in documentos(RAIZ / "omega-system" / "deployment.yaml"):
            if d["kind"] == "Deployment":
                self.assertLessEqual(d["spec"]["revisionHistoryLimit"], 3, d["metadata"]["name"])

    @unittest.skipUnless(shutil.which("awk"), "requiere awk")
    def test_filtro_borra_solo_los_failed_mas_viejos_que_el_corte(self):
        script = next(d for d in self.docs if d["kind"] == "ConfigMap")["data"]["limpiar.sh"]
        linea = [l for l in script.splitlines() if "| awk" in l][0]
        programa = re.search(r"'(NF==2[^']*)'", linea).group(1)
        entrada = "viejo-error 2026-12-04T10:00:00Z\nreciente-error 2026-12-05T12:20:00Z\nlinea-vacia\n"
        corte = "2026-12-05T12:00:00Z"
        resultado = subprocess.run(["awk", "-v", f"c={corte}", programa], input=entrada,
                                   capture_output=True, text=True, check=True)
        self.assertEqual(resultado.stdout.split(), ["viejo-error"])

    @unittest.skipUnless(shutil.which("sh") and shutil.which("awk"), "requiere sh y awk")
    def test_un_fallo_del_listado_hace_fallar_el_job(self):
        script = next(d for d in self.docs if d["kind"] == "ConfigMap")["data"]["limpiar.sh"]
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "limpiar.sh"
            ruta.write_text(script, encoding="utf-8")
            kubectl = Path(tmp) / "kubectl"
            kubectl.write_text("#!/bin/sh\necho 'forbidden' >&2\nexit 1\n", encoding="utf-8")
            kubectl.chmod(0o755)
            entorno = {"PATH": f"{tmp}:/usr/bin:/bin", "NAMESPACES": "omega-system"}
            resultado = subprocess.run(["sh", str(ruta)], env=entorno, capture_output=True, text=True)
            self.assertNotEqual(resultado.returncode, 0)

    def test_el_script_es_sintaxis_valida(self):
        script = next(d for d in self.docs if d["kind"] == "ConfigMap")["data"]["limpiar.sh"]
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
            f.write(script)
        self.assertEqual(subprocess.run(["sh", "-n", f.name]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
