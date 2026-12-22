"""Red del Worker hacia el Core para las pruebas curl: solo ese flujo, sin abrir egress general."""
import unittest
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[1]
BASE = RAIZ / "infra/k8s/omega-system"


def documentos(ruta):
    return [d for d in yaml.safe_load_all(ruta.read_text(encoding="utf-8")) if d]


def politicas(ruta, namespace):
    return {d["metadata"]["name"]: d for d in documentos(ruta)
            if d["kind"] == "NetworkPolicy" and d["metadata"]["namespace"] == namespace}


def comprobar(caso, politicas_worker, namespace):
    ingreso = politicas_worker["allow-worker-to-core"]["spec"]
    caso.assertEqual(ingreso["policyTypes"], ["Ingress"])
    caso.assertEqual(ingreso["podSelector"], {"matchLabels": {"app": "omega-core"}})
    (regla,) = ingreso["ingress"]
    caso.assertEqual(regla["from"], [{"podSelector": {"matchLabels": {"app": "omega-worker"}}}])
    caso.assertEqual([(p["protocol"], p["port"]) for p in regla["ports"]], [("TCP", 8080)])
    salida = politicas_worker["omega-worker-to-core"]["spec"]
    caso.assertEqual(salida["policyTypes"], ["Egress"])
    caso.assertEqual(salida["podSelector"], {"matchLabels": {"app": "omega-worker"}})
    (regla,) = salida["egress"]
    caso.assertEqual(regla["to"], [{"podSelector": {"matchLabels": {"app": "omega-core"}}}])  # sin ipBlock ni namespaces
    caso.assertEqual([(p["protocol"], p["port"]) for p in regla["ports"]], [("TCP", 8080)])


class RedKubernetesTest(unittest.TestCase):
    def test_la_base_permite_solo_worker_a_core_en_8080(self):
        comprobar(self, politicas(BASE / "worker-core-red.yaml", "omega-system"), "omega-system")

    def test_la_base_la_incluye_y_la_politica_por_defecto_sigue_cerrada(self):
        self.assertIn("worker-core-red.yaml", yaml.safe_load((BASE / "kustomization.yaml").read_text())["resources"])
        denegar = politicas(BASE / "network-policy.yaml", "omega-system")["default-deny"]["spec"]
        self.assertEqual((denegar["podSelector"], denegar["policyTypes"]), ({}, ["Ingress", "Egress"]))

    def test_ninguna_regla_nueva_abre_egress_general(self):
        for politica in politicas(BASE / "worker-core-red.yaml", "omega-system").values():
            texto = yaml.safe_dump(politica)
            self.assertNotIn("ipBlock", texto)
            self.assertNotIn("0.0.0.0/0", texto)
            for regla in politica["spec"].get("egress", []):
                self.assertTrue(regla.get("to") and regla.get("ports"))

    def test_el_overlay_corporativo_hereda_la_base(self):
        recursos = yaml.safe_load((RAIZ / "infra/overlays/corporativo/kustomization.yaml").read_text())["resources"]
        self.assertIn("../../k8s/omega-system", recursos)

    def test_el_overlay_desa_trae_las_mismas_reglas_en_su_namespace(self):
        desa = politicas(RAIZ / "infra/overlays/desa/omega-desa.yaml", "omega-system-desa")
        comprobar(self, desa, "omega-system-desa")


class RedComposeTest(unittest.TestCase):
    def setUp(self):
        self.compose = yaml.safe_load((RAIZ / "docker/compose.yaml").read_text(encoding="utf-8"))

    def redes(self, servicio):
        return set(self.compose["services"][servicio]["networks"])

    def test_el_worker_llega_al_core_por_una_red_interna_comun(self):
        comunes = self.redes("worker") & self.redes("core")
        self.assertTrue(comunes)
        for red in comunes:
            self.assertTrue(self.compose["networks"][red].get("internal"), red)
        self.assertEqual(self.compose["services"]["worker"]["environment"]["OMEGA_CORE_URL"], "http://core:8080")

    def test_el_core_no_alcanza_al_proxy_del_socket_de_docker(self):
        self.assertFalse(self.redes("core") & self.redes("docker-proxy"))
        self.assertEqual(self.redes("docker-proxy"), {"control"})


if __name__ == "__main__":
    unittest.main()
