"""La política de salida de dependencias solo permite los hosts de omega/dependencias.py, por TLS."""
import unittest
from pathlib import Path

import yaml

from omega import dependencias

RAIZ = Path(__file__).resolve().parents[1] / "infra" / "k8s" / "omega-exec"


class PoliticaDependencias(unittest.TestCase):
    def setUp(self):
        self.doc = yaml.safe_load((RAIZ / "deps-egress-policy.yaml").read_text(encoding="utf-8"))

    def test_los_hosts_coinciden_con_la_allowlist_del_codigo(self):
        esperados = {h for hosts in dependencias.HOSTS.values() for h in hosts}
        egress = self.doc["spec"]["egress"]
        fqdn = {r["matchName"] for regla in egress for r in regla.get("toFQDNs", [])}
        dns = {r["matchName"] for regla in egress for p in regla.get("toPorts", [])
               for r in p.get("rules", {}).get("dns", [])}
        self.assertEqual(fqdn, esperados)
        self.assertEqual(dns, esperados)

    def test_solo_tls_y_solo_para_el_rol_de_dependencias(self):
        self.assertEqual(self.doc["spec"]["endpointSelector"]["matchLabels"], {"omega-role": "dependencias"})
        for regla in self.doc["spec"]["egress"]:
            for p in regla.get("toPorts", []):
                for port in p["ports"]:
                    self.assertIn(port["port"], {"53", "443"})

    def test_queda_incluida_en_el_kustomization(self):
        kustom = yaml.safe_load((RAIZ / "kustomization.yaml").read_text(encoding="utf-8"))
        self.assertIn("deps-egress-policy.yaml", kustom["resources"])


if __name__ == "__main__":
    unittest.main()
