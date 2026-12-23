"""Un solo punto de acceso por entorno: prod en https://<host>/ y desa en https://<host>:8443/, sin /omega ni /desa/omega."""
import unittest
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[1]
PROHIBIDAS = ("/omega", "/desa/omega")


def documentos(ruta):
    return [d for d in yaml.safe_load_all((RAIZ / ruta).read_text(encoding="utf-8")) if d]


def rutas(ingress):
    return [p["path"] for r in ingress["spec"]["rules"] for p in r["http"]["paths"]]


def prefijos(deployments):
    return [e["value"] for d in deployments for c in d["spec"]["template"]["spec"]["containers"]
            for e in c.get("env", []) if e["name"] == "OMEGA_PREFIJO"]


class AccesoUnPunto(unittest.TestCase):
    def test_prod_no_expone_omega(self):
        docs = documentos("infra/k8s/omega-system/ingress.yaml")
        ingresos = [d for d in docs if d["kind"] == "Ingress"]
        omega = next(i for i in ingresos if i["metadata"]["name"] == "omega")
        self.assertEqual(rutas(omega), ["/", "/v3", "/api"])
        deployments = [d for d in documentos("infra/k8s/omega-system/deployment.yaml") if d["kind"] == "Deployment"]
        self.assertEqual(prefijos(deployments), [])

    def test_desa_no_expone_desa_omega(self):
        docs = documentos("infra/overlays/desa/omega-desa.yaml")
        ingresos = [d for d in docs if d["kind"] == "Ingress"]
        for ingreso in ingresos:
            for ruta in rutas(ingreso):
                self.assertFalse(ruta.startswith(PROHIBIDAS), (ingreso["metadata"]["name"], ruta))
        self.assertNotIn("omega-ruta-compartida", [i["metadata"]["name"] for i in ingresos])
        omega = next(i for i in ingresos if i["metadata"]["name"] == "omega")
        self.assertEqual(omega["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.entrypoints"], "desa")
        self.assertEqual(rutas(omega), ["/", "/v3", "/api"])
        self.assertEqual(prefijos([d for d in docs if d["kind"] == "Deployment"]), [])


if __name__ == "__main__":
    unittest.main()
