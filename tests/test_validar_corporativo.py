"""Validador estático del overlay corporativo, con recursos mínimos y sin kubectl."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

import yaml

RUTA = Path(__file__).resolve().parents[1] / "ops" / "omega" / "validar_corporativo.py"
spec = importlib.util.spec_from_file_location("validar_corporativo", RUTA)
validador = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validador)

REGISTRO = "registro.empresa.net/omega"
IMAGEN = REGISTRO + "/omega-v2-backend@sha256:" + "a" * 64
HOST, GITLAB = "omega.empresa.net", "gitlab.empresa.net"


def recursos(proxies):
    datos = {"OMEGA_PROFILE": "production", "OMEGA_STORAGE_CLASS": "bloque-rwo",
             "OMEGA_GITLAB_HOST": GITLAB, "OMEGA_PUBLIC_HOST": HOST, "OMEGA_REGISTRY": REGISTRO}
    if proxies is not None:
        datos["OMEGA_PROXIES_CONFIABLES"] = proxies

    def deployment(nombre, env):
        return {"kind": "Deployment", "metadata": {"name": "omega-v2-" + nombre}, "spec": {"template": {"spec": {
            "containers": [{"image": IMAGEN, "env": env, "envFrom": [{"configMapRef": {"name": "entorno"}}]}]}}}}

    def objeto(tipo, nombre, **spec):
        return {"kind": tipo, "metadata": {"name": nombre}, "spec": spec}

    destinos = [{"matchName": GITLAB}, {"matchName": "login.microsoftonline.com"}]
    return [
        {"kind": "ConfigMap", "metadata": {"name": "entorno"}, "data": datos},
        deployment("core", []), deployment("worker", [{"name": "OMEGA_IMAGE", "value": IMAGEN}]),
        objeto("PersistentVolumeClaim", "omega-v2-inputs", storageClassName="bloque-rwo"),
        objeto("PersistentVolumeClaim", "omega-v2-state", storageClassName="bloque-rwo"),
        objeto("CiliumNetworkPolicy", "omega-v2-core-inteligencia", egress=[
            {"toPorts": [{"rules": {"dns": destinos}}]}, {"toFQDNs": destinos}]),
        objeto("Ingress", "omega", tls=[{"hosts": [HOST]}], rules=[{"host": HOST, "http": {"paths": [
            {"path": "/", "pathType": "Exact"}, {"path": "/api", "pathType": "Prefix"},
            {"path": "/v3", "pathType": "Prefix"}]}}]),
        objeto("NetworkPolicy", "omega-desde-ingress"),
    ]


class ValidarCorporativo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.app = Path(cls.dir.name) / "app.yaml"
        cls.app.write_text(yaml.safe_dump({"spec": {"source": {
            "path": "infra/overlays/corporativo", "repoURL": "https://git.empresa.net/o/omega.git",
            "targetRevision": "b" * 40}}}))

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def validar(self, proxies, plantilla=False):
        validador.validar(recursos(proxies), plantilla, self.app)

    def test_exige_la_variable_definida_y_no_vacia(self):
        for valor in (None, "", " , "):
            for plantilla in (False, True):
                with self.subTest(valor=valor, plantilla=plantilla), self.assertRaises(SystemExit) as e:
                    self.validar(valor, plantilla)
                self.assertIn("Falta OMEGA_PROXIES_CONFIABLES", str(e.exception))

    def test_rechaza_valores_que_no_son_ip_ni_red(self):
        with self.assertRaises(SystemExit) as e:
            self.validar("ingress-nginx")
        self.assertIn("IP o redes CIDR", str(e.exception))

    def test_el_ejemplo_solo_se_admite_como_plantilla(self):
        self.validar("192.0.2.0/24", plantilla=True)
        with self.assertRaises(SystemExit) as e:
            self.validar("10.244.0.0/16, 192.0.2.0/24")
        self.assertIn("Reemplazá OMEGA_PROXIES_CONFIABLES", str(e.exception))

    def test_valor_real_pasa(self):
        self.validar("10.244.0.0/16")


if __name__ == "__main__":
    unittest.main()
