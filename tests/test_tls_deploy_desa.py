"""Configuración ACME optativa de DESA, sin clúster ni llamadas a Let's Encrypt."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

import yaml


RAIZ = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("overlay_desa", RAIZ / "ops/desa/generar-overlay-desa.py")
overlay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(overlay)

DIRECTO = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  annotations:
    traefik.ingress.kubernetes.io/router.entrypoints: desa
  name: omega
  namespace: omega-system-desa
spec:
  rules:
  - http:
      paths: []
  tls:
  - secretName: omega-tls
"""
BASE = DIRECTO + overlay.RUTA_COMPARTIDA
CONFIG = {"host": "omega-desa.pruebas.empresa.net", "cluster_issuer": "letsencrypt-dns",
          "activar_en_ingress": False}


class TLSDesa(unittest.TestCase):
    def test_sin_config_preserva_manifiesto_exacto(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = overlay.cargar_acme(Path(tmp) / "tls-acme.json")
        self.assertIsNone(config)
        self.assertEqual(overlay.configurar_acme(BASE, config), BASE)

    def test_emite_sin_cambiar_ingress_hasta_activacion(self):
        resultado = overlay.configurar_acme(BASE, CONFIG)
        directo, compartido, cert = list(yaml.safe_load_all(resultado))
        self.assertEqual(directo, yaml.safe_load(DIRECTO))
        self.assertEqual(compartido, yaml.safe_load(overlay.RUTA_COMPARTIDA))
        self.assertEqual(cert["kind"], "Certificate")
        self.assertEqual(cert["metadata"]["namespace"], "omega-system-desa")
        self.assertEqual(cert["spec"]["secretName"], "omega-tls-acme")
        self.assertEqual(cert["spec"]["dnsNames"], [CONFIG["host"]])
        self.assertEqual(cert["spec"]["issuerRef"],
                         {"group": "cert-manager.io", "kind": "ClusterIssuer", "name": "letsencrypt-dns"})
        self.assertEqual(cert["spec"]["privateKey"]["rotationPolicy"], "Always")

    def test_activa_solo_el_ingress_directo(self):
        config = dict(CONFIG, activar_en_ingress=True)
        directo, compartido, cert = list(yaml.safe_load_all(overlay.configurar_acme(BASE, config)))
        self.assertEqual(compartido, yaml.safe_load(overlay.RUTA_COMPARTIDA))
        self.assertEqual(directo["metadata"], yaml.safe_load(DIRECTO)["metadata"])
        self.assertEqual(directo["spec"]["rules"][0], {"host": CONFIG["host"], "http": {"paths": []}})
        self.assertEqual(directo["spec"]["tls"], [{"hosts": [CONFIG["host"]], "secretName": cert["spec"]["secretName"]}])

    def test_no_aplica_si_el_ingress_esperado_no_existe(self):
        with self.assertRaisesRegex(ValueError, "exactamente un Ingress"):
            overlay.configurar_acme(overlay.RUTA_COMPARTIDA, dict(CONFIG, activar_en_ingress=True))

    def test_valida_fqdn_issuer_y_modo_antes_de_generar(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "tls-acme.json"
            ruta.write_text(json.dumps(CONFIG))
            self.assertEqual(overlay.cargar_acme(ruta), CONFIG)
            for cambio in ({"host": "192.168.1.12"}, {"host": "127.0.0.1"}, {"host": "https://a.com"},
                           {"host": "a.net:8443"}, {"host": "*.empresa.net"}, {"host": "omega.local"},
                           {"host": "omega.example.com"}, {"host": "omega\n---"}, {"host": "omega"},
                           {"cluster_issuer": "bad/issuer"}, {"activar_en_ingress": "false"}):
                with self.subTest(cambio=cambio):
                    ruta.write_text(json.dumps({**CONFIG, **cambio}))
                    with self.assertRaises(ValueError):
                        overlay.cargar_acme(ruta)
