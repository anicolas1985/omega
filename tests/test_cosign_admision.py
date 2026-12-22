"""La política de admisión Cosign tiene que coincidir con el registro de los Jobs y con el firmante de CI."""
import json
import re
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

RAIZ = Path(__file__).resolve().parents[1]


@unittest.skipUnless(yaml, "requiere PyYAML")
class PoliticaCosign(unittest.TestCase):
    def setUp(self):
        self.cip = yaml.safe_load((RAIZ / "ops/cosign/omega-propias.yaml").read_text())
        self.app = [d for d in yaml.safe_load_all((RAIZ / "ops/argocd/apps/cosign-admision.yaml").read_text())
                    if d["kind"] == "Application"][0]

    def test_mismo_registro_que_la_admision_de_jobs(self):
        admision = (RAIZ / "infra/k8s/omega-exec/job-admission.yaml").read_text()
        registro = re.search(r"name: registry\s+expression: \"'([^']+)'\"", admision).group(1)
        self.assertEqual([i["glob"] for i in self.cip["spec"]["images"]], [registro + "/**"])

    def test_misma_identidad_que_firmas_json(self):
        propias = json.loads((RAIZ / "ops/omega/firmas.json").read_text())["propias"]
        identidades = [i for a in self.cip["spec"]["authorities"] for i in a["keyless"]["identities"]]
        self.assertEqual(identidades, [{"issuer": propias["emisor"], "subjectRegExp": propias["identidad_regex"]}])

    def test_solo_los_namespaces_de_ejecucion_y_sin_bloquear_imagenes_ajenas(self):
        chart = self.app["spec"]["sources"][0]
        self.assertRegex(chart["targetRevision"], r"^[0-9a-f]{40}$")  # fijado por commit, no por tag
        webhook = chart["helm"]["valuesObject"]["webhook"]
        self.assertEqual(webhook["namespaceSelector"]["matchExpressions"][0]["values"], ["omega-exec", "omega-exec-desa"])
        self.assertEqual(webhook["configData"]["no-match-policy"], "warn")


if __name__ == "__main__":
    unittest.main()
