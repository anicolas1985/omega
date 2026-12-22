import unittest
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parents[1]


def documentos(ruta):
    return [d for d in yaml.safe_load_all((RAIZ / ruta).read_text()) if d]


class PruneSoloEnDesa(unittest.TestCase):
    def test_desa_tiene_prune_y_prod_no(self):
        desa = next(d for d in documentos("ops/argocd/apps/omega-desa.yaml") if d["kind"] == "ApplicationSet")
        self.assertIs(desa["spec"]["template"]["spec"]["syncPolicy"]["automated"]["prune"], True)
        prod = next(d for d in documentos("ops/omega/argocd-applicationset.yaml") if d["kind"] == "ApplicationSet")
        self.assertIs(prod["spec"]["template"]["spec"]["syncPolicy"]["automated"]["prune"], False)

    def test_ningun_pvc_de_desa_se_puede_borrar_por_prune(self):
        pvcs = [d for d in documentos("infra/overlays/desa/omega-desa.yaml") if d["kind"] == "PersistentVolumeClaim"]
        self.assertTrue(pvcs)
        for pvc in pvcs:
            self.assertIn("Prune=false", pvc["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-options", ""),
                          pvc["metadata"]["name"])

    def test_desa_no_versiona_namespaces_que_el_prune_pueda_borrar(self):
        self.assertFalse([d for d in documentos("infra/overlays/desa/omega-desa.yaml") if d["kind"] == "Namespace"])


if __name__ == "__main__":
    unittest.main()
