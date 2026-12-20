import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ops" / "omega"))
import verificar_firmas as vf  # noqa: E402
from omega import config  # noqa: E402

DIG = "sha256:" + "a" * 64


class VerificarFirmas(unittest.TestCase):
    def test_politica_del_repo_resuelve_todas_las_imagenes(self):
        filas = vf.evaluar(vf.referencias(), json.loads(vf.POLITICA.read_text()))
        self.assertTrue(filas)
        self.assertEqual([f for f in filas if f["estado"] in ("sin_politica", "firma_invalida")], [])

    def test_imagen_nueva_sin_politica_se_marca(self):
        filas = vf.evaluar({f"ghcr.io/otro/x@{DIG}": "ghcr.io/otro/x"}, {"politica": [], "sobre_base_oficial": []})
        self.assertEqual(filas[0]["estado"], "sin_politica")

    def test_firmada_valida_e_invalida(self):
        pol = {"politica": [{"imagen": "ghcr.io/otro/x", "identidad_regex": "^id$", "emisor": "https://e"}]}
        ref = {f"ghcr.io/otro/x@{DIG}": "ghcr.io/otro/x"}
        self.assertEqual(vf.evaluar(ref, pol, lambda *a: (True, ""))[0]["estado"], "verificada")
        self.assertEqual(vf.evaluar(ref, pol, lambda *a: (False, "no coincide"))[0]["estado"], "firma_invalida")

    def test_propias_no_se_verifican_sin_la_opcion(self):
        ref = {f"{config.REGISTRY}/omega-v2-x@{DIG}": f"{config.REGISTRY}/omega-v2-x"}
        self.assertEqual(vf.evaluar(ref, {}, lambda *a: self.fail("no debe llamar a cosign"))[0]["estado"], "propia")

    def test_propias_con_placeholder_se_verifican_en_el_registro_vigente(self):
        politica = json.loads(vf.POLITICA.read_text())
        nombre = f"{config.DEFAULT_REGISTRY}/omega-v2-x"
        llamadas = []
        verificar = lambda ref, ident, emisor: (llamadas.append((ref, ident, emisor)) or (ref.endswith(DIG), ""))
        with patch.object(config, "REGISTRY", "ghcr.io/org/omega"):
            filas = vf.evaluar({f"{nombre}@{DIG}": nombre}, politica, verificar, propias=True)
            otra = vf.evaluar({f"{nombre}@sha256:{'b' * 64}": nombre}, politica, verificar, propias=True)
        self.assertEqual(filas[0]["estado"], "verificada")
        self.assertEqual(otra[0]["estado"], "firma_invalida")
        self.assertEqual(llamadas[0][0], f"ghcr.io/org/omega/omega-v2-x@{DIG}")
        propio = llamadas[0][1].lstrip("^").replace("\\.", ".") + "omega-dast-imagen.yml@refs/heads/desa"
        self.assertRegex(propio, llamadas[0][1])
        self.assertNotRegex("https://github.com/otro/omega/.github/workflows/x.yml@refs/heads/desa", llamadas[0][1])
        self.assertEqual(llamadas[0][2], "https://token.actions.githubusercontent.com")

    def test_el_lock_de_motores_adicionales_entra_en_la_verificacion(self):
        lock = json.loads((vf.RAIZ / "omega" / "extended_lock.json").read_text())
        self.assertTrue(set(lock.values()) <= set(vf.referencias()))

    def test_normaliza_etiqueta_y_biblioteca(self):
        self.assertEqual(vf._normalizar("python:3.12-slim"), "docker.io/library/python")
        self.assertEqual(vf._normalizar("aquasec/trivy"), "docker.io/aquasec/trivy")


if __name__ == "__main__":
    unittest.main()
