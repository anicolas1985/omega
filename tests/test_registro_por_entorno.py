"""#443: el registro de imágenes tiene un valor por entorno y todos los lugares que lo repiten coinciden.

Argo CD despliega los manifiestos tal cual están en Git (main a producción, desa a desarrollo), así que el valor
tiene que figurar escrito en ellos. Esta prueba fija dónde y cuántas veces, y que todos digan lo mismo: si no, la
política de admisión rechazaría pods del registro real. Cambiar de registro es cambiar estos valores a la vez
(ver docs/MIGRAR_REGISTRO.md, "Cambiar el registro").
"""
import re
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
PROPIO = "ghcr.io/anicolas1985/omega"

# Producción (main): archivo -> veces que aparece el literal.
PRODUCCION = {
    "infra/k8s/omega-system/deployment.yaml": 5,  # 3 referencias por digest y 2 valores OMEGA_REGISTRY
    "infra/k8s/omega-exec/job-admission.yaml": 1,
    "infra/k8s/omega-exec/bases-admission.yaml": 1,
    "ops/cosign/omega-propias.yaml": 1,  # glob de la ClusterImagePolicy
}
# Desarrollo (desa): overlay renderizado por ops/desa/generar-overlay-desa.py a partir de la base de producción.
DESARROLLO = {"infra/overlays/desa/omega-desa.yaml": 7}
# Corporativo: el nombre base que el overlay reemplaza con el valor único de omega-entorno.
CORPORATIVO = {"infra/overlays/corporativo/kustomization.yaml": 1}

REGISTRO = r"(?:[a-z0-9.-]+(?::[0-9]+)?)(?:/[a-z0-9._-]+)+?"


def _leer(ruta):
    return (RAIZ / ruta).read_text()


def _registros(texto, incluir_cosign=False):
    """Todos los registros que declara un manifiesto, sin repetir el literal."""
    encontrados = set(re.findall(r"name: OMEGA_REGISTRY\s*\n\s*value: (\S+)", texto))
    encontrados |= {m for m in re.findall(r"(" + REGISTRO + r")/omega-backend@sha256:[0-9a-f]{64}", texto)}
    encontrados |= set(re.findall(r"name: registry\s*\n\s*expression: \"?'+([^'\"]+)'+\"?", texto))
    encontrados |= set(re.findall(r"- expression: '+([^']+)'+\s*\n\s*name: registry", texto))
    if incluir_cosign:
        encontrados |= set(re.findall(r'glob: "([^"]+)/\*\*"', texto))
    return encontrados


class RegistroPorEntorno(unittest.TestCase):
    def test_el_literal_solo_esta_donde_se_espera_y_cuantas_veces(self):
        for lugares in (PRODUCCION, DESARROLLO, CORPORATIVO):
            for ruta, veces in lugares.items():
                self.assertEqual(_leer(ruta).count(PROPIO), veces, ruta)

    def test_produccion_usa_un_solo_registro_en_manifiestos_politicas_y_cosign(self):
        registros = set()
        for ruta in PRODUCCION:
            encontrados = _registros(_leer(ruta), incluir_cosign=True)
            self.assertTrue(encontrados, ruta)
            registros |= encontrados
        self.assertEqual(registros, {PROPIO})

    def test_desarrollo_usa_un_solo_registro_y_el_mismo_que_produccion(self):
        self.assertEqual(_registros(_leer("infra/overlays/desa/omega-desa.yaml")), {PROPIO})

    def test_las_dos_politicas_de_admision_fijan_el_registro_de_los_manifiestos(self):
        base = _registros(_leer("infra/k8s/omega-system/deployment.yaml"))
        for ruta in ("job-admission.yaml", "bases-admission.yaml"):
            self.assertEqual(_registros(_leer("infra/k8s/omega-exec/" + ruta)), base, ruta)

    def test_el_overlay_corporativo_toma_el_registro_de_un_solo_valor(self):
        texto = _leer("infra/overlays/corporativo/kustomization.yaml")
        self.assertEqual(len(re.findall(r"^\s*- OMEGA_REGISTRY=", texto, re.M)), 1)
        self.assertIn("data.OMEGA_REGISTRY", texto)


if __name__ == "__main__":
    unittest.main()
