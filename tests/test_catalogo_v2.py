import unittest

from escaner.catalogo_v2 import crear_plan_desde_carriles
from escaner.planificador_v2 import Resultado, ejecutar_plan


class CatalogoV2(unittest.TestCase):
    def test_trivy_distintas_tareas_misma_imagen(self):
        p = crear_plan_desde_carriles(["cdxgen", "trivy-fs", "grype"], frozenset({"sca", "secretos"}))
        self.assertEqual(p.por_id["trivy-sca"].motor, "trivy")
        self.assertEqual(p.por_id["trivy-fs"].motor, "trivy")
        self.assertEqual(p.dependencias["trivy-sca"], {"cdxgen"})
        self.assertEqual(p.dependencias["trivy-fs"], frozenset())

    def test_bearer_dataflow_orden_sin_insumo_obligatorio(self):
        p = crear_plan_desde_carriles(["bearer", "semgrep"], frozenset({"sast", "flujo"}))
        self.assertEqual(p.dependencias["bearer-dataflow"], {"bearer"})
        self.assertEqual(p.por_id["bearer"].exclusivo, ("bearer-rules",))
        self.assertEqual(p.por_id["bearer-dataflow"].consume, ())

    def test_capacidades_y_bases(self):
        p = crear_plan_desde_carriles(["cdxgen", "checkov", "osv"], frozenset({"cbom", "sca", "iac"}))
        self.assertEqual(p.por_id["cdxgen"].produce, ("sbom", "cbom"))
        self.assertEqual(p.por_id["osv"].bases, ("osv-db",))

    def test_falla_productor_no_impide_restantes(self):
        p = crear_plan_desde_carriles(["cdxgen", "osv", "checkov"], frozenset({"sca", "iac"}))
        ejecutadas = []

        def ejecutar(t, _):
            ejecutadas.append(t.id)
            return (Resultado("failed") if t.id == "cdxgen" else
                    Resultado("succeeded", {a: a + ".json" for a in t.produce}))

        r = ejecutar_plan(p, ejecutar, bases_disponibles=frozenset({"osv-db", "trivy-db"}))
        self.assertEqual(r["trivy-sca"].estado, "blocked")
        self.assertEqual(r["checkov"].estado, "succeeded")
        self.assertEqual(r["osv"].estado, "succeeded")

    def test_rechazo_de_motor_desconocido_o_sin_sca(self):
        with self.assertRaisesRegex(ValueError, "sin adaptador"):
            crear_plan_desde_carriles(["otro"], frozenset({"sast"}))
        with self.assertRaisesRegex(ValueError, "requiere"):
            crear_plan_desde_carriles(["grype"], frozenset({"sca"}))


if __name__ == "__main__":
    unittest.main()
