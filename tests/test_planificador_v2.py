"""Pruebas de dependencias y ejecución de OMEGA v2; no requieren Docker."""
import threading
import time
import unittest

from escaner.planificador_v2 import Plan, Resultado, Tarea, ejecutar_plan


class Contrato(unittest.TestCase):
    def test_dependencia_sobre_artefacto(self):
        plan = Plan([Tarea("cdxgen", "cdxgen", produce=("sbom",)),
                     Tarea("trivy-sca", "trivy", consume=("sbom",)),
                     Tarea("semgrep", "semgrep")])
        orden = []

        def motor(t, insumos):
            orden.append(t.id)
            if t.id == "cdxgen":
                return Resultado("succeeded", {"sbom": "sbom.cdx.json"})
            if t.id == "trivy-sca":
                self.assertEqual(insumos, {"sbom": "sbom.cdx.json"})
            return Resultado("succeeded")

        estados = ejecutar_plan(plan, motor, paralelo=1)
        self.assertLess(orden.index("cdxgen"), orden.index("trivy-sca"))
        self.assertEqual(estados["trivy-sca"].estado, "succeeded")

    def test_falla_cdxgen_bloquea_solo_consumidor(self):
        plan = Plan([Tarea("cdxgen", "cdxgen", produce=("sbom",)),
                     Tarea("trivy-sca", "trivy", consume=("sbom",)),
                     Tarea("grype", "grype")])
        invocados = []

        def motor(t, _):
            invocados.append(t.id)
            return Resultado("failed", motivo="error") if t.id == "cdxgen" else Resultado("succeeded")

        resultados = ejecutar_plan(plan, motor, paralelo=2)
        self.assertNotIn("trivy-sca", invocados)
        self.assertIn("grype", invocados)
        self.assertEqual(resultados["trivy-sca"].estado, "blocked")

    def test_salida_parcial_con_artefacto_valido(self):
        plan = Plan([Tarea("cdxgen", "cdxgen", produce=("sbom", "cbom")),
                     Tarea("trivy", "trivy", consume=("sbom",))])
        resultados = ejecutar_plan(plan, lambda t, _: Resultado("partial", {"sbom": "sbom.json"})
                                   if t.id == "cdxgen" else Resultado("succeeded"))
        self.assertEqual(resultados["trivy"].estado, "succeeded")

    def test_exito_no_oculta_artefacto_faltante(self):
        plan = Plan([Tarea("generador", "cdxgen", produce=("sbom",)),
                     Tarea("consumidor", "trivy", consume=("sbom",))])
        resultados = ejecutar_plan(plan, lambda *_: Resultado("succeeded"))
        self.assertEqual(resultados["generador"].estado, "partial")
        self.assertEqual(resultados["consumidor"].estado, "blocked")

    def test_orden_bearer_dataflow_aun_con_fallo(self):
        plan = Plan([Tarea("bearer", "bearer", exclusivo=("bearer-cache",), prioridad=3),
                     Tarea("bearer-dataflow", "bearer", despues=("bearer",), exclusivo=("bearer-cache",)),
                     Tarea("semgrep", "semgrep")])
        orden = []
        mutex = threading.Lock()

        def motor(t, _):
            with mutex:
                orden.append((t.id, "inicio"))
            time.sleep(.01)
            with mutex:
                orden.append((t.id, "fin"))
            return Resultado("failed") if t.id == "bearer" else Resultado("succeeded")

        resultados = ejecutar_plan(plan, motor)
        self.assertEqual(resultados["bearer-dataflow"].estado, "succeeded")
        self.assertLess(orden.index(("bearer", "fin")), orden.index(("bearer-dataflow", "inicio")))

    def test_mutex_tareas_sin_precedencia(self):
        plan = Plan([Tarea("a", "engine", exclusivo=("cache",)), Tarea("b", "engine", exclusivo=("cache",))])
        en_uso, pico = 0, 0
        guard = threading.Lock()

        def motor(t, _):
            nonlocal en_uso, pico
            with guard:
                en_uso += 1
                pico = max(pico, en_uso)
            time.sleep(.025)
            with guard:
                en_uso -= 1
            return Resultado("succeeded")

        ejecutar_plan(plan, motor, paralelo=4)
        self.assertEqual(pico, 1)

    def test_no_aplicable_y_base_faltante(self):
        plan = Plan([Tarea("zizmor", "zizmor", aplicable=False),
                     Tarea("osv", "osv", bases=("osv-db",))])
        resultados = ejecutar_plan(plan, lambda *_: self.fail("no debe ejecutarse"))
        self.assertEqual(resultados["zizmor"].estado, "not_applicable")
        self.assertEqual(resultados["osv"].estado, "blocked")

    def test_ciclo_prohibido(self):
        with self.assertRaisesRegex(ValueError, "ciclo"):
            Plan([Tarea("a", "a", despues=("b",)), Tarea("b", "b", despues=("a",))])

    def test_productor_duplicado_y_fantasma(self):
        with self.assertRaisesRegex(ValueError, "sin productor"):
            Plan([Tarea("a", "a", consume=("fantasma",))])
        with self.assertRaisesRegex(ValueError, "dos productores"):
            Plan([Tarea("a", "a", produce=("sbom",)), Tarea("b", "b", produce=("sbom",))])

    def test_no_admite_resultados_no_declarados(self):
        plan = Plan([Tarea("a", "a")])
        r = ejecutar_plan(plan, lambda *_: Resultado("succeeded", {"inesperado": "/tmp/a"}))
        self.assertEqual(r["a"].estado, "failed")

    def test_excepcion_no_expone_secretos(self):
        plan = Plan([Tarea("a", "a")])
        eventos = []
        def fallar(*_):
            raise RuntimeError("TOKEN-SECRETO-123")
        r = ejecutar_plan(plan, fallar, evento=eventos.append)
        self.assertEqual(r["a"].estado, "failed")
        self.assertNotIn("TOKEN-SECRETO-123", str(eventos))

    def test_entrada_externa_validada(self):
        plan = Plan([Tarea("a", "a", consume=("repo",))], entradas=("repo",))
        with self.assertRaises(ValueError):
            ejecutar_plan(plan, lambda *_: Resultado("succeeded"))
        r = ejecutar_plan(plan, lambda t, x: Resultado("succeeded")
                          if x["repo"] == "sha256:abc" else Resultado("failed"),
                          entradas={"repo": "sha256:abc"})
        self.assertEqual(r["a"].estado, "succeeded")

    def test_eventos_con_hora(self):
        plan = Plan([Tarea("a", "a"), Tarea("b", "b", despues=("a",))])
        eventos = []
        ejecutar_plan(plan, lambda *_: Resultado("succeeded"), evento=eventos.append)
        self.assertEqual([(e.tarea_id, e.estado) for e in eventos],
                         [("a", "running"), ("a", "succeeded"), ("b", "running"), ("b", "succeeded")])
        self.assertTrue(all(e.instante_utc for e in eventos))


if __name__ == "__main__":
    unittest.main()
