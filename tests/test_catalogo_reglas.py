"""El catálogo de reglas versionado coincide con los YAML de los motores."""
import unittest

import yaml

from omega import catalogo_reglas


class CatalogoDeReglas(unittest.TestCase):
    def test_el_json_versionado_coincide_con_los_yaml(self):
        self.assertEqual(catalogo_reglas.ARCHIVO.read_text(encoding="utf-8"), catalogo_reglas.texto(catalogo_reglas.generar()),
                         "Una regla cambió: regenerá con " + catalogo_reglas.COMANDO)
        self.assertEqual(catalogo_reglas.main(["--verificar"]), 0)

    def test_cubre_todas_las_reglas_de_los_yaml_con_ids_unicos(self):
        ids = [r["id"] for a in catalogo_reglas.archivos()
               for r in yaml.safe_load(a.read_text(encoding="utf-8"))["rules"]]
        catalogo = catalogo_reglas.cargar()["reglas"]
        self.assertEqual(len(catalogo), len(ids))
        self.assertEqual(len(set(ids)), len(ids), "id de regla repetido entre los YAML")
        self.assertEqual({r["id"] for r in catalogo}, set(ids))

    def test_las_reglas_con_omega_estado_tienen_un_estado_defecto_valido(self):
        for r in catalogo_reglas.cargar()["reglas"]:
            if r["estado_defecto"] is not None:
                self.assertIn(r["estado_defecto"], catalogo_reglas.ESTADOS, r["id"])
                self.assertIn(r["omega_severidad"], catalogo_reglas.SEVERIDADES, r["id"])

    def test_las_heredadas_y_las_ruidosas_quedan_marcadas(self):
        por_id = catalogo_reglas.cargar()["por_id"]
        self.assertIsNone(por_id["omega-poc-python-eval"]["estado_defecto"])
        self.assertEqual(por_id["omega-poc-python-eval"]["motor"], "semgrep")
        ruidosa = por_id["omega-ruidoso-java-parametro-publico-sql"]
        self.assertTrue(ruidosa["ruidosa"] and ruidosa["taint"] and ruidosa["motor"] == "semgrep")
        self.assertEqual(por_id["omega-flujo-java-sqli"]["motor"], "opengrep")
        self.assertTrue(por_id["omega-flujo-java-sqli"]["taint"])

    def test_resuelve_el_rule_id_con_prefijo_de_directorio(self):
        for ruleid in ("omega-poc-python-eval", "reglas.omega-poc-python-eval", "salida.omega-poc-python-eval"):
            self.assertEqual(catalogo_reglas.regla_de(ruleid)["id"], "omega-poc-python-eval", ruleid)
        self.assertEqual(catalogo_reglas.regla_de("reglas.owasp.ogr-python-eval-detected")["id"], "ogr-python-eval-detected")
        for ajeno in ("app.reglas.omega-poc-python-eval", "otra.omega-poc-python-eval", "reglas.owasp.omega-poc-python-eval.x"):
            self.assertIsNone(catalogo_reglas.regla_de(ajeno), ajeno)
        self.assertIsNone(catalogo_reglas.regla_de("no-existe"))
        self.assertIsNone(catalogo_reglas.regla_de("x.omega-poc-python-eval-otra"))

    def test_las_categorias_separan_top10_y_llm(self):
        categorias = {c["codigo"] for c in catalogo_reglas.cargar()["categorias"]}
        self.assertTrue({"A03:2021", "LLM01:2025"} <= categorias)
        for r in catalogo_reglas.cargar()["reglas"]:
            self.assertTrue(all(c.startswith("A") for c in r["owasp"]), r["id"])
            self.assertTrue(all(c.startswith("LLM") for c in r["owasp_llm"]), r["id"])


if __name__ == "__main__":
    unittest.main()
