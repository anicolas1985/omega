import unittest

from omega.web import deteccion, source


def ids(rutas):
    perfil = deteccion.detectar(rutas, {})
    return {c["id"] for c in source.plan(perfil, rutas, None)["checks"]}


class ControlesAplicables(unittest.TestCase):
    def test_sin_codigo_ni_iac_no_aparecen_reglas_de_datos_ni_iac(self):
        controles = ids(["README.md", "notas.txt"])
        self.assertNotIn("data-rules", controles)
        self.assertNotIn("iac", controles)

    def test_con_codigo_y_dockerfile_aparecen(self):
        controles = ids(["app/main.py", "Dockerfile"])
        self.assertIn("data-rules", controles)
        self.assertIn("iac", controles)


if __name__ == "__main__":
    unittest.main()
