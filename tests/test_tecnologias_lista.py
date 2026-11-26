import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from omega_v2 import data
from omega_v2.v3 import deteccion, source


class OpcionesCerradas(unittest.TestCase):
    def test_la_lista_cubre_lo_que_detecta_omega(self):
        rutas = ["Dockerfile", "infra/main.tf", "chart/Chart.yaml", ".github/workflows/ci.yml",
                 "app/Main.java", "app/index.ts", "infra/main.bicep", "serverless.yml", "api/openapi.yaml",
                 "deploy/k8s.yaml", "ansible/site.yml", ".gitlab-ci.yml"]
        cabeceras = {"api/openapi.yaml": "openapi: 3.0.0\n", "deploy/k8s.yaml": "apiVersion: v1\nkind: Deployment\n"}
        resultado = deteccion.detectar(rutas, cabeceras)
        self.assertLessEqual(set(resultado.lenguajes), set(deteccion.OPCIONES["lenguajes"]))
        self.assertLessEqual(set(resultado.tecnologias), set(deteccion.OPCIONES["tecnologias"]))
        self.assertLessEqual(set(resultado.marcos_iac), set(deteccion.OPCIONES["marcos_iac"]))

    def test_revise_rechaza_valores_fuera_de_la_lista(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("app.py", "print(1)")
            ruta = data.temp_input()
            ruta.write_bytes(buf.getvalue())
            src = data.store_file(ruta)
            with self.assertRaises(ValueError):
                source.revise({"input_id": src, "lenguajes": ["cobol2000"], "tecnologias": [], "marcos_iac": []})
            with self.assertRaises(ValueError):
                source.revise({"input_id": src, "lenguajes": [], "tecnologias": ["maven;rm"], "marcos_iac": []})

    def test_revise_normaliza_a_minusculas(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("app.py", "print(1)")
            ruta = data.temp_input()
            ruta.write_bytes(buf.getvalue())
            src = data.store_file(ruta)
            perfil = source.revise({"input_id": src, "lenguajes": ["Python"], "tecnologias": ["Docker"], "marcos_iac": []})
            self.assertIn("python", perfil["profile"]["lenguajes"])
            self.assertIn("docker", perfil["profile"]["tecnologias"])
            self.assertIn("opciones", perfil)


if __name__ == "__main__":
    unittest.main()
