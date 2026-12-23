"""La imagen DAST: base fijada por digest y fuentes que existen en el repo."""
import re
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
DOCKERFILE = RAIZ / "motores" / "dast" / "Dockerfile"


class ImagenDast(unittest.TestCase):
    def setUp(self):
        self.texto = DOCKERFILE.read_text(encoding="utf-8")

    def test_la_base_queda_fijada_por_digest(self):
        base = re.search(r"^FROM (\S+)", self.texto, re.MULTILINE).group(1)
        self.assertRegex(base, r"@sha256:[0-9a-f]{64}$")
        self.assertNotIn("latest", base)

    def test_copia_solo_fuentes_que_existen(self):
        for origen in re.findall(r"^COPY (?!-)(\S+) ", self.texto, re.MULTILINE):
            self.assertTrue((RAIZ / origen).is_file(), origen)

    def test_el_entrypoint_es_el_runner_y_copia_el_arnes(self):
        self.assertIn('ENTRYPOINT ["python3", "/opt/omega-dast/correr.py"]', self.texto)
        self.assertIn("COPY motores/dast/correr.py /opt/omega-dast/correr.py", self.texto)

    def test_sdk_dotnet_fijado_y_copiado(self):
        self.assertRegex(self.texto, r"FROM mcr\.microsoft\.com/dotnet/sdk:[^\s]+@sha256:[a-f0-9]{64} AS sdk")
        self.assertIn("COPY --from=sdk /usr/share/dotnet /opt/dotnet", self.texto)

    def test_serie_del_sdk_coincide_con_el_target_del_fixture(self):
        """Sin red, `dotnet restore` solo ve los targeting packs del SDK: la serie debe ser la del fixture."""
        sdk = re.search(r"dotnet/sdk:(\d+)\.", self.texto).group(1)
        proyecto = (RAIZ / "tests" / "fixtures_dast_dotnet" / "Demo.csproj").read_text(encoding="utf-8")
        destino = re.search(r"<TargetFramework>net(\d+)\.", proyecto).group(1)
        self.assertEqual(sdk, destino)

    def test_dependabot_no_sube_la_serie_del_sdk(self):
        texto = (RAIZ / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        bloque = texto.split("directory: /motores/dast", 1)[1].split("package-ecosystem", 1)[0]
        self.assertIn("dotnet/sdk", bloque)
        self.assertIn("version-update:semver-major", bloque)

    def test_corre_sin_root(self):
        self.assertIn("USER 10001:10001", self.texto)


if __name__ == "__main__":
    unittest.main()
