"""docker/instalar.sh: la contraseña inicial se genera sin cortar el script bajo `set -euo pipefail`."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

INSTALADOR = Path(__file__).resolve().parent.parent / "docker" / "instalar.sh"


@unittest.skipUnless(shutil.which("bash") and sys.platform != "win32", "requiere bash en Linux o macOS")
class ContrasenaInicial(unittest.TestCase):
    def linea_de_generacion(self) -> str:
        """La línea real del instalador que escribe la contraseña, para probar esa y no una copia."""
        for linea in INSTALADOR.read_text(encoding="utf-8").splitlines():
            if "tr -dc" in linea and "/dev/urandom" in linea:
                return linea.strip()
        self.fail("No se encontró en instalar.sh la línea que genera la contraseña")

    def test_el_instalador_activa_pipefail(self):
        # Si algún día se quita pipefail, esta prueba deja de tener sentido: que no pase inadvertido.
        self.assertIn("set -euo pipefail", INSTALADOR.read_text(encoding="utf-8"))

    def test_genera_24_caracteres_alfanumericos_y_el_script_sigue(self):
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "admin-password"
            guion = f"""set -euo pipefail
SECRETOS={tmp}
{self.linea_de_generacion().replace('$SECRETOS', tmp)}
echo seguimos
"""
            r = subprocess.run(["bash", "-c", guion], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("seguimos", r.stdout)  # antes salía en silencio con código 141
            self.assertRegex(destino.read_text(), r"^[A-Za-z0-9]{24}$")

    def test_sin_la_correccion_la_tuberia_si_falla(self):
        # Documenta el defecto original para que quede claro qué evita el `set +o pipefail`.
        r = subprocess.run(["bash", "-c", "set -o pipefail; LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 >/dev/null"],
                           capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0)  # en Linux es 141 (SIGPIPE de tr)

    def test_la_linea_no_se_limita_a_ignorar_errores(self):
        linea = self.linea_de_generacion()
        self.assertIn("set +o pipefail", linea)
        self.assertNotIn("|| true", linea)
        self.assertTrue(re.search(r"head -c 24", linea))


if __name__ == "__main__":
    unittest.main()
