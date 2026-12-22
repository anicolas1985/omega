"""El clon con historial se corta mientras corre si llena el disco o se demora, y no deja restos."""
import os
import signal
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from omega import data
from omega.errores import EntradaInvalida
from omega.web import git_source

REVISION = "d" * 40
MIB = 1024 * 1024

# git falso: «clone» crea el destino (último argumento) y, según MODO, escribe MiB sin parar, se cuelga o termina.
# Deja un hijo con «sleep» en el mismo grupo para comprobar que el grupo entero muere.
GIT_FALSO = r"""#!/bin/sh
# El entorno de git está depurado: el modo y los archivos de control viven junto al script.
D=$(dirname "$0"); REGISTRO=$D/../registro; PIDS=$D/../pids; MODO=$(cat "$D/modo")
echo "$@" >> "$REGISTRO"
[ "$1" = clone ] || exit 0
for a; do destino="$a"; done
mkdir -p "$destino/.git"
(sleep 300 & echo $! > "$PIDS"; wait) &
case "$MODO" in
  llena) i=0; while :; do dd if=/dev/zero of="$destino/.git/pack$i" bs=1048576 count=1 2>/dev/null; i=$((i+1)); sleep 0.02; done ;;
  cuelga) sleep 300 ;;
  archivos) i=0; while :; do : > "$destino/f$i"; i=$((i+1)); done ;;
  *) echo x > "$destino/.git/HEAD"; mkdir -p "$destino/src"; echo y > "$destino/src/a.py" ;;
esac
"""


class ClonVigilado(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(dir=str(Path(__file__).resolve().parent.parent.parent)))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.base, True))
        bin = self.base / "bin"
        bin.mkdir()
        git = bin / "git"
        git.write_text(GIT_FALSO)
        git.chmod(0o755)
        self.registro, self.pids = self.base / "registro", self.base / "pids"
        self.modo = bin / "modo"
        self.enterContext(mock.patch.dict(os.environ, {"PATH": str(bin) + os.pathsep + os.environ["PATH"]}))
        self.enterContext(mock.patch.object(git_source, "VIGILANCIA_SEGUNDOS", 0.05))
        self.entradas = self.base / "inputs"
        self.entradas.mkdir()

    def clonar(self, modo, token="ghp_CANARIO"):
        self.modo.write_text(modo)
        destino = self.entradas / "entrada.zip"
        git_source._clonar("github", "org/repo", "main", REVISION, token, destino)
        return destino

    def assertGrupoMuerto(self):
        pid = int(self.pids.read_text())
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            os.kill(pid, signal.SIGKILL)
            self.fail("el hijo del clon sigue vivo")

    def assertSinRestos(self):
        self.assertEqual(list(self.entradas.iterdir()), [])

    def test_clon_normal_pasa(self):
        destino = self.clonar("normal")
        with zipfile.ZipFile(destino) as z:
            self.assertEqual(sorted(z.namelist()), [".git/HEAD", "src/a.py"])
        self.assertEqual(len(self.registro.read_text().splitlines()), 2)  # clone y checkout

    def test_mata_el_clon_y_sus_hijos_al_superar_el_limite_y_limpia(self):
        with mock.patch.object(git_source, "LIMITE_CLON", 3 * MIB):
            inicio = time.monotonic()
            with self.assertRaisesRegex(EntradaInvalida, "supera el máximo de 3 MiB") as ctx:
                self.clonar("llena")
        self.assertLess(time.monotonic() - inicio, 20)
        self.assertNotIn("ghp_CANARIO", str(ctx.exception))
        self.assertGrupoMuerto()
        self.assertSinRestos()
        self.assertEqual(len(self.registro.read_text().splitlines()), 1)  # no llegó al checkout

    def test_timeout_mata_el_grupo_y_limpia(self):
        with mock.patch.object(git_source, "CLON_SEGUNDOS", 0.5):
            with self.assertRaisesRegex(EntradaInvalida, "No se pudo clonar"):
                self.clonar("cuelga")
        self.assertGrupoMuerto()
        self.assertSinRestos()

    def test_demasiados_archivos_durante_el_clon(self):
        with mock.patch.object(git_source, "MAX_ENTRADAS_CLON", 200):
            with self.assertRaisesRegex(EntradaInvalida, "supera los"):
                self.clonar("archivos")
        self.assertGrupoMuerto()
        self.assertSinRestos()

    def test_el_token_no_viaja_en_argumentos_ni_en_el_mensaje_de_error(self):
        with mock.patch.object(git_source, "CLON_SEGUNDOS", 0.3), self.assertRaises(EntradaInvalida) as ctx:
            self.clonar("cuelga", token="ghp_OTRO_CANARIO")
        self.assertNotIn("ghp_OTRO_CANARIO", self.registro.read_text())
        self.assertNotIn("ghp_OTRO_CANARIO", str(ctx.exception))

    def test_limite_por_defecto_es_el_descomprimido_que_acepta_el_zip(self):
        self.assertEqual(git_source.LIMITE_CLON, data.MAX_UNZIPPED)


if __name__ == "__main__":
    unittest.main()
