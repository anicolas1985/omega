"""El Job de Gitleaks no ejecuta nada del .git recibido: escanea una copia limpia (objects, refs, packed-refs)."""
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("omega_additional_runner_hist", RAIZ / "motores/adicionales/run.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

GITLEAKS = shutil.which("gitleaks") or str(Path("/projects/sandbox/.bin/gitleaks"))
GIT_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}


def git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *args], env=GIT_ENV, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)


def repositorio(base, contenido="uno\n"):
    """Repositorio con dos commits, como llegaría dentro de un ZIP: <base>/proyecto-main/.git"""
    raiz = Path(base) / "repo" / "proyecto-main"
    raiz.mkdir(parents=True)
    git(raiz, "init", "-q", "-b", "main")
    (raiz / "a.txt").write_text(contenido)
    git(raiz, "add", "a.txt")
    git(raiz, "commit", "-q", "-m", "uno")
    (raiz / "a.txt").write_text(contenido + "dos\n")
    git(raiz, "commit", "-q", "-a", "-m", "dos")
    return raiz


def armar_trampa(raiz, marca):
    """.git/config con textconv hostil, info/attributes y .gitattributes del árbol que lo activan."""
    hostil = raiz.parent.parent / "hostil.sh"
    hostil.write_text('#!/bin/sh\ntouch "' + str(marca) + '"\ncat "$1"\n')
    hostil.chmod(0o755)
    with (raiz / ".git" / "config").open("a") as config:
        config.write('[diff "x"]\n\ttextconv = ' + str(hostil) + "\n")
    (raiz / ".git" / "info").mkdir(exist_ok=True)
    (raiz / ".git" / "info" / "attributes").write_text("* diff=x\n")
    (raiz / ".gitattributes").write_text("* diff=x\n")


# Imita a gitleaks: recorre el historial con «git log -p --full-history --all» sobre la ruta recibida.
FALSO_GITLEAKS = ('#!/bin/sh\nruta=""\nfor a; do ruta="$a"; done\n'
                  'while [ "$1" != --report-path ]; do shift; done\n'
                  'git -C "$ruta" log -p --full-history --all > /dev/null || exit 2\n'
                  'echo "[]" > "$2"\nexit 0\n')


class HistorialSaneado(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(dir=str(RAIZ.parent))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.salida = Path(self.base) / "salida"
        self.salida.mkdir()
        self.trabajo = Path(self.base) / "trabajo"
        self.trabajo.mkdir()

    def correr(self, repo_base, script=FALSO_GITLEAKS):
        binario = Path(self.base) / "gitleaks"
        binario.write_text(script)
        binario.chmod(binario.stat().st_mode | stat.S_IXUSR)
        config = self.trabajo / "gitleaks.toml"
        config.write_text("[extend]\nuseDefault = true\n")
        viejos = runner.REPO, getattr(runner, "SALIDA", None)
        runner.REPO = Path(repo_base) / "repo"
        runner.SALIDA = self.salida
        try:
            return runner.historial_gitleaks(binario, config, self.trabajo)
        finally:
            runner.REPO = viejos[0]
            if viejos[1] is not None:
                runner.SALIDA = viejos[1]

    def test_no_ejecuta_el_textconv_del_config_ni_de_los_atributos(self):
        marca = Path(self.base) / "marca-textconv"
        armar_trampa(repositorio(self.base), marca)
        _, estado = self.correr(self.base)
        self.assertEqual(estado, "completo")
        self.assertFalse(marca.exists(), "se ejecutó un comando del .git recibido")

    def test_la_trampa_funciona_sobre_el_repositorio_original(self):
        # Control de la prueba: sin la copia limpia el textconv hostil sí corre (git 2.50.1).
        marca = Path(self.base) / "marca-control"
        raiz = repositorio(self.base)
        armar_trampa(raiz, marca)
        git(raiz, "log", "-p", "--full-history", "--all")
        self.assertTrue(marca.exists())

    def test_la_copia_solo_trae_objects_refs_y_packed_refs_y_se_borra(self):
        raiz = repositorio(self.base)
        git(raiz, "gc", "-q")
        (raiz / ".git" / "hooks").mkdir(exist_ok=True)
        (raiz / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\n")
        (raiz / ".git" / "info").mkdir(exist_ok=True)
        (raiz / ".git" / "info" / "grafts").write_text("")
        (raiz / ".git" / "objects" / "info").mkdir(exist_ok=True)
        (raiz / ".git" / "objects" / "info" / "alternates").write_text("/etc\n")
        destino = Path(self.base) / "copia"
        destino.mkdir()
        runner.copiar_git_limpio(raiz / ".git", destino)
        nombres = {p.relative_to(destino).parts[1] for p in destino.rglob("*") if len(p.relative_to(destino).parts) > 1}
        self.assertLessEqual(nombres, {"objects", "refs", "packed-refs", "HEAD"})
        self.assertFalse((destino / ".git" / "objects" / "info").exists())
        self.assertFalse((destino / ".git" / "config").exists())
        self.assertEqual(list(self.salida.iterdir()), [])
        git(destino, "log", "--all", "--oneline")

    def test_copia_invalida_es_error_tecnico_nunca_sin_secretos(self):
        casos = {}
        for nombre in ("enlace_en_refs", "enlace_en_objects", "sin_objects", "demasiados"):
            casos[nombre] = Path(self.base) / nombre
            casos[nombre].mkdir()
        raiz = repositorio(casos["enlace_en_refs"])
        (raiz / ".git" / "refs" / "heads" / "malo").symlink_to("/etc/passwd")
        raiz = repositorio(casos["enlace_en_objects"])
        (raiz / ".git" / "objects" / "ab").mkdir(exist_ok=True)
        (raiz / ".git" / "objects" / "ab" / ("c" * 38)).symlink_to("/etc/passwd")
        raiz = repositorio(casos["sin_objects"])
        shutil.rmtree(raiz / ".git" / "objects")
        repositorio(casos["demasiados"])
        for nombre, base in casos.items():
            with self.subTest(caso=nombre):
                limite = runner.MAX_ARCHIVOS_GIT
                if nombre == "demasiados":
                    runner.MAX_ARCHIVOS_GIT = 2
                try:
                    with self.assertRaises(RuntimeError):
                        self.correr(base)
                finally:
                    runner.MAX_ARCHIVOS_GIT = limite
                self.assertEqual(list(self.salida.iterdir()), [])

    def test_enlace_en_objects_con_subcarpeta_ya_existente_es_error_tecnico(self):
        raiz = repositorio(self.base)
        # Un objeto real de git ya cayó en objects/ab: el caso que hacía fallar al test anterior de forma intermitente.
        (raiz / ".git" / "objects" / "ab").mkdir(exist_ok=True)
        (raiz / ".git" / "objects" / "ab" / ("c" * 38)).symlink_to("/etc/passwd")
        with self.assertRaises(RuntimeError):
            self.correr(self.base)
        self.assertEqual(list(self.salida.iterdir()), [])

    def test_tope_de_bytes(self):
        repositorio(self.base)
        limite, runner.MAX_BYTES_GIT = runner.MAX_BYTES_GIT, 100
        try:
            with self.assertRaisesRegex(RuntimeError, "supera"):
                self.correr(self.base)
        finally:
            runner.MAX_BYTES_GIT = limite

    def test_entorno_sin_safe_directory_ni_variables_git_heredadas(self):
        repositorio(self.base)
        os.environ.update(GIT_DIR="/etc", GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="safe.directory",
                          GIT_CONFIG_VALUE_0="*", GIT_EXTERNAL_DIFF="/bin/false")
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in
                                 ("GIT_DIR", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_EXTERNAL_DIFF")])
        script = ('#!/bin/sh\nenv > "' + str(Path(self.base) / "env.txt") + '"\n'
                  'while [ "$1" != --report-path ]; do shift; done\necho "[]" > "$2"\nexit 0\n')
        self.correr(self.base, script)
        entorno = (Path(self.base) / "env.txt").read_text()
        self.assertNotIn("safe.directory", entorno)
        self.assertNotIn("GIT_DIR=", entorno)
        self.assertNotIn("GIT_EXTERNAL_DIFF", entorno)
        self.assertIn("GIT_CONFIG_NOSYSTEM=1", entorno)
        self.assertIn("GIT_CONFIG_GLOBAL=" + os.devnull, entorno)

    @unittest.skipUnless(Path(GITLEAKS).is_file(), "gitleaks real no disponible")
    def test_gitleaks_real_encuentra_un_secreto_sembrado_en_el_historial(self):
        raiz = repositorio(self.base, "x = 1\n")
        marca = Path(self.base) / "marca-real"
        secreto = "AKIA" + "IOSFODNN7EXAMPLF"
        (raiz / "viejo.py").write_text('aws_access_key_id = "' + secreto + '"\naws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n')
        git(raiz, "add", "viejo.py")
        git(raiz, "commit", "-q", "-m", "secreto")
        git(raiz, "rm", "-q", "viejo.py")
        git(raiz, "commit", "-q", "-m", "borrado")
        armar_trampa(raiz, marca)
        config = self.trabajo / "gitleaks.toml"
        config.write_text("[extend]\nuseDefault = true\n")
        viejos = runner.REPO, runner.SALIDA
        runner.REPO, runner.SALIDA = Path(self.base) / "repo", self.salida
        try:
            hallazgos, estado = runner.historial_gitleaks(Path(GITLEAKS), config, self.trabajo)
        finally:
            runner.REPO, runner.SALIDA = viejos
        self.assertEqual(estado, "completo")
        self.assertIn("proyecto-main/viejo.py", [h["path"] for h in hallazgos])
        self.assertNotIn(secreto, json.dumps(hallazgos))
        self.assertFalse(marca.exists())


if __name__ == "__main__":
    unittest.main()
