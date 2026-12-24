"""ops/omega/migrar_registro.py: plan de copia, verificación de digests, reescritura y errores de autenticación."""
import contextlib
import hashlib
import importlib.util
import io
import json
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from omega import config

RAIZ = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("migrar_registro", RAIZ / "ops/omega/migrar_registro.py")
migrar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migrar)

D1, D2, D3 = ("sha256:" + c * 64 for c in "123")


def arbol(origen, raiz):
    """Árbol mínimo como el real: engines.py y locks con el placeholder, manifiestos con el registro `origen`."""
    ph = config.DEFAULT_REGISTRY
    for relativo, texto in {
        "omega/engines.py": f'BASE = {{"cdxgen": "{ph}/omega-v2-cdxgen@{D1}"}}\n',
        "omega/engine_lock.json": json.dumps({"trivy": {"image": f"{ph}/omega-v2-trivy-offline@{D2}"}}),
        "omega/extended_lock.json": json.dumps({"grype": f"{ph}/omega-v2-grype@{D3}"}),
        "infra/k8s/omega-system/deployment.yaml":
            f"image: {origen}/omega-backend@{D1}\nimage: {origen}/omega-backend@{D1}\n",
        "omega/config.py": f'DEFAULT_REGISTRY = "{ph}"\n',
        "infra/overlays/corporativo/kustomization.yaml": f"- name: {origen}/omega-backend\n",
        "infra/k8s/omega-exec/job-admission.yaml": f"expression: \"'{origen}'\"\n",
        "infra/k8s/omega-exec/bases-admission.yaml": f"expression: \"'{origen}'\"\n",
        "ops/cosign/omega-propias.yaml": f'    - glob: "{origen}/**"\n',
    }.items():
        (raiz / relativo).parent.mkdir(parents=True, exist_ok=True)
        (raiz / relativo).write_text(texto)


class RegistroFalso:
    """Imita crane contra dos registros en memoria. `destino_corrupto` devuelve un digest ajeno al leer el destino."""

    def __init__(self, contenido, destino_corrupto=False, error=None):
        self.contenido, self.destino_corrupto, self.error = dict(contenido), destino_corrupto, error
        self.llamadas = []

    def __call__(self, comando, capture_output, text):
        self.llamadas.append(comando)
        if self.error:
            return SimpleNamespace(returncode=1, stdout="", stderr=self.error)
        _, accion, *resto = comando
        if accion == "digest":
            ref = resto[0]
            repo = ref.split("@")[0]
            if "@" in ref and "/nueva/" in ref and ref not in self.contenido and not any(
                    k.startswith(repo + ":") for k in self.contenido):
                return SimpleNamespace(returncode=1, stdout="", stderr="MANIFEST_UNKNOWN")  # aún no copiada
            if ref.split("@")[-1].startswith("sha256:") and "@" in ref:
                return SimpleNamespace(returncode=0, stdout=ref.split("@")[1] + "\n", stderr="")
            valor = self.contenido.get(ref)
            if valor is None:
                return SimpleNamespace(returncode=1, stdout="", stderr="MANIFEST_UNKNOWN")
            if self.destino_corrupto and "migrado-" in ref:
                valor = "sha256:" + "f" * 64
            return SimpleNamespace(returncode=0, stdout=valor + "\n", stderr="")
        if accion == "copy":
            origen, destino = resto
            self.contenido[destino] = origen.split("@")[1]
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(comando)


class Referencias(unittest.TestCase):
    def test_lee_las_imagenes_por_digest_del_repositorio(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            refs = migrar.referencias(Path(tmp), "ghcr.io/vieja")
        self.assertEqual(sorted(refs), sorted([f"omega-v2-cdxgen@{D1}", f"omega-v2-trivy-offline@{D2}",
                                               f"omega-v2-grype@{D3}", f"omega-backend@{D1}"]))

    def test_el_repositorio_real_se_lee_con_el_registro_vigente(self):
        # Los manifiestos fijan el registro real; engines.py y los locks llevan el placeholder y se leen igual.
        prefijos = migrar.prefijos_encontrados(RAIZ)
        self.assertTrue(prefijos)
        self.assertNotIn(config.DEFAULT_REGISTRY, prefijos)
        nombres = {r.split("@")[0] for p in prefijos for r in migrar.referencias(RAIZ, p)}
        self.assertTrue({"omega-backend",
                         "omega-v2-dast", "omega-v2-grype", "omega-v2-nuget"} <= nombres)
        # Trivy, Semgrep y cdxgen usan la imagen oficial: no hay imagen propia que copiar al registro.
        self.assertNotIn("omega-v2-trivy-offline", nombres)
        self.assertNotIn("omega-v2-semgrep", nombres)
        self.assertNotIn("omega-v2-cdxgen", nombres)

    def test_el_placeholder_no_cuenta_como_otro_registro(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            self.assertEqual(migrar.prefijos_encontrados(Path(tmp)), {"ghcr.io/vieja"})

    def test_origen_equivocado(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            for relativo in migrar.ARCHIVOS_REFERENCIAS:
                (Path(tmp) / relativo).write_text("sin imágenes\n")
            with self.assertRaisesRegex(migrar.ErrorMigracion, "No hay imágenes"):
                migrar.referencias(Path(tmp), "ghcr.io/otra")

    def test_base(self):
        self.assertEqual(migrar.normalizar_base(D1, "ghcr.io/v"), f"omega@{D1}")
        self.assertEqual(migrar.normalizar_base(f"ghcr.io/v/omega@{D1}", "ghcr.io/v"), f"omega@{D1}")
        for malo in ("ghcr.io/v/omega:1.5.6", f"ghcr.io/otra/omega@{D1}", "sha256:abc", f"ghcr.io/v/omega@{D1}\n"):
            with self.assertRaises(migrar.ErrorMigracion):
                migrar.normalizar_base(malo, "ghcr.io/v")


class Copia(unittest.TestCase):
    def args(self, raiz, **extra):
        base = dict(raiz=raiz, origen="ghcr.io/vieja", destino="ghcr.io/nueva", aplicar=False, base=None,
                    herramienta="crane", herramienta_obj=None)
        return SimpleNamespace(**{**base, **extra})

    def salida(self, funcion, args):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            return funcion(args), buffer.getvalue()

    def test_simulacion_no_llama_a_ninguna_herramienta(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            falso = RegistroFalso({})
            codigo, texto = self.salida(migrar.comando_copiar, self.args(Path(tmp), herramienta_obj=migrar.Herramienta(
                "crane", falso), base=D2))
        self.assertEqual(codigo, 0)
        self.assertEqual(falso.llamadas, [])
        self.assertIn("Simulación", texto)
        self.assertIn(f"ghcr.io/nueva/omega@{D2}", texto)

    def test_aplicar_copia_y_verifica_el_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            falso = RegistroFalso({f"ghcr.io/vieja/omega-v2-cdxgen@{D1}": D1})
            herramienta = migrar.Herramienta("crane", falso)
            self.assertEqual(migrar.copiar_imagen(herramienta, "ghcr.io/vieja", "ghcr.io/nueva",
                                                  f"omega-v2-cdxgen@{D1}"), f"ghcr.io/nueva/omega-v2-cdxgen@{D1}")
        self.assertIn(["crane", "copy", f"ghcr.io/vieja/omega-v2-cdxgen@{D1}",
                       f"ghcr.io/nueva/omega-v2-cdxgen:migrado-{D1[7:19]}"], falso.llamadas)

    def test_imagen_que_ya_esta_en_el_destino_no_se_copia(self):
        falso = RegistroFalso({f"ghcr.io/nueva/omega-v2-grype@{D3}": D3})
        resultado = migrar.copiar_imagen(migrar.Herramienta("crane", falso), "ghcr.io/vieja", "ghcr.io/nueva",
                                         f"omega-v2-grype@{D3}")
        self.assertIn("ya estaba", resultado)
        self.assertFalse(any(c[1] == "copy" for c in falso.llamadas))

    def test_aplicar_con_base_deja_la_etiqueta_1_5_6_con_el_mismo_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            contenido = {f"ghcr.io/vieja/{p}": d for p, d in
                         [(r, r.split("@")[1]) for r in migrar.referencias(Path(tmp), "ghcr.io/vieja")]}
            falso = RegistroFalso(contenido)
            codigo, texto = self.salida(migrar.comando_copiar, self.args(
                Path(tmp), aplicar=True, base=D2, herramienta_obj=migrar.Herramienta("crane", falso)))
        self.assertEqual(codigo, 0)
        self.assertEqual(falso.contenido["ghcr.io/nueva/omega:1.5.6"], D2)
        self.assertIn(["crane", "copy", f"ghcr.io/nueva/omega@{D2}", "ghcr.io/nueva/omega:1.5.6"], falso.llamadas)
        self.assertIn("ghcr.io/nueva/omega:1.5.6", texto)

    def test_sin_base_no_se_crea_la_etiqueta_1_5_6(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            contenido = {f"ghcr.io/vieja/{r}": r.split("@")[1] for r in migrar.referencias(Path(tmp), "ghcr.io/vieja")}
            falso = RegistroFalso(contenido)
            self.salida(migrar.comando_copiar, self.args(Path(tmp), aplicar=True,
                                                         herramienta_obj=migrar.Herramienta("crane", falso)))
        self.assertNotIn("ghcr.io/nueva/omega:1.5.6", falso.contenido)

    def test_etiqueta_1_5_6_con_otro_digest_falla(self):
        class Distinta(RegistroFalso):
            def __call__(self, comando, capture_output, text):
                if comando[1] == "digest" and comando[2].endswith(":1.5.6"):
                    return SimpleNamespace(returncode=0, stdout=D3 + "\n", stderr="")
                return super().__call__(comando, capture_output, text)
        with self.assertRaisesRegex(migrar.ErrorMigracion, "Digest distinto.*omega:1.5.6"):
            migrar.etiquetar_base(migrar.Herramienta("crane", Distinta({})), "ghcr.io/nueva", f"omega@{D2}")

    def test_skopeo_etiqueta_la_base_preservando_digests(self):
        llamadas = []

        def ejecutar(comando, capture_output, text):
            llamadas.append(comando)
            return SimpleNamespace(returncode=0, stdout=b'{"a":1}', stderr=b"")
        digest = "sha256:" + hashlib.sha256(b'{"a":1}').hexdigest()
        migrar.etiquetar_base(migrar.Herramienta("skopeo", ejecutar), "ghcr.io/nueva", f"omega@{digest}")
        self.assertEqual(llamadas[0], ["skopeo", "copy", "--all", "--preserve-digests",
                                       f"docker://ghcr.io/nueva/omega@{digest}", "docker://ghcr.io/nueva/omega:1.5.6"])

    def test_digest_distinto_en_el_destino_falla(self):
        falso = RegistroFalso({}, destino_corrupto=True)
        with self.assertRaisesRegex(migrar.ErrorMigracion, "Digest distinto en el destino"):
            migrar.copiar_imagen(migrar.Herramienta("crane", falso), "ghcr.io/vieja", "ghcr.io/nueva",
                                 f"omega-v2-cdxgen@{D1}")

    def test_origen_que_responde_otro_digest_falla(self):
        class Otro(RegistroFalso):
            def __call__(self, comando, capture_output, text):
                return SimpleNamespace(returncode=0, stdout=D3 + "\n", stderr="")
        with self.assertRaisesRegex(migrar.ErrorMigracion, "otro digest"):
            migrar.copiar_imagen(migrar.Herramienta("crane", Otro({})), "ghcr.io/vieja", "ghcr.io/nueva",
                                 f"omega-v2-cdxgen@{D1}")

    def test_sin_autenticacion_el_mensaje_es_claro(self):
        for texto in ("UNAUTHORIZED: authentication required", "denied: permission_denied: write_package",
                      "403 Forbidden"):
            falso = RegistroFalso({}, error=texto)
            with self.assertRaisesRegex(migrar.ErrorMigracion, "Sin autenticación.*auth login"):
                migrar.Herramienta("crane", falso).digest("ghcr.io/vieja/x@" + D1)

    def test_otro_error_se_informa_tal_cual(self):
        with self.assertRaisesRegex(migrar.ErrorMigracion, "falló: no such host"):
            migrar.Herramienta("crane", RegistroFalso({}, error="no such host")).digest("x")

    def test_skopeo_calcula_el_digest_del_manifiesto_crudo(self):
        crudo = b'{"schemaVersion":2}'

        def ejecutar(comando, capture_output, text):
            self.assertEqual(comando[:3], ["skopeo", "inspect", "--raw"])
            return SimpleNamespace(returncode=0, stdout=crudo, stderr=b"")
        digest = migrar.Herramienta("skopeo", ejecutar).digest("ghcr.io/x/y@" + D1)
        self.assertEqual(digest, "sha256:" + hashlib.sha256(crudo).hexdigest())

    def test_skopeo_copia_todas_las_plataformas_preservando_digests(self):
        llamadas = []
        migrar.Herramienta("skopeo", lambda c, capture_output, text: llamadas.append(c) or SimpleNamespace(
            returncode=0, stdout="", stderr="")).copiar("a/b@" + D1, "c/d:t")
        self.assertEqual(llamadas[0], ["skopeo", "copy", "--all", "--preserve-digests", "docker://a/b@" + D1,
                                       "docker://c/d:t"])

    def test_registros_invalidos_o_iguales(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            for destino in ("https://ghcr.io/nueva", "ghcr.io/Nueva", "ghcr.io/vieja"):
                with self.assertRaises(migrar.ErrorMigracion):
                    migrar.comando_copiar(self.args(Path(tmp), destino=destino))

    def test_imagenes_de_otro_registro_en_el_repositorio_frenan_la_migracion(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            manifiesto = Path(tmp) / "infra/k8s/omega-system/deployment.yaml"
            manifiesto.write_text(manifiesto.read_text().replace("ghcr.io/vieja", "ghcr.io/otra"))
            with self.assertRaisesRegex(migrar.ErrorMigracion, "otro registro"):
                migrar.comando_copiar(self.args(Path(tmp)))

    def test_sin_herramienta_en_el_path(self):
        original = shutil.which
        try:
            migrar.shutil.which = lambda _: None
            with self.assertRaisesRegex(migrar.ErrorMigracion, "No se encontró crane ni skopeo"):
                migrar.elegir_herramienta("auto")
        finally:
            migrar.shutil.which = original

    def test_la_linea_de_comandos_falla_con_codigo_2_y_mensaje(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            res = subprocess.run(["python3", str(RAIZ / "ops/omega/migrar_registro.py"), "--raiz", tmp, "copiar",
                                  "--origen", "ghcr.io/vieja", "--destino", "ghcr.io/vieja"],
                                 capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)
        self.assertIn("ERROR:", res.stderr)


class Listar(unittest.TestCase):
    def test_imprime_cada_imagen_con_el_registro_dado(self):
        with tempfile.TemporaryDirectory() as tmp:
            arbol("ghcr.io/vieja", Path(tmp))
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                codigo = migrar.main(["--raiz", tmp, "listar", "--origen", "ghcr.io/vieja"])
        self.assertEqual(codigo, 0)
        self.assertIn(f"ghcr.io/vieja/omega-v2-grype@{D3}", buffer.getvalue().splitlines())


class Reescritura(unittest.TestCase):
    def test_reescribe_solo_con_aplicar(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            arbol("ghcr.io/vieja", raiz)
            (raiz / "omega/extra.py").write_text('X = "ghcr.io/viejaa"\n')
            args = SimpleNamespace(raiz=raiz, origen="ghcr.io/vieja", destino="reg.empresa.net:5000/equipo", aplicar=False)
            with contextlib.redirect_stdout(io.StringIO()):
                migrar.comando_reescribir(args)
            self.assertIn("ghcr.io/vieja", (raiz / "infra/k8s/omega-system/deployment.yaml").read_text())
            args.aplicar = True
            with contextlib.redirect_stdout(io.StringIO()):
                migrar.comando_reescribir(args)
            for relativo in migrar.ARCHIVOS_REESCRIBIR:
                self.assertNotIn("ghcr.io/vieja", (raiz / relativo).read_text(), relativo)
            # El placeholder de config.py, engines.py y los locks queda intacto (se relocaliza en runtime).
            for relativo in ("omega/config.py", "omega/engines.py", "omega/engine_lock.json",
                             "omega/extended_lock.json"):
                self.assertIn(config.DEFAULT_REGISTRY, (raiz / relativo).read_text(), relativo)
            self.assertIn("reg.empresa.net:5000/equipo/omega-backend", (raiz / "infra/k8s/omega-system/deployment.yaml").read_text())
            self.assertEqual((raiz / "omega/extra.py").read_text(), 'X = "ghcr.io/viejaa"\n')

    def test_el_repositorio_real_se_reescribe_y_queda_consistente(self):
        with tempfile.TemporaryDirectory() as tmp:
            copia = Path(tmp)
            for relativo in set(migrar.ARCHIVOS_REESCRIBIR) | set(migrar.ARCHIVOS_REFERENCIAS):
                (copia / relativo).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(RAIZ / relativo, copia / relativo)
            origenes = migrar.prefijos_encontrados(copia)
            with contextlib.redirect_stdout(io.StringIO()):
                for origen in sorted(origenes):
                    migrar.comando_reescribir(SimpleNamespace(raiz=copia, origen=origen, destino="ghcr.io/nueva-org", aplicar=True))
            self.assertEqual(migrar.prefijos_encontrados(copia), {"ghcr.io/nueva-org"})
            # Las imágenes con placeholder siguen leyéndose desde el nuevo origen.
            self.assertIn("omega-v2-grype", {r.split("@")[0] for r in migrar.referencias(copia, "ghcr.io/nueva-org")})
            for relativo in migrar.ARCHIVOS_REESCRIBIR:
                for origen in origenes:
                    self.assertNotIn(origen, (copia / relativo).read_text(), relativo)


def _puerto_libre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(shutil.which("registry") and shutil.which("crane"),
                     "requiere los binarios registry (distribution) y crane")
class ConRegistrosLocales(unittest.TestCase):
    """Dos registros reales en localhost y crane: la copia conserva el digest, incluida una imagen multi-capa."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.procesos, cls.puertos = [], []
        for nombre in ("origen", "destino"):
            puerto = _puerto_libre()
            cfg = Path(cls.tmp.name) / (nombre + ".yml")
            cfg.write_text(f"version: 0.1\nstorage:\n  filesystem:\n    rootdirectory: {cls.tmp.name}/{nombre}\n"
                           f"  delete:\n    enabled: true\nhttp:\n  addr: 127.0.0.1:{puerto}\n"
                           "log:\n  level: error\n")
            cls.procesos.append(subprocess.Popen(["registry", "serve", str(cfg)], stdout=subprocess.DEVNULL,
                                                 stderr=subprocess.DEVNULL))
            cls.puertos.append(puerto)
        for puerto in cls.puertos:
            for _ in range(50):
                with socket.socket() as s:
                    if s.connect_ex(("127.0.0.1", puerto)) == 0:
                        break
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        for proceso in cls.procesos:
            proceso.terminate()
            proceso.wait(timeout=10)
        cls.tmp.cleanup()

    def sube(self, ref, contenido):
        capa = Path(self.tmp.name) / "capa.tar"
        with __import__("tarfile").open(capa, "w") as tar:
            dato = contenido.encode()
            info = __import__("tarfile").TarInfo("dato.txt")
            info.size = len(dato)
            tar.addfile(info, __import__("io").BytesIO(dato))
        subprocess.run(["crane", "append", "-t", ref, "-f", str(capa)], check=True, capture_output=True)
        return subprocess.run(["crane", "digest", ref], check=True, capture_output=True, text=True).stdout.strip()

    def test_copia_y_verifica_el_digest_de_punta_a_punta(self):
        origen, destino = f"localhost:{self.puertos[0]}/vieja", f"localhost:{self.puertos[1]}/nueva"
        digests = {n: self.sube(f"{origen}/{n}:t", "contenido de " + n) for n in
                   ("omega-v2-cdxgen", "omega-v2-trivy-offline", "omega-v2-grype", "omega-backend", "omega")}
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            for relativo, texto in {
                "omega/engines.py": f'"{origen}/omega-v2-cdxgen@{digests["omega-v2-cdxgen"]}"\n',
                "omega/engine_lock.json": f'"{origen}/omega-v2-trivy-offline@{digests["omega-v2-trivy-offline"]}"',
                "omega/extended_lock.json": f'"{origen}/omega-v2-grype@{digests["omega-v2-grype"]}"',
                "infra/k8s/omega-system/deployment.yaml": f"image: {origen}/omega-backend@{digests['omega-backend']}\n",
            }.items():
                (raiz / relativo).parent.mkdir(parents=True, exist_ok=True)
                (raiz / relativo).write_text(texto)
            base = ["python3", str(RAIZ / "ops/omega/migrar_registro.py"), "--raiz", str(raiz), "copiar",
                    "--origen", origen, "--destino", destino, "--base", digests["omega"]]
            simulacion = subprocess.run(base, capture_output=True, text=True)
            self.assertEqual(simulacion.returncode, 0, simulacion.stderr)
            self.assertIn("Simulación", simulacion.stdout)
            vacio = subprocess.run(["crane", "ls", f"{destino}/omega-backend"], capture_output=True, text=True)
            self.assertNotEqual(vacio.returncode, 0)
            real = subprocess.run(base + ["--aplicar", "--herramienta", "crane"], capture_output=True, text=True)
            self.assertEqual(real.returncode, 0, real.stdout + real.stderr)
        for nombre, digest in digests.items():
            obtenido = subprocess.run(["crane", "digest", f"{destino}/{nombre}@{digest}"], capture_output=True,
                                      text=True)
            self.assertEqual(obtenido.stdout.strip(), digest, nombre)

    def test_digest_ausente_en_el_origen_falla_sin_escribir_en_el_destino(self):
        origen, destino = f"localhost:{self.puertos[0]}/vieja", f"localhost:{self.puertos[1]}/nueva2"
        inexistente = "sha256:" + "9" * 64
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            for relativo in migrar.ARCHIVOS_REFERENCIAS:
                (raiz / relativo).parent.mkdir(parents=True, exist_ok=True)
                (raiz / relativo).write_text(f'"{origen}/omega-v2-cdxgen@{inexistente}"\n')
            res = subprocess.run(["python3", str(RAIZ / "ops/omega/migrar_registro.py"), "--raiz", str(raiz), "copiar",
                                  "--origen", origen, "--destino", destino, "--aplicar", "--herramienta", "crane"],
                                 capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)
        self.assertIn("ERROR:", res.stderr)
        self.assertNotEqual(subprocess.run(["crane", "ls", f"{destino}/omega-v2-cdxgen"],
                                           capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
