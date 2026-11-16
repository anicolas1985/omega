"""1.3.0: carpeta de repos disponibles, revisión rápida al elegir uno y motivo de la cobertura incompleta."""
import importlib
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from escaner import repos
from escaner.carriles import Contexto, _checkov, marcos_viables, planificar
from escaner.deteccion import Deteccion, detectar
from escaner.modelo import ResultadoCarril, motivo_incompleta


def deteccion(**kw) -> Deteccion:
    base = dict(lenguajes=(), tecnologias=(), openapi=(), node_sin_lock=(), movil=False, archivos=0, truncado=False,
                marcos_iac=())
    return Deteccion(**{**base, **kw})


class CarpetaDeRepos(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, True)

    def _repo(self, nombre: str, rama: str = "main", commit: str = "a" * 40) -> Path:
        ruta = self.base / nombre
        (ruta / "src").mkdir(parents=True)
        (ruta / "src" / "a.java").write_text("class A {}\n")
        if rama:
            (ruta / ".git" / "refs" / "heads").mkdir(parents=True)
            (ruta / ".git" / "HEAD").write_text(f"ref: refs/heads/{rama}\n")
            (ruta / ".git" / "refs" / "heads" / rama).write_text(commit + "\n")
        return ruta

    def test_lista_lo_que_haya_en_la_carpeta(self):
        self._repo("pagos")
        self._repo("copiado-a-mano", rama="")
        (self.base / ".bajando-abc").mkdir()  # clon a medio bajar: no es un repo todavía
        nombres = [r.nombre for r in repos.listar(self.base)]
        self.assertEqual(sorted(nombres), ["copiado-a-mano", "pagos"])
        pagos = next(r for r in repos.listar(self.base) if r.nombre == "pagos")
        self.assertEqual((pagos.rama, pagos.commit[:7]), ("main", "aaaaaaa"))
        self.assertEqual(pagos.archivos, 3)  # a.java y los dos archivos de .git (HEAD y la rama)
        self.assertTrue(pagos.tamanio.endswith(("B", "KB")))

    def test_commit_en_packed_refs_y_sin_rama(self):
        ruta = self._repo("empaquetado")
        (ruta / ".git" / "refs" / "heads" / "main").unlink()
        (ruta / ".git" / "packed-refs").write_text("# pack-refs\n" + "b" * 40 + " refs/heads/main\n")
        self.assertEqual(repos.info_git(ruta), ("main", "b" * 40))
        suelto = self._repo("suelto", rama="")
        (suelto / ".git").mkdir()
        (suelto / ".git" / "HEAD").write_text("c" * 40 + "\n")
        self.assertEqual(repos.info_git(suelto), ("(sin rama)", "c" * 40))

    def test_no_se_sale_de_la_carpeta(self):
        self._repo("pagos")
        (self.base / "atajo").symlink_to(self.base / "pagos")
        for malo in ("../etc", "..", "/etc", "pagos/src", "a b", ".oculto", ""):
            with self.assertRaises(repos.ErrorRepo, msg=malo):
                repos.ruta_de(self.base, malo)
        with self.assertRaises(repos.ErrorRepo):
            repos.ruta_de(self.base, "atajo")  # un enlace puede apuntar a cualquier lado
        self.assertEqual(repos.ruta_de(self.base, "pagos"), self.base / "pagos")

    def test_nombre_libre_no_pisa_lo_que_ya_esta(self):
        self._repo("pagos")
        self.assertEqual(repos.nombre_libre(self.base, "pagos"), "pagos-2")
        self.assertEqual(repos.nombre_libre(self.base, "otro"), "otro")
        self.assertEqual(repos.nombre_libre(self.base, "mi repo/raro"), "mi-repo-raro")

    def test_borrar(self):
        self._repo("pagos")
        repos.borrar(self.base, "pagos")
        self.assertEqual(repos.listar(self.base), [])

    def test_si_no_puede_borrar_lo_dice(self):
        import os
        ruta = self._repo("ajeno")
        os.chmod(ruta, 0o555)  # carpeta sin permiso de escritura: rmtree no puede vaciarla
        self.addCleanup(os.chmod, ruta, 0o755)
        if os.geteuid() == 0:
            self.skipTest("como root se puede borrar igual")
        with self.assertRaises(repos.ErrorRepo) as caso:
            repos.borrar(self.base, "ajeno")
        self.assertIn("rm -rf repos/ajeno", str(caso.exception))
        self.assertTrue(ruta.is_dir())

    def test_avisa_si_omega_no_puede_escribir(self):
        self.assertTrue(repos.se_puede_escribir(self.base))
        self.assertFalse(repos.se_puede_escribir(self.base / "no-existe"))


class MarcosDeCheckov(unittest.TestCase):
    def _ctx(self, grupos, marcos=None):
        from escaner.carriles import FRAMEWORKS_CHECKOV
        return Contexto(repo=Path("/r"), salidas=Path("/s"), reglas_datos=Path("/d"), timeout=60, actualizar_bases=False,
                        grupos=frozenset(grupos), marcos=frozenset(marcos if marcos is not None else FRAMEWORKS_CHECKOV))

    def test_detecta_que_marcos_tienen_algo_que_revisar(self):
        rutas = ["infra/main.tf", "Dockerfile", ".github/workflows/ci.yml", "chart/Chart.yaml", "src/a.java",
                 ".gitlab-ci.yml", "plantilla.bicep"]
        det = detectar(rutas, {"k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\n"})
        self.assertEqual(set(det.marcos_iac),
                         {"terraform", "dockerfile", "github_actions", "helm", "gitlab_ci", "bicep", "kubernetes"})
        self.assertEqual(detectar(["src/a.java"], {}).marcos_iac, ())

    def test_checkov_solo_corre_los_marcos_elegidos(self):
        det = deteccion(marcos_iac=("terraform", "dockerfile", "kubernetes"))
        argv = _checkov(self._ctx({"iac"}, {"terraform", "dockerfile"}), det).argv
        marcos = argv[argv.index("--framework") + 1:]
        self.assertEqual(sorted(marcos), ["dockerfile", "terraform"])
        self.assertIn("secrets", _checkov(self._ctx({"iac", "secretos"}), det).argv)

    def test_sin_infraestructura_checkov_no_corre_y_dice_por_que(self):
        carriles, no_corren = planificar(self._ctx({"iac"}), deteccion())
        self.assertNotIn("checkov", [c.nombre for c in carriles])
        omitido = next(r for r in no_corren if r.nombre == "checkov")
        self.assertIn("infraestructura", omitido.motivo)

    def test_cbom_es_una_opcion_propia(self):
        carriles, _ = planificar(self._ctx({"cbom"}), deteccion())
        cdxgen = next(c for c in carriles if c.nombre == "cdxgen")
        self.assertIn("--include-crypto", cdxgen.argv)
        carriles, _ = planificar(self._ctx({"sbom"}), deteccion())
        self.assertNotIn("--include-crypto", next(c for c in carriles if c.nombre == "cdxgen").argv)

    def test_sugeridos_segun_el_repo(self):
        from escaner.carriles import grupos_sugeridos
        java = deteccion(lenguajes=("java",), marcos_iac=("terraform",))
        self.assertTrue({"cbom", "iac", "flujo"} <= grupos_sugeridos(java))
        self.assertNotIn("iac", grupos_sugeridos(deteccion(lenguajes=("csharp",))))
        self.assertNotIn("cbom", grupos_sugeridos(deteccion(lenguajes=("csharp",))))


class MotivoDeCoberturaIncompleta(unittest.TestCase):
    def test_arma_el_motivo_con_cada_carril(self):
        carriles = [ResultadoCarril("grype", "ok"), ResultadoCarril("checkov", "omitido", motivo="no se eligió"),
                    ResultadoCarril("osv", "timeout", motivo="se pasó de 600 s"),
                    ResultadoCarril("trivy-fs", "fallo", motivo="código 1")]
        motivo = motivo_incompleta(carriles)
        self.assertEqual(motivo, "osv se pasó del tiempo (se pasó de 600 s); trivy-fs falló (código 1)")
        self.assertEqual(motivo_incompleta([ResultadoCarril("grype", "ok")]), "")
        self.assertIn("falló", motivo_incompleta([{"nombre": "osv", "estado": "fallo", "motivo": ""}]))


class WebDeRepos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raiz = Path(tempfile.mkdtemp())
        for carpeta in ("config", "historial", "informes", "repos/pagos/src"):
            (cls.raiz / carpeta).mkdir(parents=True)
        (cls.raiz / "repos" / "pagos" / "src" / "App.java").write_text("@RestController class App {}\n")
        (cls.raiz / "repos" / "pagos" / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
        entorno = {"OMEGA_WEB_CONFIG": str(cls.raiz / "config"), "OMEGA_WEB_HISTORIAL": str(cls.raiz / "historial"),
                   "OMEGA_WEB_INFORMES": str(cls.raiz / "informes"), "OMEGA_WEB_REPOS": str(cls.raiz / "repos")}
        with mock.patch.dict(os.environ, entorno):
            from escaner import web
            cls.web = importlib.reload(web)
        from http.server import ThreadingHTTPServer
        cls.servidor = ThreadingHTTPServer(("127.0.0.1", 0), cls.web.Manejador)
        cls.base = f"http://127.0.0.1:{cls.servidor.server_port}"
        threading.Thread(target=cls.servidor.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        cls.servidor.server_close()
        shutil.rmtree(cls.raiz, ignore_errors=True)
        from escaner import web
        importlib.reload(web)

    def test_la_pagina_lista_los_repos(self):
        with urllib.request.urlopen(self.base + "/repos", timeout=10) as r:
            texto = r.read().decode()
        self.assertIn("pagos", texto)
        self.assertIn("Revisar y escanear", texto)
        self.assertIn(str(self.raiz / "repos"), texto)

    def test_preparar_revisa_el_repo_y_deja_el_pedido_listo(self):
        mensaje, destino = self.web.preparar_repo({"r": "pagos"})
        identificador = destino.split("id=")[1]
        pedido = json.loads((self.raiz / "config" / "unicos" / f"{identificador}.json").read_text())
        self.assertEqual((pedido["estado"], pedido["origen"], pedido["carpeta"]), ("analizado", "local", "pagos"))
        self.assertIn("java", pedido["lenguajes"])
        self.assertEqual(pedido["marcos_iac"], ["terraform"])
        self.assertIn("iac", pedido["sugeridos"])
        with urllib.request.urlopen(f"{self.base}/unico/ver?id={identificador}", timeout=10) as r:
            formulario = r.read().decode()
        self.assertIn("Terraform (.tf)", formulario)
        self.assertIn('name="m_terraform"', formulario)
        self.assertNotIn('name="m_kubernetes"', formulario, "no hay manifiestos de Kubernetes en este repo")
        self.assertIn("no se clona nada", formulario)

    def test_elegir_carriles_guarda_los_marcos(self):
        _, destino = self.web.preparar_repo({"r": "pagos"})
        identificador = destino.split("id=")[1]
        self.web.elegir_carriles({"id": identificador, "g_iac": "1", "g_cbom": "1", "m_terraform": "1"})
        pedido = json.loads((self.raiz / "config" / "unicos" / f"{identificador}.json").read_text())
        self.assertEqual((pedido["estado"], pedido["grupos"], pedido["marcos"]),
                         ("pendiente-escaneo", ["cbom", "iac"], ["terraform"]))

    def test_no_se_puede_preparar_ni_borrar_algo_de_afuera(self):
        for malo in ("../config", "/etc", "no-existe"):
            with self.assertRaises(self.web.prog.ErrorProgramacion):
                self.web.preparar_repo({"r": malo})
            with self.assertRaises(self.web.prog.ErrorProgramacion):
                self.web.borrar_repo({"r": malo})
        self.assertTrue((self.raiz / "config").is_dir())


if __name__ == "__main__":
    unittest.main()
