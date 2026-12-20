"""Modo Docker local: traducción de Jobs a contenedores, política de aislamiento y secretos en archivos."""
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega import config, engines, kube, secretos, worker
from omega.ejecutor_docker import ContenedorRechazado, Docker, ImagenAusente, _demux

EID = "ev-" + "b" * 20
MOTOR_IMG = config.REGISTRY + "/omega-v2-semgrep@sha256:" + "1" * 64
BACKEND = "omega-backend:abc123"


class FakeDocker(Docker):
    """Responde como la API de Docker a partir de una tabla de estados; registra cada llamada."""
    pausa = 0

    def __init__(self, raiz, estados=None, respuestas=None):
        super().__init__(host="tcp://docker-proxy:2375", raiz=raiz, imagenes={MOTOR_IMG, BACKEND})
        self.llamadas, self.estados, self.respuestas = [], list(estados or []), respuestas or {}

    def _llamar(self, metodo, ruta, cuerpo=None, *, limite=0, timeout=0):
        self.llamadas.append((metodo, ruta, cuerpo))
        for (m, prefijo), respuesta in self.respuestas.items():
            if m == metodo and ruta.startswith(prefijo):
                return respuesta
        if metodo == "GET" and ruta.endswith("/json") and "/containers/omega-" in ruta:
            estado = self.estados.pop(0) if self.estados else None
            return (404, b'{"message":"No such container"}') if estado is None else (
                200, json.dumps({"State": estado, "Config": {"Labels": {"omega-stage": "scan"}}}).encode())
        if metodo == "POST":
            return (204, b"") if ruta.endswith("/start") else (201, b'{"Id":"x"}')
        return {"DELETE": (204, b"")}.get(metodo, (200, b"[]"))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.raiz = Path(self.tmp.name)
        for nombre, valor in (("EJECUTOR", "docker"), ("DOCKER_VOLUMEN", "omega-exec"),
                              ("DOCKER_RED", "omega-transferencia"), ("DOCKER_MEMORIA_MIB", 3072),
                              ("DOCKER_CPUS", 2)):
            p = patch.object(config, nombre, valor)
            p.start()
            self.addCleanup(p.stop)
        self.docker = FakeDocker(self.raiz)
        self.workspace = kube.volume_name(EID, "semgrep")

    def job(self, etapa):
        imagen = BACKEND if etapa in ("prepare", "collect") else MOTOR_IMG
        return kube.job_spec(EID, "semgrep", etapa, imagen, BACKEND, core_url="http://core:8080")


class Traduccion(Base):
    def test_scan_sin_red_y_solo_ve_su_repo_y_su_salida(self):
        (self.raiz / self.workspace / "repo").mkdir(parents=True)
        cuerpo = self.docker.contenedor(self.job("scan"))
        hc = cuerpo["HostConfig"]
        self.assertEqual(hc["NetworkMode"], "none")
        self.assertTrue(cuerpo["NetworkDisabled"])
        self.assertEqual(cuerpo["User"], "10001:10001")
        self.assertEqual(hc["CapDrop"], ["ALL"])
        self.assertTrue(hc["ReadonlyRootfs"])
        self.assertIn("no-new-privileges:true", hc["SecurityOpt"])
        self.assertEqual(hc["Memory"], 3072 * 1024 * 1024)
        self.assertEqual(hc["MemorySwap"], hc["Memory"])
        self.assertEqual(hc["Tmpfs"], {"/tmp": "rw,nosuid,nodev,size=512m,mode=1777"})
        montajes = {m["Target"]: (m["VolumeOptions"]["Subpath"], m["ReadOnly"]) for m in hc["Mounts"]}
        self.assertEqual(montajes, {"/repo": (self.workspace + "/repo", True),
                                    "/salida": (self.workspace + "/out", False)})
        self.assertEqual(cuerpo["Entrypoint"], engines.scan_command("semgrep"))
        self.docker.validar(cuerpo)

    def test_prepare_usa_la_red_interna_y_la_credencial_en_solo_lectura(self):
        (self.raiz / self.workspace).mkdir()
        (self.raiz / kube.credential_name(EID)).mkdir()
        cuerpo = self.docker.contenedor(self.job("prepare"))
        self.assertEqual(cuerpo["HostConfig"]["NetworkMode"], "omega-transferencia")
        montajes = {m["Target"]: (m["VolumeOptions"]["Subpath"], m["ReadOnly"]) for m in cuerpo["HostConfig"]["Mounts"]}
        self.assertEqual(montajes, {"/work": (self.workspace, False),
                                    "/run/omega": (kube.credential_name(EID), True)})
        self.assertIn("OMEGA_CORE_URL=http://core:8080", cuerpo["Env"])
        self.assertEqual(cuerpo["Entrypoint"], ["python3", "-m", "omega.transfer", "prepare", EID, "semgrep"])
        self.docker.validar(cuerpo)

    def test_la_etapa_deps_de_dast_no_corre_en_docker(self):
        job = kube.job_spec(EID, "dast", "deps", MOTOR_IMG, BACKEND)
        with self.assertRaises(ContenedorRechazado):
            self.docker.contenedor(job)


class Politica(Base):
    def cuerpo(self):
        (self.raiz / self.workspace / "repo").mkdir(parents=True, exist_ok=True)
        return self.docker.contenedor(self.job("scan"))

    def rechaza(self, cuerpo, texto):
        with self.assertRaises(ContenedorRechazado) as ctx:
            self.docker.validar(cuerpo)
        self.assertIn(texto, str(ctx.exception))

    def test_rechaza_imagen_no_habilitada(self):
        c = self.cuerpo(); c["Image"] = "alpine:3"
        self.rechaza(c, "imagen no habilitada")

    def test_rechaza_privilegios_y_acceso_al_host(self):
        c = self.cuerpo(); c["HostConfig"]["Privileged"] = True
        self.rechaza(c, "capacidades")
        c = self.cuerpo(); c["HostConfig"]["Binds"] = ["/:/host"]
        self.rechaza(c, "acceso al host")
        c = self.cuerpo(); c["HostConfig"]["CapAdd"] = ["SYS_ADMIN"]
        self.rechaza(c, "capacidades")

    def test_rechaza_red_en_el_scan(self):
        c = self.cuerpo(); c["HostConfig"]["NetworkMode"] = "omega-transferencia"
        self.rechaza(c, "red no permitida")

    def test_el_scan_no_puede_montar_la_credencial_ni_salir_del_volumen(self):
        c = self.cuerpo()
        c["HostConfig"]["Mounts"].append({"Type": "volume", "Source": "omega-exec", "Target": "/x",
                                          "VolumeOptions": {"Subpath": kube.credential_name(EID)}})
        self.rechaza(c, "credencial")
        c = self.cuerpo()
        c["HostConfig"]["Mounts"][0]["VolumeOptions"]["Subpath"] = "../omega-datos"
        self.rechaza(c, "fuera del volumen")
        c = self.cuerpo(); c["HostConfig"]["Mounts"][0]["Source"] = "omega-datos"
        self.rechaza(c, "fuera del volumen")

    def test_subruta_fuera_de_la_raiz_se_rechaza_antes_de_crear_carpetas(self):
        job = self.job("scan")
        job["spec"]["template"]["spec"]["containers"][0]["volumeMounts"][0]["subPath"] = "../../escape"
        with self.assertRaises(ContenedorRechazado):
            self.docker.contenedor(job)
        self.assertFalse((self.raiz.parent / "escape").exists())


class Recursos(Base):
    def test_espacio_y_credencial_son_carpetas_privadas_que_se_borran_completas(self):
        self.docker.create(kube.PVC, kube.volume_spec(EID, "semgrep"))
        self.docker.create(kube.SECRET, kube.secret_spec(EID, "token-efimero"))
        token = self.raiz / kube.credential_name(EID) / "token"
        self.assertEqual(token.read_text(), "token-efimero")
        self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE((self.raiz / self.workspace).stat().st_mode), 0o700)
        # prepare deja el repo sin escritura: la limpieza igual tiene que poder borrarlo.
        repo = self.raiz / self.workspace / "repo" / "src"
        repo.mkdir(parents=True)
        (repo / "a.py").write_text("x")
        (repo / "a.py").chmod(0o440); repo.chmod(0o550); repo.parent.chmod(0o550)
        nombres = {i["metadata"]["name"]: i["metadata"]["labels"] for i in self.docker.list(kube.PVC, "x")}
        self.assertEqual(nombres, {self.workspace: {"app.kubernetes.io/part-of": "omega-v2",
                                                    "omega-evaluation": EID, "omega-role": "workspace"}})
        self.assertEqual([i["metadata"]["labels"]["omega-role"] for i in self.docker.list(kube.SECRET, "x")],
                         ["credential"])
        self.docker.delete(kube.PVC, self.workspace)
        self.docker.delete(kube.SECRET, kube.credential_name(EID))
        self.assertEqual(list(self.raiz.iterdir()), [])

    def test_no_borra_carpetas_ni_contenedores_ajenos(self):
        (self.raiz / "otra-cosa").mkdir()
        with self.assertRaises(ContenedorRechazado):
            self.docker.delete(kube.PVC, "otra-cosa")
        with self.assertRaises(ContenedorRechazado):
            self.docker.delete(kube.API, "postgres")
        self.assertEqual(self.docker.list(kube.PVC, "x"), [])

    def test_crear_job_crea_e_inicia_el_contenedor_y_devuelve_lo_admitido(self):
        (self.raiz / self.workspace / "repo").mkdir(parents=True)
        admitido = self.docker.create(kube.API, self.job("scan"))
        nombre = "omega-" + EID[3:] + "-semgrep-scan"
        self.assertEqual([(m, r) for m, r, _ in self.docker.llamadas],
                         [("POST", "/containers/create?name=" + nombre), ("POST", "/containers/" + nombre + "/start")])
        detalle = kube.execution_details(admitido)
        self.assertEqual(detalle["namespace"], "docker")
        self.assertEqual(detalle["resources"], {"limits": {"cpu": "2", "memory": "3072Mi"}})

    def test_imagen_ausente_tiene_error_propio(self):
        (self.raiz / self.workspace / "repo").mkdir(parents=True)
        self.docker.respuestas[("POST", "/containers/create")] = (404, b'{"message":"No such image: x"}')
        with self.assertRaises(ImagenAusente):
            self.docker.create(kube.API, self.job("scan"))


class Espera(Base):
    nombre = "omega-" + "b" * 20 + "-semgrep-scan"

    def esperar(self, *estados, **kw):
        self.docker.estados = list(estados)
        return self.docker.wait_job(self.nombre, **kw)

    def test_resultados(self):
        corriendo = {"Status": "running"}
        self.assertEqual(self.esperar(corriendo, {"Status": "exited", "ExitCode": 0}), "succeeded")
        self.assertEqual(self.esperar({"Status": "exited", "ExitCode": 2}), "failed")
        self.assertEqual(self.esperar({"Status": "exited", "ExitCode": 0, "OOMKilled": True}), "failed")
        self.assertEqual(self.esperar(None), "missing")

    def test_cancelacion_y_plazo_retiran_el_contenedor(self):
        self.assertEqual(self.esperar({"Status": "running"}, cancelled=lambda: True), "cancelled")
        self.assertIn(("DELETE", "/containers/" + self.nombre + "?force=1", None), self.docker.llamadas)
        capturado = []
        self.assertEqual(self.esperar(timeout=0, before_timeout_delete=lambda: capturado.append(1)), "timed_out")
        self.assertEqual(capturado, [1])

    def test_diagnostico_en_lenguaje_claro(self):
        self.docker.estados = [{"Status": "exited", "ExitCode": 137, "OOMKilled": True}]
        self.assertIn("Sin memoria", self.docker.job_diagnostic(self.nombre))
        self.docker.estados = [{"Status": "exited", "ExitCode": 124}]
        self.assertIn("timeout", self.docker.job_diagnostic(self.nombre))
        self.docker.estados = [{"Status": "exited", "ExitCode": 3}]
        self.assertEqual(self.docker.exit_code(self.nombre), 3)

    def test_logs_multiplexados(self):
        trama = lambda s, t: bytes([s, 0, 0, 0]) + len(t).to_bytes(4, "big") + t
        self.assertEqual(_demux(trama(1, b"hola\n") + trama(2, b"error\n")), b"hola\nerror\n")
        self.assertEqual(_demux(b"texto plano"), b"texto plano")


class Reconciliacion(Base):
    def test_el_worker_limpia_restos_de_evaluaciones_terminadas(self):
        self.docker.create(kube.PVC, kube.volume_spec(EID, "semgrep"))
        self.docker.create(kube.SECRET, kube.secret_spec(EID, "t" * 12))
        nombre = "omega-" + EID[3:] + "-semgrep-scan"
        contenedor = [{"Names": ["/" + nombre], "Labels": kube.tags(EID, "scanner")}]
        self.docker.respuestas[("GET", "/containers/json?all=1")] = (200, json.dumps(contenedor).encode())
        with patch.object(worker.data, "state", return_value="succeeded"):
            self.assertEqual(worker.reconcile(self.docker), 3)
        self.assertEqual(list(self.raiz.iterdir()), [])

    def test_no_toca_evaluaciones_en_curso(self):
        self.docker.create(kube.PVC, kube.volume_spec(EID, "semgrep"))
        with patch.object(worker.data, "state", return_value="running"):
            self.assertEqual(worker.reconcile(self.docker), 0)
        self.assertTrue((self.raiz / self.workspace).is_dir())


class Configuracion(unittest.TestCase):
    def test_modo_docker_exige_url_del_core_y_valores_validos(self):
        with patch.object(config, "EJECUTOR", "docker"):
            self.assertIn("OMEGA_CORE_URL", " ".join(config.errores("worker")))
            with patch.object(config, "CORE_URL", "http://core:8080"):
                self.assertEqual(config.errores("worker"), [])
                with patch.object(config, "DOCKER_RED", "host"):
                    self.assertIn("OMEGA_DOCKER_RED", " ".join(config.errores("worker")))
                with patch.object(config, "DOCKER_HOST", "ssh://x"):
                    self.assertIn("OMEGA_DOCKER_HOST", " ".join(config.errores("worker")))
        with patch.object(config, "EJECUTOR", "podman"):
            self.assertIn("OMEGA_EJECUTOR", " ".join(config.errores("core")))

    def test_imagen_del_backend_segun_ejecutor(self):
        digest = config.REGISTRY + "/omega-backend@sha256:" + "a" * 64
        self.assertTrue(worker.imagen_valida(digest))
        self.assertFalse(worker.imagen_valida(BACKEND))
        with patch.object(config, "EJECUTOR", "docker"):
            self.assertTrue(worker.imagen_valida(BACKEND))
            self.assertTrue(worker.imagen_valida(digest))
            self.assertFalse(worker.imagen_valida("omega-backend:latest"))
            self.assertFalse(worker.imagen_valida("omega-backend"))
            self.assertIsInstance(worker.ejecutor(), Docker)

    def test_dast_queda_fuera_en_docker(self):
        with patch.object(config, "PROFILE", "local"):
            con_kubernetes = engines.enabled_images()
            with patch.object(config, "EJECUTOR", "docker"):
                en_docker = engines.enabled_images()
        if "dast" in con_kubernetes:
            self.assertNotIn("dast", en_docker)
        self.assertNotIn("dotnet", en_docker)
        self.assertEqual(set(con_kubernetes) - {"dast", "dotnet"}, set(en_docker))


class SecretosEnArchivos(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        raiz = Path(tmp.name)
        for nombre, valor in (("EJECUTOR", "docker"),
                              ("DEFECTDOJO_TOKEN_FILE", raiz / "secretos/defectdojo/token"),
                              ("SCHEDULE_GIT_DIR", raiz / "secretos/git")):
            p = patch.object(config, nombre, valor)
            p.start()
            self.addCleanup(p.stop)
        self.raiz = raiz

    def test_escribe_y_quita_archivos_privados_sin_kubernetes(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("KUBERNETES_SERVICE_HOST", None)
            secretos.escribir(secretos.DEFECTDOJO, "token", "valor-secreto-1")
        archivo = self.raiz / "secretos/defectdojo/token"
        self.assertEqual(archivo.read_text(), "valor-secreto-1")
        self.assertEqual(stat.S_IMODE(archivo.stat().st_mode), 0o600)
        secretos.escribir(secretos.DEFECTDOJO, "token", "valor-secreto-2")
        self.assertEqual(archivo.read_text(), "valor-secreto-2")
        secretos.escribir(secretos.DEFECTDOJO, "token", None)
        self.assertFalse(archivo.exists())

    def test_el_token_git_se_lee_con_la_misma_clave(self):
        url = "https://gitlab.com/grupo/repo"
        secretos.escribir(secretos.GIT, secretos.clave_repositorio(url), "glpat-0123456789")
        self.assertEqual(secretos.token_git(url), "glpat-0123456789")
        self.assertNotIn("2 minutos", secretos.aviso())

    def test_un_cliente_explicito_sigue_usando_la_api(self):
        llamadas = []

        class Cliente:
            def request(self, *a, **k):
                llamadas.append(a)
                return {}
        secretos.escribir(secretos.DEFECTDOJO, "token", "valor-secreto-1", cliente=Cliente())
        self.assertEqual(llamadas[0][0], "PATCH")
        self.assertFalse((self.raiz / "secretos").exists())


if __name__ == "__main__":
    unittest.main()
