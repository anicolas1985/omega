"""Tokens de integraciones guardados en Secrets desde Ajustes: solo escritura, solo administradores."""
import base64
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import yaml

from omega import api, auth, config, data, defectdojo, secretos
from auth_apoyo import aceptar_clave_inicial
from omega.web import schedules
from test_identidad_informes import ADMIN_PASSWORD, Client

TOKEN = "glpat-SoloLectura_0123456789"
RAIZ = Path(__file__).resolve().parent.parent


class FakeKube:
    """Registra las llamadas a la API de Kubernetes; `faltan` son Secrets que todavía no existen."""
    def __init__(self, faltan=(), error=None):
        self.calls, self.faltan, self.error = [], set(faltan), error

    def request(self, method, path, payload=None, content_type="application/json"):
        if self.error:
            raise urllib.error.HTTPError(path, self.error, "x", {}, io.BytesIO(b"{}"))
        self.calls.append((method, path, payload, content_type))
        if method == "PATCH" and path.rsplit("/", 1)[1] in self.faltan:
            return {"_missing": True}
        return {}


class Escritura(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        parche = patch.object(data, "ROOT", Path(self.temp.name))
        parche.start()
        self.addCleanup(parche.stop)
        self.addCleanup(self.temp.cleanup)
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "sin-alta"
        data.initialize(); auth.initialize(); schedules.initialize()

    def auditoria(self):
        with data.connect() as con:
            return json.dumps([dict(r) for r in con.execute("SELECT * FROM audit_log")])

    def test_token_de_defectdojo_va_al_secret_sin_quedar_en_la_auditoria(self):
        k = FakeKube()
        r = secretos.guardar_token_defectdojo("admin", {"token": "  " + TOKEN + "\n"}, cliente=k)
        self.assertTrue(r["guardado"])
        self.assertNotIn(TOKEN, json.dumps(r))
        method, path, payload, ctype = k.calls[0]
        self.assertEqual((method, path, ctype),
                         ("PATCH", "/api/v1/namespaces/omega-system/secrets/omega-defectdojo", "application/merge-patch+json"))
        self.assertEqual(base64.b64decode(payload["data"]["token"]).decode(), TOKEN)
        self.assertNotIn(TOKEN, self.auditoria())
        self.assertIn("token reemplazado", self.auditoria())

    def test_si_el_secret_no_existe_se_crea_opaco_con_ese_nombre(self):
        k = FakeKube(faltan={"omega-defectdojo"})
        secretos.guardar_token_defectdojo("admin", {"token": TOKEN}, cliente=k)
        method, path, payload, _ = k.calls[1]
        self.assertEqual((method, path), ("POST", "/api/v1/namespaces/omega-system/secrets"))
        self.assertEqual((payload["metadata"]["name"], payload["type"]), ("omega-defectdojo", "Opaque"))
        self.assertEqual(base64.b64decode(payload["data"]["token"]).decode(), TOKEN)

    def test_quitar_borra_solo_la_clave_y_no_crea_nada(self):
        k = FakeKube(faltan={"omega-defectdojo"})
        secretos.guardar_token_defectdojo("admin", {"quitar": True}, cliente=k)
        self.assertEqual(len(k.calls), 1)
        self.assertEqual(k.calls[0][2], {"data": {"token": None}})

    def test_validaciones(self):
        k = FakeKube()
        for token in ("corto", "con espacio adentro", "x" * 513, None, 123):
            with self.assertRaises(ValueError):
                secretos.guardar_token_defectdojo("admin", {"token": token}, cliente=k)
        with self.assertRaises(ValueError):
            secretos.escribir("omega-auth", "token", TOKEN, cliente=k)  # otro Secret: nunca
        with self.assertRaises(ValueError):
            secretos.escribir("omega-schedule-git", "repo-x", TOKEN, cliente=k)  # retirado: los tokens Git van en la bóveda
        self.assertEqual(k.calls, [])

    def test_sin_permiso_en_kubernetes_o_fuera_del_cluster(self):
        with self.assertRaises(secretos.SinAcceso):
            secretos.guardar_token_defectdojo("admin", {"token": TOKEN}, cliente=FakeKube(error=403))
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(secretos.SinAcceso):
                secretos.guardar_token_defectdojo("admin", {"token": TOKEN})


class PermisosApi(unittest.TestCase):
    """El servidor rechaza a quien no tiene «ajustes», aunque arme la solicitud a mano."""
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.original = (data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS)
        data.ROOT = root / "datos"
        (root / "admin-password").write_text(ADMIN_PASSWORD + "\n")
        auth.BOOTSTRAP_FILE = root / "admin-password"
        auth.ITERATIONS = 2_000
        data.initialize(); auth.initialize(); defectdojo.initialize(); schedules.initialize()
        aceptar_clave_inicial()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        cls.admin = Client(cls.base)
        assert cls.admin.login("admin", ADMIN_PASSWORD)[0] == 200
        for name, role in (("ana.dos", "analista"), ("rev.dos", "revisor")):
            status, body = cls.admin.call("POST", "/api/users", {"username": name, "display": name, "role": role,
                                                                 "password": "clave-de-" + name + "-segura"})
            assert status == 201, body

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()
        data.ROOT, auth.BOOTSTRAP_FILE, auth.ITERATIONS = cls.original
        cls.temp.cleanup()

    def test_solo_administradores(self):
        for name in ("ana.dos", "rev.dos"):
            client = Client(self.base)
            self.assertEqual(client.login(name, "clave-de-" + name + "-segura")[0], 200)
            self.assertEqual(client.call("POST", "/api/settings/defectdojo/token", {"token": TOKEN})[0], 403)
        self.assertEqual(Client(self.base).call("POST", "/api/settings/defectdojo/token", {"token": TOKEN})[0], 401)

    def test_administrador_fuera_de_kubernetes_recibe_un_error_claro(self):
        with patch.dict(os.environ, {}, clear=True):
            status, body = self.admin.call("POST", "/api/settings/defectdojo/token", {"token": TOKEN})
        self.assertEqual(status, 503)
        self.assertIn("Kubernetes", body["error"])
        self.assertNotIn(TOKEN, json.dumps(body))
        self.assertEqual(self.admin.call("GET", "/api/settings/git-tokens")[0], 404)  # retirada: bóveda por alias


class Manifiestos(unittest.TestCase):
    def docs(self, nombre):
        return list(yaml.safe_load_all((RAIZ / "infra/k8s/omega-system" / nombre).read_text()))

    def test_rbac_minimo_y_admision_alineados_con_el_codigo(self):
        docs = {d["kind"]: d for d in self.docs("core-secretos.yaml")}
        reglas = docs["Role"]["rules"]
        verbos = {v for r in reglas for v in r["verbs"]}
        self.assertEqual(verbos, {"patch", "create"})  # nunca get, list ni watch
        patch_regla = next(r for r in reglas if "patch" in r["verbs"])
        self.assertEqual(sorted(patch_regla["resourceNames"]), sorted(secretos.NOMBRES))
        expresion = docs["ValidatingAdmissionPolicy"]["spec"]["validations"][0]["expression"]
        for nombre in secretos.NOMBRES:
            self.assertIn("'" + nombre + "'", expresion)
        self.assertIn("Opaque", expresion)
        self.assertIn("system:serviceaccount:omega-system:omega-core",
                      docs["ValidatingAdmissionPolicy"]["spec"]["matchConditions"][0]["expression"])
        self.assertIn("core-secretos.yaml", (RAIZ / "infra/k8s/omega-system/kustomization.yaml").read_text())

    def test_el_core_monta_los_tokens_y_usa_su_cuenta(self):
        core = next(d for d in self.docs("deployment.yaml") if d["kind"] == "Deployment" and d["metadata"]["name"] == "omega-core")
        pod = core["spec"]["template"]
        self.assertEqual(pod["spec"]["serviceAccountName"], "omega-core")
        self.assertTrue(pod["spec"]["automountServiceAccountToken"])
        montajes = {m["name"]: m["mountPath"] for m in pod["spec"]["containers"][0]["volumeMounts"]}
        self.assertNotIn("schedule-git", montajes)
        self.assertEqual(montajes["defectdojo"], str(config.DEFECTDOJO_TOKEN_FILE.parent))
        volumenes = {v["name"]: v["secret"]["secretName"] for v in pod["spec"]["volumes"] if "secret" in v}
        self.assertEqual(volumenes["defectdojo"], secretos.DEFECTDOJO)
        self.assertNotIn("omega-schedule-git", volumenes.values())
        self.assertNotIn("OMEGA_SCHEDULE_GIT_TOKENS", json.dumps(core))


if __name__ == "__main__":
    unittest.main()
