import json
import io
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request
from omega.web import git_source, report, source

def archive(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, value in files.items():
            z.writestr(name, value)
    return buf.getvalue()

class RespuestaPorPartes(io.BytesIO):
    """Respuesta HTTP simulada: se lee por bloques, como la real, y declara su tamaño."""
    def __init__(self, contenido):
        super().__init__(contenido)
        self.headers = {"Content-Length": str(len(contenido))}

class Abridor:
    """Reemplaza al opener de urllib: entrega las respuestas en orden y guarda los pedidos."""
    def __init__(self, *respuestas):
        self.respuestas, self.pedidos = list(respuestas), []
    def open(self, pedido, timeout=0):
        self.pedidos.append(pedido)
        return self.respuestas.pop(0)

class Recorrido(unittest.TestCase):
    def test_plan_por_fuente(self):
        for name, expected in (("app.py", {"semgrep","cdxgen","trivy","trivy-fs","dast"}),
                               ("README.md", {"trivy-fs"}), ("main.tf", {"trivy-fs"}),
                               ("pom.xml", {"cdxgen","trivy","trivy-fs"})):
            with self.subTest(name=name), patch.object(source.data,"store_input",return_value="src-demo"):
                d = source.inspect(archive({name:"contenido"}), "application/zip")
                actual = {s["motor"] for s in d["scans"]}
                self.assertEqual(expected, actual - source.extended.CATALOG.keys())
                if "bearer" in source.extended.images():
                    self.assertEqual("bearer" in actual, name == "app.py")

    def test_importar_url_de_cada_proveedor(self):
        for provider, project, endpoint in (
            ("github","https://github.com/grupo/repo.git","https://api.github.com/repos/grupo/repo/zipball/release"),
            ("gitlab","https://gitlab.com/grupo/sub/repo","https://gitlab.com/api/v4/projects/grupo%2Fsub%2Frepo/repository/archive.zip?sha=release")
        ):
            opener = Abridor(RespuestaPorPartes(json.dumps({"id":"a"*40,"sha":"a"*40}).encode()),
                             RespuestaPorPartes(archive({"app.py":"print(1)"})))
            with tempfile.TemporaryDirectory() as tmp, patch.object(source.data,"ROOT",Path(tmp)), \
                 patch.object(git_source,"build_opener",return_value=opener), \
                 patch.object(git_source,"allowed_providers",return_value=[provider]), \
                 patch.object(git_source,"credencial_git",return_value=("git-corp-ro","test")):
                source.data.initialize()
                result = git_source.inspect_git({"provider":provider,"project":project,"branch":"release","secret_alias":"git-corp-ro"})
                self.assertEqual((result["source_type"], result["secretAliasUsed"]), (provider, "git-corp-ro"))
                self.assertEqual(opener.pedidos[-1].full_url,endpoint.replace("release","a"*40))
                self.assertEqual(result["profile"]["lenguajes"],["python"])
        with self.assertRaises(ValueError):
            git_source.normalize_project("github","https://gitlab.com/grupo/repo")
        with patch.object(git_source,"allowed_providers",return_value=[]), self.assertRaises(ValueError):
            git_source.inspect_git({"provider":"gitlab","project":"grupo/repo"})

    def test_token_no_se_reenvia_al_redireccionar(self):
        req = Request("https://api.github.com/repos/grupo/demo/zipball",headers={"Authorization":"Bearer valor"})
        redirect = git_source.ArchiveRedirect()
        redirected = redirect.redirect_request(req,None,302,"",{},"https://codeload.github.com/grupo/demo/zip")
        self.assertNotIn("Authorization", dict(redirected.header_items()))
        with self.assertRaises(ValueError):
            redirect.redirect_request(req,None,302,"",{},"https://otro.example/archive")

    def test_informe_portatil_con_evidencia(self):
        _dast = patch("omega.validaciones_dinamicas.listar", return_value={"resultados": [], "resumen": {}})
        _dast.start()
        self.addCleanup(_dast.stop)
        secret = "AKIAQWERTYUIOP123456"
        blob = archive({"src/app.py":'token = "'+secret+'"\n', "package.json":"{}", "tls.crt":"test"})
        f = dict(engine="trivy-fs",rule="aws-access-key",message="AWS key "+secret,capability="Secretos",
                 severity="alta",priority="P1",path="src/app.py",line=1,remediation="Rotar la clave.")
        otro = dict(f, path="src/otro.py", line=2)
        fallo = dict(f, engine="dotnet", rule="control-no-ejecutado", capability="Control no ejecutado",
                     path="", line=None, message="Pasada cancelada sin evidencia")
        item = dict(findings=[f, otro, fallo],source_inventory={"endpoints":[],"crypto_files":["tls.crt"]},tools=[],engines=["trivy-fs"],
                    source_name="pagos<&>",context={},id="ev-demo",status="parcial",limitations=[],created="2026")
        with patch.object(report.data,"open_input",side_effect=lambda _eid: zipfile.ZipFile(io.BytesIO(blob))):
            html = report.render(item).decode()
        self.assertEqual(re.findall(r'<section class="seccion" id="([^"]+)"', html),
                         ["resumen","primeros","cobertura","contrato","hallazgos"])
        for text in ("Rotar la clave.","src/app.py:1","pagos&lt;&amp;&gt;","tls.crt","Lockfiles"):
            self.assertIn(text, html)
        self.assertEqual(html.count("Rotar la clave."), 1)
        self.assertEqual(html.count('class="fila-hz"'), 1)
        self.assertIn("src/otro.py:2", html)
        self.assertIn("No concluyente para el pase", html)
        self.assertIn("Pasada cancelada sin evidencia", html.split('id="cobertura"', 1)[1].split('id="contrato"', 1)[0])
        self.assertIn('<meta name="omega-informe" content="6">', html)
        self.assertNotIn(secret,html)
        self.assertNotIn("juice-shop",html)
        self.assertIsNone(re.search(r'(?:src|href)="(?:https?:)?//',html))
