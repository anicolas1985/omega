import io
import re
import unittest
import zipfile
from unittest.mock import patch
from urllib.request import Request
from omega_v2.v3 import git_source, report, source

def archive(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, value in files.items():
            z.writestr(name, value)
    return buf.getvalue()

class Recorrido(unittest.TestCase):
    def test_plan_por_fuente(self):
        for name, expected in (("app.py", {"semgrep","cdxgen","trivy","trivy-fs"}),
                               ("README.md", {"trivy-fs"}), ("main.tf", {"trivy-fs"}),
                               ("pom.xml", {"cdxgen","trivy","trivy-fs"})):
            with self.subTest(name=name), patch.object(source.data,"store_input",return_value="src-demo"):
                d = source.inspect(archive({name:"contenido"}), "application/zip")
                self.assertEqual(expected, {s["motor"] for s in d["scans"]})

    def test_token_no_se_reenvia_al_redireccionar(self):
        req = Request("https://api.github.com/repos/grupo/demo/zipball",headers={"Authorization":"Bearer valor"})
        redirect = git_source.ArchiveRedirect()
        redirected = redirect.redirect_request(req,None,302,"",{},"https://codeload.github.com/grupo/demo/zip")
        self.assertNotIn("Authorization", dict(redirected.header_items()))
        with self.assertRaises(ValueError):
            redirect.redirect_request(req,None,302,"",{},"https://otro.example/archive")

    def test_informe_portatil_con_evidencia(self):
        secret = "AKIAQWERTYUIOP123456"
        blob = archive({"src/app.py":'token = "'+secret+'"\n', "package.json":"{}", "tls.crt":"test"})
        f = dict(engine="trivy-fs",rule="aws-access-key",message="AWS key "+secret,capability="Secretos",
                 severity="alta",priority="P1",path="src/app.py",line=1,remediation="Rotar la clave.")
        item = dict(findings=[f],source_inventory={"endpoints":[],"crypto_files":["tls.crt"]},tools=[],engines=["trivy-fs"],
                    source_name="pagos<&>",context={},id="ev-demo",status="parcial",limitations=[],created="2026")
        with patch.object(report.data,"input_bytes",return_value=blob):
            html = report.render(item).decode()
        self.assertEqual(re.findall(r'<section class="seccion" id="([^"]+)"', html),
                         ["resumen","primeros","hallazgos","diagramas","datos-sensibles","cripto","practicas","contrato","herramientas","fuentes"])
        for text in ("Rotar la clave.","src/app.py:1","pagos&lt;&amp;&gt;","tls.crt","Lockfiles"):
            self.assertIn(text, html)
        self.assertNotIn(secret,html)
        self.assertNotIn("juice-shop",html)
        self.assertIsNone(re.search(r'(?:src|href)="(?:https?:)?//',html))
