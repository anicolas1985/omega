"""1.3.0: lectura del código (partes, campos de endpoints, evidencias, fragmentos), modelo de vistas y página de diagramas."""
import importlib
import json
import os
import re
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from escaner import analisis, contrato, estructura
from escaner.endpoints import Endpoint, extraer_de_codigo
from escaner.modelo import Hallazgo

SPRING = """package app;
@RestController
@RequestMapping("/api")
public class ClienteController {
    @PostMapping("/clientes/{id}/tarjetas")
    public ResponseEntity<TarjetaRespuesta> alta(@PathVariable("id") Long id,
                                                 @RequestParam(required = false) String origen,
                                                 @Valid @RequestBody TarjetaDto dto) {
        log.info("alta {}", dto.getCvv());
        return ResponseEntity.ok(servicio.alta(id, dto));
    }

    @GetMapping("/clientes")
    public List<ClienteDto> listar() { return servicio.todos(); }

    @DeleteMapping("/clientes/{id}")
    public ResponseEntity<?> borrar(@PathVariable Long id) { return ResponseEntity.ok().build(); }
}
"""
DTO = """public class TarjetaDto {
    private String numero;
    private String cvv;
    private String titular;
    private static final long serialVersionUID = 1L;
}
"""
RESPUESTA = "public record TarjetaRespuesta(Long id, String ultimos4) {}\n"
CLIENTE = "public class ClienteDto { private String nombre; private String email; }\n"
VISTA = """@Controller
public class Inicio {
    @GetMapping("/")
    public String inicio(Model model) { return "index"; }
}
"""
EXPRESS = """const app = express();
app.post("/api/login", (req, res) => {
  const { usuario, clave } = req.body;
  const recordar = req.query.recordar;
  res.json({ token: firmar(usuario), vence: 30 });
});
app.get("/api/pedidos/:id", (req, res) => {
  res.json(buscar(req.params.id));
});
"""
FASTAPI = """from pydantic import BaseModel
class Alta(BaseModel):
    email: str
    password: str

@app.post("/usuarios", response_model=Alta)
def alta(datos: Alta, invitacion: str = None):
    return datos
"""


def escribir(raiz: Path, archivos: dict[str, str]) -> list[str]:
    for ruta, texto in archivos.items():
        (raiz / ruta).parent.mkdir(parents=True, exist_ok=True)
        (raiz / ruta).write_text(texto)
    return sorted(archivos)


def h(tipo="sast", regla="r", archivo="src/A.java", linea=3, p="P2", titulo="t", **kw):
    return Hallazgo(tipo=tipo, regla=regla, titulo=titulo, severidad="alta", herramientas=("semgrep",), archivo=archivo,
                    linea=linea, prioridad=p, **kw)


class LecturaDelCodigo(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.raiz, True)

    def _campos(self, archivos: dict[str, str]) -> dict:
        rutas = escribir(self.raiz, archivos)
        endpoints = [ep for r in rutas for ep in extraer_de_codigo((self.raiz / r).read_text(), r)]
        datos = estructura.leer_estructura(self.raiz, rutas, endpoints)
        return {(c["metodo"], c["ruta"]): c for c in datos["campos"]}

    def test_spring_lee_parametros_cuerpo_y_respuesta(self):
        c = self._campos({"src/ClienteController.java": SPRING, "src/TarjetaDto.java": DTO,
                          "src/TarjetaRespuesta.java": RESPUESTA, "src/ClienteDto.java": CLIENTE, "src/Inicio.java": VISTA})
        alta = c[("POST", "/clientes/{id}/tarjetas")]
        self.assertEqual(alta["entra"]["ruta"], [{"nombre": "id", "tipo": "Long"}])
        self.assertEqual([x["nombre"] for x in alta["entra"]["consulta"]], ["origen"])
        self.assertEqual([x["nombre"] for x in alta["entra"]["cuerpo"]["campos"]], ["numero", "cvv", "titular"])
        self.assertEqual([x["nombre"] for x in alta["sale"]["campos"]], ["id", "ultimos4"])
        self.assertEqual(c[("GET", "/clientes")]["sale"]["tipo"], "ClienteDto[]")
        self.assertFalse(c[("DELETE", "/clientes/{id}")]["sale"]["conocido"], "ResponseEntity<?> no se puede saber")
        self.assertTrue(c[("GET", "/")]["sale"]["pagina"])

    def test_express_y_fastapi(self):
        c = self._campos({"server.js": EXPRESS, "api.py": FASTAPI})
        login = c[("POST", "/api/login")]
        self.assertEqual([x["nombre"] for x in login["entra"]["cuerpo"]["campos"]], ["usuario", "clave"])
        self.assertEqual([x["nombre"] for x in login["entra"]["consulta"]], ["recordar"])
        self.assertEqual([x["nombre"] for x in login["sale"]["campos"]], ["token", "vence"])
        self.assertFalse(c[("GET", "/api/pedidos/:id")]["sale"]["conocido"])
        alta = c[("POST", "/usuarios")]
        self.assertEqual([x["nombre"] for x in alta["entra"]["cuerpo"]["campos"]], ["email", "password"])
        self.assertEqual([x["nombre"] for x in alta["entra"]["consulta"]], ["invitacion"])

    def test_partes_con_pom_y_package_en_la_raiz(self):
        partes = estructura.detectar_partes(["pom.xml", "package.json", "src/main/java/A.java", "tools/aws/go.mod",
                                             "src/test/e2e/package.json", "terraform/main.tf"])
        por_id = {p["id"]: p for p in partes}
        self.assertEqual((por_id["raiz"]["lenguaje"], por_id["raiz"]["tipo"]), ("Java", "app"))
        self.assertEqual(por_id["tools-aws"]["tipo"], "herramientas")
        self.assertEqual(por_id["src-test-e2e"]["tipo"], "pruebas")
        self.assertIn("infra", por_id)
        self.assertEqual(estructura.parte_de("src/test/e2e/x.spec.js", partes), "src-test-e2e")
        self.assertEqual(estructura.parte_de("tools/aws/main.go", partes), "tools-aws")
        self.assertEqual(estructura.parte_de("src/main/java/A.java", partes), "raiz")

    def test_fragmentos_tapan_secretos(self):
        escribir(self.raiz, {"conf.py": "a = 1\nAWS_SECRET = 'AKIAABCDEFGHIJKLMNOP'\nb = 2\n"})
        frag = estructura.fragmentos(self.raiz, [h("secreto", "aws-key", "conf.py", 2, "P1")])["conf.py:2"]
        self.assertEqual(frag["marcada"], 2)
        texto = " ".join(t for _, t in frag["lineas"])
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", texto)
        self.assertIn("AKIA********", texto)

    def test_no_lee_fuera_del_repo(self):
        afuera = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, afuera, True)
        (afuera / "secreto.txt").write_text("x\n")
        (self.raiz / "enlace.txt").symlink_to(afuera / "secreto.txt")
        self.assertEqual(estructura.fragmentos(self.raiz, [h(archivo="enlace.txt", linea=1)]), {})


class ModeloDeVistas(unittest.TestCase):
    def test_clasifica_por_la_linea_de_codigo_y_no_por_el_titulo(self):
        log = h("datos", "reglas.banco.log-dato-sensible", "src/A.java", 9, "P2",
                titulo="Posible log de dato sensible (CVV, tarjeta, clave, PIN)")
        frag = {"src/A.java:9": {"lineas": [[9, 'log.info("login {}", password);']], "marcada": 9}}
        clasif = analisis._clasificar_hallazgos([log], {}, frag)
        self.assertEqual(list(clasif), [("credencial", "logs")])

    def test_regla_de_tls_en_terraform_no_se_atribuye_a_un_dato(self):
        tls = h("sast", "terraform.azure.storage-use-secure-tls-policy", "infra/main.tf", 4, titulo="minimum TLS")
        self.assertEqual(dict(analisis._clasificar_hallazgos([tls], {})), {})

    def test_vista_datos_usa_evidencias_y_hallazgos(self):
        ficha = {"metodo": "POST", "ruta": "/login", "archivo": "a.js", "linea": 1, "categorias_entra": ["credencial"],
                 "categorias_sale": []}
        evid = {"hash_claves": [{"archivo": "Seg.java", "linea": 4, "texto": "BCryptPasswordEncoder"}]}
        log = h("datos", "reglas.banco.log-dato-sensible", "a.js", 5, "P1")
        frag = {"a.js:5": {"lineas": [[5, "console.log(clave)"]], "marcada": 5}}
        datos = analisis.vista_datos([log], [ficha], evid, {}, [], frag, True)
        fila = datos["filas"][0]
        self.assertEqual(fila["id"], "credencial")
        self.assertEqual((fila["estados"]["guardar"], fila["estados"]["logs"], fila["estados"]["terceros"]), ("aviso", "mal", "nose"))
        nodo = next(n for etapa, nodos in fila["recorrido"] if etapa == "Termina en" for n in nodos if n["e"] == "mal")
        self.assertEqual(nodo["frag"]["marcada"], 5)

    def test_actualizar_agrupa_por_paquete_y_separa_desarrollo(self):
        hs = [h("sca", "CVE-1", "pom.xml", 0, "P1", paquete="log4j-core", version="2.14.1", version_corregida="2.15.0", cve="CVE-1"),
              h("sca", "CVE-2", "pom.xml", 0, "P1", paquete="log4j-core", version="2.14.1", version_corregida="2.17.1", cve="CVE-2"),
              h("sca", "CVE-3", "test/package-lock.json", 0, "P3", paquete="mocha", version="8.1.3", version_corregida="10.2.0")]
        sbom = {"metadata": {"component": {"bom-ref": "app"}},
                "components": [{"bom-ref": "l", "name": "log4j-core"}, {"bom-ref": "m", "name": "mocha", "scope": "optional"}],
                "dependencies": [{"ref": "app", "dependsOn": ["l", "m"]}]}
        a = analisis.vista_actualizar(hs, sbom, estructura.detectar_partes(["pom.xml", "test/package.json"]))
        self.assertEqual([(x["paquete"], x["corregida"], x["total"], x["directa"]) for x in a["produccion"]],
                         [("log4j-core", "2.17.1", 2, True)])
        self.assertEqual([x["paquete"] for x in a["desarrollo"]], ["mocha"])

    def test_ficha_de_endpoint_con_riesgos_del_metodo(self):
        eps = [Endpoint("POST", "/a", "s.js", 2, "Express"), Endpoint("GET", "/b", "s.js", 10, "Express")]
        campos = [{"metodo": "POST", "ruta": "/a", "archivo": "s.js", "linea": 2,
                   "entra": {"ruta": [], "consulta": [], "encabezados": [],
                             "cuerpo": {"tipo": "JSON", "campos": [{"nombre": "password", "tipo": ""}], "conocido": True}},
                   "sale": {"tipo": "JSON", "campos": [{"nombre": "email", "tipo": ""}], "conocido": True}}]
        vista, fichas = analisis.vista_endpoints(eps, campos, [h(archivo="s.js", linea=4, p="P1"), h(archivo="s.js", linea=12)], [], {})
        a = next(f for f in fichas if f["ruta"] == "/a")
        self.assertEqual((a["categorias_entra"], a["categorias_sale"], len(a["riesgos"])), (["credencial"], ["email"], 1))
        self.assertEqual(vista["resumen"]["con_graves"], 1)

    def test_contrato_lleva_los_campos(self):
        campos = [{"metodo": "POST", "ruta": "/login", "archivo": "s.js", "linea": 2,
                   "entra": {"ruta": [], "consulta": [{"nombre": "recordar", "tipo": ""}], "encabezados": [],
                             "cuerpo": {"tipo": "JSON", "campos": [{"nombre": "clave", "tipo": "String"}], "conocido": True}},
                   "sale": {"tipo": "JSON", "campos": [{"nombre": "token", "tipo": ""}], "conocido": True}}]
        doc, _ = contrato.construir("r", "c", [Endpoint("POST", "/login", "s.js", 2, "Express")], [], campos)
        op = doc["paths"]["/login"]["post"]
        esquema = op["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(esquema["properties"]["clave"]["x-omega-dato"], "credencial")
        self.assertEqual(op["parameters"][0]["in"], "query")
        self.assertIn("token", op["responses"]["200"]["content"]["application/json"]["schema"]["properties"])


class PaginaDeDiagramas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raiz = Path(tempfile.mkdtemp())
        for carpeta in ("config", "historial", "informes/pagos/nuevo/extra", "informes/pagos/viejo"):
            (cls.raiz / carpeta).mkdir(parents=True)
        hallazgos = {"hallazgos": [
            {"tipo": "secreto", "regla": "aws-key", "titulo": "AWS <key>", "severidad": "critica", "herramientas": ["gitleaks"],
             "archivo": "tools/aws/main.go", "linea": 2, "prioridad": "P1"},
            {"tipo": "sca", "regla": "CVE-1", "titulo": "x", "severidad": "alta", "herramientas": ["grype"], "archivo": "pom.xml",
             "paquete": "log4j-core", "version": "2.14.1", "version_corregida": "2.17.1", "cve": "CVE-1", "prioridad": "P1"},
            {"tipo": "datos", "regla": "reglas.banco.log-dato-sensible", "titulo": "log", "severidad": "alta",
             "herramientas": ["semgrep"], "archivo": "src/Login.java", "linea": 5, "prioridad": "P2"}]}
        for nombre in ("nuevo", "viejo"):
            esc = cls.raiz / "informes" / "pagos" / nombre
            (esc / "hallazgos.json").write_text(json.dumps(hallazgos))
            (esc / "metadata.json").write_text(json.dumps({"repo": "pagos", "commit": "abc1234"}))
        nuevo = cls.raiz / "informes" / "pagos" / "nuevo"
        (nuevo / "extra" / "endpoints.json").write_text(json.dumps([{"metodo": "POST", "ruta": "/login", "archivo": "src/Login.java",
                                                                     "linea": 3, "origen": "Spring"}]))
        (nuevo / "extra" / "estructura.json").write_text(json.dumps({
            "partes": estructura.detectar_partes(["pom.xml", "tools/aws/go.mod"]),
            "campos": [{"metodo": "POST", "ruta": "/login", "archivo": "src/Login.java", "linea": 3,
                        "entra": {"ruta": [], "consulta": [], "encabezados": [],
                                  "cuerpo": {"tipo": "LoginDto", "campos": [{"nombre": "password", "tipo": "String"}], "conocido": True}},
                        "sale": {"tipo": "Página HTML", "campos": [], "conocido": True, "pagina": True}}],
            "evidencias": {}}))
        (nuevo / "extra" / "fragmentos.json").write_text(json.dumps(
            {"src/Login.java:5": {"lineas": [[5, "log.info(password); // <script>"]], "marcada": 5}}))
        entorno = {"OMEGA_WEB_CONFIG": str(cls.raiz / "config"), "OMEGA_WEB_HISTORIAL": str(cls.raiz / "historial"),
                   "OMEGA_WEB_INFORMES": str(cls.raiz / "informes")}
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

    def _get(self, ruta: str) -> str:
        with urllib.request.urlopen(self.base + ruta, timeout=10) as r:
            self.assertEqual(r.status, 200)
            return r.read().decode()

    def test_las_cuatro_vistas_sin_estilos_ni_scripts_en_linea(self):
        for v in ("partes", "actualizar", "datos", "endpoints", "inventada"):
            for esc in ("nuevo", "viejo"):
                texto = self._get(f"/corrida/diagramas?i=pagos/{esc}&v={v}")
                self.assertNotIn("<script", texto)
                self.assertIsNone(re.search(r'\sstyle="', texto))

    def test_parte_con_hallazgos_y_codigo_escapado(self):
        texto = self._get("/corrida/diagramas?i=pagos/nuevo&v=partes&parte=raiz")
        self.assertIn("Hallazgos de", texto)
        self.assertIn("log.info(password); // &lt;script&gt;", texto)
        self.assertNotIn("AWS <key>", texto)

    def test_endpoint_muestra_campos_y_datos(self):
        texto = self._get("/corrida/diagramas?i=pagos/nuevo&v=endpoints")
        self.assertIn("<code>password</code>", texto)
        self.assertIn("recibe contraseña", texto)
        self.assertIn("Página HTML", texto)

    def test_recorrido_y_paso(self):
        texto = self._get("/corrida/diagramas?i=pagos/nuevo&v=datos&dato=credencial&paso=1-0")
        self.assertIn("Recorrido: Contraseñas", texto)
        viejo = self._get("/corrida/diagramas?i=pagos/viejo&v=datos")
        self.assertIn("anterior a 1.3.0", viejo)

    def test_escaneo_inexistente(self):
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(self.base + "/corrida/diagramas?i=../../etc", timeout=10)


if __name__ == "__main__":
    unittest.main()
