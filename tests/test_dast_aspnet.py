import tempfile
import unittest
from pathlib import Path

from omega import dast_plan, dast_rutas
from tests.test_dast_correr import correr, resultado, sarif


class AspNetDastTest(unittest.TestCase):
    def test_ruta_y_query_explicita(self):
        texto = '''[Route("api/[controller]")]
public class DebinController : ControllerBase {
    [HttpGet("buscar")]
    public string Buscar([FromQuery(Name = "pk")] string id) {
        return id;
    }
}'''
        rutas, contratos = dast_rutas.mapa_de_rutas({"Debin.cs": texto})
        self.assertEqual(rutas["Debin.cs"], "/api/Debin/buscar")
        h = {"id": "H", "rule": "omega-csharp-flujo-xss", "path": "Debin.cs", "line": 5}
        plan = dast_plan.construir([h], lambda *_: "return id;", rutas, contratos)
        self.assertTrue(plan["hallazgos"][0]["ruta"].startswith("/api/Debin/buscar?pk="))

    def test_no_inventa_rutas_ni_reglas(self):
        texto = '[HttpGet("{id}")]\npublic string Get(string id) { return id; }'
        self.assertEqual(dast_rutas.mapa_de_rutas({"x.cs": texto})[0], {})
        c = dast_plan.comprobacion({"rule": "sql-injection"}, 'Request.Query["q"]', "/x", {"metodo": "GET"})
        self.assertIn("no soportada", c["sin_plan"])

    def test_runner_incluye_csharp(self):
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            (raiz / "Debin.cs").write_text('[HttpGet("/buscar")]\npublic string Get() { return Request.Query["q"]; }')
            plan, _ = correr.plan_desde_repo(raiz, sarif(resultado("omega-csharp-flujo-xss", "Debin.cs", 2)))
            self.assertTrue(plan["hallazgos"][0]["ruta"].startswith("/buscar?q="))

    def test_rutas_ambiguas_y_parametros_fuera_de_accion(self):
        varias = '[HttpGet("/a")] public string A() { return ""; } [HttpPost("/b")] public void B() {}'
        self.assertEqual(dast_rutas.mapa_de_rutas({"x.cs": varias})[0], {})
        texto = '[HttpGet("/a")]\npublic string A([FromQuery] string q) {\n return q;\n}\npublic string Otro() { return q; }'
        rutas, contratos = dast_rutas.mapa_de_rutas({"x.cs": texto})
        h = {"id": "H", "rule": "omega-csharp-flujo-xss", "path": "x.cs", "line": 5}
        plan = dast_plan.construir([h], lambda *_: "return q;", rutas, contratos)
        self.assertEqual(plan["hallazgos"], [])

    def test_request_query_directa(self):
        texto = '[HttpGet("/a")]\npublic string A() { return Request.Query["q"]; }'
        rutas, contratos = dast_rutas.mapa_de_rutas({"x.cs": texto})
        h = {"id": "H", "rule": "omega-csharp-flujo-xss", "path": "x.cs", "line": 2}
        plan = dast_plan.construir([h], lambda *_: 'return Request.Query["q"];', rutas, contratos)
        self.assertTrue(plan["hallazgos"][0]["ruta"].startswith("/a?q="))
