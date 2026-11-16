import shlex
import subprocess
import tempfile
import os
import unittest
from datetime import datetime, timezone
from pathlib import Path

from escaner.consolidado import EscaneoRepo, Producto, filas_por_producto, tendencia, validar_productos
from escaner.dedupe import deduplicar, huella
from escaner.defectdojo import documento_dd, hallazgo_dd, severidad_dd, variables_importacion
from escaner.diagramas import etiqueta, caminos_desde_raices, reconstruir
from escaner.endpoints import extraer_de_codigo, extraer_de_openapi_json, extraer_de_openapi_yaml
from escaner.errores import SalidaIlegible
from escaner.inteligencia import obtener_inteligencia
from escaner.modelo import Hallazgo, ResultadoCarril, hallazgo_a_dict, hallazgo_desde_dict
from escaner.normalizar import desde_sarif, desde_trivy, ruta_relativa, separar_sbom_cbom
from escaner.priorizacion import calcular_prioridad, marcar_nuevos, nivel_riesgo, priorizar


def sca(regla="CVE-2024-0001", herramienta="trivy", severidad="alta", paquete="lib", version="1.0", cve=None, **extra):
    return Hallazgo(tipo="sca", regla=regla, titulo=extra.pop("titulo", regla), severidad=severidad, herramientas=(herramienta,),
                    paquete=paquete, version=version, cve=regla if cve is None else cve, **extra)


class Modelo(unittest.TestCase):
    def test_valida_al_construir(self):
        with self.assertRaises(ValueError):
            Hallazgo(tipo="otro", regla="x", titulo="x", severidad="alta", herramientas=("a",))
        with self.assertRaises(ValueError):
            Hallazgo(tipo="sast", regla="x", titulo="x", severidad="alta", herramientas=("a",), linea=-1)
        with self.assertRaises(ValueError):
            Hallazgo(tipo="sast", regla="", titulo="x", severidad="alta", herramientas=("a",))

    def test_ida_y_vuelta_json(self):
        h = sca(epss=0.3, prioridad="P1")
        self.assertEqual(hallazgo_desde_dict({**hallazgo_a_dict(h), "huella": "ignorada"}), h)


class Normalizacion(unittest.TestCase):
    def test_ruta_relativa_no_corta_prefijos_parecidos(self):
        self.assertEqual(ruta_relativa("/t/repo/src/a.py", "/t/repo"), "src/a.py")
        self.assertEqual(ruta_relativa("/t/repository/a.py", "/t/repo"), "t/repository/a.py")
        self.assertEqual(ruta_relativa("file:///t/repo/b.js", "/t/repo/"), "b.js")

    def test_trivy_no_copia_el_valor_del_secreto(self):
        datos = {"Results": [{"Target": "a.env", "Secrets": [{"RuleID": "github-pat", "Severity": "CRITICAL", "StartLine": 2,
                                                              "Match": "ghp_SECRETO", "Code": {"Lines": [{"Content": "ghp_SECRETO"}]}}]}]}
        [h] = desde_trivy(datos, "")
        self.assertEqual((h.tipo, h.archivo, h.linea), ("secreto", "a.env", 2))
        self.assertNotIn("SECRETO", str(hallazgo_a_dict(h)))

    def test_trivy_ignora_misconfig_que_paso(self):
        datos = {"Results": [{"Target": "x", "Misconfigurations": [{"ID": "DS001", "Status": "PASS", "Severity": "HIGH"}]}]}
        self.assertEqual(desde_trivy(datos, ""), [])

    def test_sarif_checkov_no_confia_en_el_nivel(self):
        datos = {"runs": [{"results": [{"ruleId": "CKV_K8S_1", "level": "error", "message": {"text": "m"}},
                                       {"ruleId": "CKV_SECRET_6", "level": "error", "message": {"text": "m"}}]}]}
        iac, secreto = desde_sarif(datos, "", "checkov", "iac", confiar_en_nivel=False)
        self.assertEqual((iac.tipo, iac.severidad), ("iac", "media"))
        self.assertEqual((secreto.tipo, secreto.severidad), ("secreto", "alta"))

    def test_salida_con_raiz_inesperada_falla_explicito(self):
        with self.assertRaises(SalidaIlegible):
            desde_trivy([1, 2], "")

    def test_lineas_absurdas_se_descartan(self):
        datos = {"runs": [{"results": [{"ruleId": "r", "locations": [{"physicalLocation": {"region": {"startLine": 10**12}}}]}]}]}
        self.assertEqual(desde_sarif(datos, "", "semgrep", "sast")[0].linea, 0)

    def test_separar_sbom_cbom(self):
        bom = {"components": [{"bom-ref": "a", "type": "library"}, {"bom-ref": "c", "type": "cryptographic-asset"}],
               "dependencies": [{"ref": "a"}, {"ref": "c"}]}
        sbom, cbom = separar_sbom_cbom(bom)
        self.assertEqual([c["bom-ref"] for c in sbom["components"]], ["a"])
        self.assertEqual([c["bom-ref"] for c in cbom["components"]], ["c"])


class DeduplicacionYPrioridad(unittest.TestCase):
    def test_tres_motores_un_hallazgo(self):
        unicos = deduplicar([
            sca("GHSA-x", "grype", "media", cve="CVE-2024-0001"),
            sca("CVE-2024-0001", "trivy", "alta", version_corregida="1.1"),
            sca("GHSA-x", "osv-scanner", "baja", cve="CVE-2024-0001", titulo="Descripción real"),
        ])
        self.assertEqual(len(unicos), 1)
        h = unicos[0]
        self.assertEqual((h.regla, h.severidad, h.version_corregida, h.titulo), ("CVE-2024-0001", "alta", "1.1", "Descripción real"))
        self.assertEqual(h.herramientas, ("grype", "osv-scanner", "trivy"))

    def test_misma_vuln_en_otra_version_no_se_fusiona(self):
        self.assertEqual(len(deduplicar([sca(version="1.0"), sca(version="2.0")])), 2)

    def test_huella_estable(self):
        self.assertEqual(huella(sca(herramienta="trivy")), huella(sca(herramienta="grype")))

    def test_reglas_de_prioridad(self):
        kev, epss = frozenset({"CVE-1000-0001"}), {"CVE-1000-0002": 0.10, "CVE-1000-0003": 0.0999}
        casos = [
            (sca("CVE-1000-0001", severidad="baja"), "P0"),
            (sca("CVE-1000-0002", severidad="baja"), "P1"),
            (sca("CVE-1000-0003", severidad="media"), "P3"),
            (Hallazgo(tipo="secreto", regla="s", titulo="s", severidad="baja", herramientas=("trivy",)), "P1"),
            (sca("CVE-1000-0004", severidad="critica"), "P2"),
            (sca("CVE-1000-0005", severidad="info"), "P4"),
        ]
        for h, esperada in casos:
            self.assertEqual(calcular_prioridad(h, kev, epss).prioridad, esperada, h.regla)

    def test_nivel_de_riesgo(self):
        self.assertEqual(nivel_riesgo([]), "Bajo")
        self.assertEqual(nivel_riesgo(priorizar([sca(severidad="media")], frozenset(), {})), "Medio")
        self.assertEqual(nivel_riesgo(priorizar([sca(severidad="critica")], frozenset(), {})), "Alto")
        self.assertEqual(nivel_riesgo(priorizar([sca(severidad="baja")], frozenset({"CVE-2024-0001"}), {})), "Crítico")

    def test_nuevos(self):
        a, b = sca("CVE-2024-0001"), sca("CVE-2024-0002")
        marcados = marcar_nuevos([a, b], {huella(a)})
        self.assertEqual([h.nuevo for h in marcados], [False, True])


class DefectDojo(unittest.TestCase):
    def test_solo_campos_admitidos(self):
        admitidos = {"title", "severity", "description", "unique_id_from_tool", "vuln_id_from_tool", "static_finding",
                     "dynamic_finding", "tags", "known_exploited", "file_path", "line", "cve", "component_name",
                     "component_version", "fix_available", "fix_version", "mitigation", "epss_score"}
        h = priorizar([sca(version_corregida="1.1", archivo="pom.xml")], frozenset({"CVE-2024-0001"}), {"CVE-2024-0001": 0.9})[0]
        self.assertLessEqual(set(hallazgo_dd(h, False)), admitidos)

    def test_severidad_por_prioridad_solo_sube(self):
        p0 = priorizar([sca(severidad="baja")], frozenset({"CVE-2024-0001"}), {})[0]
        self.assertEqual(severidad_dd(p0, False), "Low")
        self.assertEqual(severidad_dd(p0, True), "Critical")
        p1_critica = priorizar([sca(severidad="critica")], frozenset(), {"CVE-2024-0001": 0.5})[0]
        self.assertEqual(severidad_dd(p1_critica, True), "Critical")

    def test_importar_env_resiste_inyeccion(self):
        texto = variables_importacion("Prod $(rm -rf ~)", "repo", "abc", "feat/`id`", True, datetime(2026, 11, 1, tzinfo=timezone.utc))
        with tempfile.NamedTemporaryFile("w", suffix=".env") as archivo:
            archivo.write(texto)
            archivo.flush()
            salida = subprocess.run(["bash", "-c", f"source {shlex.quote(archivo.name)}; printf '%s|%s|%s' \"$DD_PRODUCTO\" \"$DD_RAMA\" \"$DD_ENGAGEMENT\""],
                                    capture_output=True, text=True, check=True).stdout
        self.assertEqual(salida, "Prod $(rm -rf ~)|feat/`id`|SecOps-2026-11")

    def test_sin_priorizar_falla(self):
        with self.assertRaises(ValueError):
            documento_dd([sca()], False)


class Consolidado(unittest.TestCase):
    def test_productos_invalidos(self):
        with self.assertRaises(ValueError):
            validar_productos({"repo": 3})
        self.assertEqual(validar_productos({"r": "  A  "}), {"r": Producto("A")})

    def test_tendencia(self):
        self.assertEqual(tendencia(5, None), "Primer escaneo")
        self.assertEqual(tendencia(5, 2), "▲ +3")
        self.assertEqual(tendencia(2, 5), "▼ -3")

    def test_agrupa_repos_del_mismo_producto(self):
        h = priorizar([sca()], frozenset(), {})
        ok = [ResultadoCarril("trivy-sca", "ok")]
        escaneos = [EscaneoRepo("api", "x", "2026-11-14 10:00", h, ok, 0),
                    EscaneoRepo("web", "y", "2026-11-14 11:00", h, [ResultadoCarril("grype", "fallo")], None)]
        [fila] = filas_por_producto(escaneos, {"api": Producto("Canales", "Equipo A"), "web": Producto("Canales")})
        self.assertEqual((fila.total, fila.repos, fila.cobertura, fila.responsable), (2, ("api", "web"), "Incompleta", "Equipo A"))
        self.assertEqual(fila.ultimo_escaneo, "2026-11-14 11:00")
        self.assertEqual(fila.tendencia, "▲ +1")


class Endpoints(unittest.TestCase):
    def test_frameworks(self):
        java = '@GetMapping("/cuentas")\npublic X a() {}\n@RequestMapping(value = "/admin")'
        self.assertEqual([(e.metodo, e.ruta, e.linea) for e in extraer_de_codigo(java, "A.java")],
                         [("GET", "/cuentas", 1), ("ANY", "/admin", 3)])
        py = "@app.route('/login', methods=['POST'])\n@router.get('/salud')\n"
        self.assertEqual({(e.metodo, e.ruta) for e in extraer_de_codigo(py, "app.py")}, {("ANY", "/login"), ("GET", "/salud")})
        self.assertEqual(extraer_de_codigo("app.get('/x')", "notas.txt"), [])

    def test_openapi(self):
        yaml = "openapi: 3.0.0\npaths:\n  /a:\n    get: {}\n    post: {}\n  '/b/{id}':\n    delete: {}\ncomponents:\n  x:\n    get: {}\n"
        self.assertEqual([(e.metodo, e.ruta) for e in extraer_de_openapi_yaml(yaml, "o.yaml")],
                         [("GET", "/a"), ("POST", "/a"), ("DELETE", "/b/{id}")])
        self.assertEqual(len(extraer_de_openapi_json({"paths": {"/c": {"get": {}, "parameters": []}}}, "o.json")), 1)


class Diagramas(unittest.TestCase):
    def test_etiqueta_sin_sintaxis_mermaid(self):
        limpio = etiqueta('x"]; click n0 call alert(1) %%{init}%% <b>')
        for caracter in '"[]{};<>':
            self.assertNotIn(caracter, limpio)

    def test_camino_mas_corto_con_ciclos(self):
        aristas = {"raiz": ["a", "b"], "a": ["c"], "b": ["c", "raiz"], "c": ["a"]}
        padre = caminos_desde_raices(aristas, ["raiz"])
        self.assertEqual(reconstruir(padre, "c"), ["raiz", "a", "c"])
        self.assertEqual(reconstruir(padre, "inexistente"), [])


class Inteligencia(unittest.TestCase):
    def test_sin_red_usa_copia_local(self):
        cache = Path(tempfile.mkdtemp())

        def con_red(url, limite):
            if "cisa" in url:
                return {"vulnerabilities": [{"cveID": "CVE-2024-0001"}, {"cveID": "no-es-cve"}]}
            return {"data": [{"cve": "CVE-2024-0001", "epss": "0.42"}, {"cve": "CVE-2024-0002", "epss": "7"}]}

        def sin_red(url, limite):
            raise OSError("sin conexión")

        primera = obtener_inteligencia(["CVE-2024-0001", "CVE-2024-0002", "x"], cache, False, con_red)
        self.assertEqual((primera.kev, primera.epss), (frozenset({"CVE-2024-0001"}), {"CVE-2024-0001": 0.42}))
        segunda = obtener_inteligencia(["CVE-2024-0001"], cache, False, sin_red)
        self.assertEqual(segunda.kev, frozenset({"CVE-2024-0001"}))
        self.assertEqual(segunda.epss, {"CVE-2024-0001": 0.42})
        self.assertTrue(segunda.fuente_kev.startswith("copia local"))
        self.assertEqual(len(segunda.avisos), 2)

    def test_desactivada_no_toca_la_red(self):
        def explota(url, limite):
            raise AssertionError("no debía consultar")

        intel = obtener_inteligencia(["CVE-2024-0001"], Path(tempfile.mkdtemp()), True, explota)
        self.assertEqual(intel.kev, frozenset())


if __name__ == "__main__":
    unittest.main()


class CarrilesRedTest(unittest.TestCase):
    """Trivy y OSV no deben depender de Maven Central ni de deps.dev durante el escaneo."""

    def _ctx(self, timeout=1800):
        from escaner.carriles import Contexto
        return Contexto(repo=Path("/r"), salidas=Path("/s"), reglas_datos=Path("/d"), timeout=timeout, actualizar_bases=False)

    def test_trivy_sin_consultas_a_registros(self):
        from escaner.carriles import _trivy_fs, carril_trivy_sca
        self.assertIn("--offline-scan", _trivy_fs(self._ctx()).argv)
        self.assertIn("--offline-scan", carril_trivy_sca(self._ctx(), Path("/s/sbom.json")).argv)

    def test_osv_offline_con_tope(self):
        from escaner.carriles import TIMEOUT_OSV, Contexto, _osv
        c = _osv(self._ctx())
        self.assertIn("--offline", c.argv, "no depende de api.osv.dev ni manda dependencias afuera")
        self.assertNotIn("--download-offline-databases", c.argv, "en modo servicio la base la baja la tarea de bases")
        self.assertEqual(c.timeout, TIMEOUT_OSV)
        manual = Contexto(repo=Path("/r"), salidas=Path("/s"), reglas_datos=Path("/d"), timeout=60, actualizar_bases=True)
        self.assertIn("--download-offline-databases", _osv(manual).argv)
        self.assertEqual(_osv(self._ctx(timeout=120)).timeout, 120)

    def test_motivo_dice_la_causa_que_aparece_en_el_log(self):
        import tempfile
        from escaner.ejecucion import causa_en_log
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as log:
            log.write("Scanned go.mod\ncould not load db for Go ecosystem: unable to fetch OSV database\n")
        self.addCleanup(os.unlink, log.name)
        self.assertEqual(causa_en_log(Path(log.name)),
                         "falta la base offline de OSV para Go: la baja la actualización de bases, salvo que OSV no la "
                         "publique (ConanCenter y Bioconductor no tienen)")
        Path(log.name).write_text("Get https://repo1.maven.org/...: 429 Too Many Requests\n")
        self.assertEqual(causa_en_log(Path(log.name)), "el servidor limitó las consultas (429)")
        Path(log.name).write_text("todo bien\n")
        self.assertEqual(causa_en_log(Path(log.name)), "")


class RutaRelativaTest(unittest.TestCase):
    def test_ruta_absoluta_sin_barra_de_checkov(self):
        raiz = "/datos/trabajo/omega-abc/repo"
        self.assertEqual(ruta_relativa("datos/trabajo/omega-abc/repo/k8s/x.yml", raiz), "k8s/x.yml")
        self.assertEqual(ruta_relativa("/datos/trabajo/omega-abc/repo/k8s/x.yml", raiz), "k8s/x.yml")
        self.assertEqual(ruta_relativa("k8s/x.yml", raiz), "k8s/x.yml")
