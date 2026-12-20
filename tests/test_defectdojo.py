"""Integración DefectDojo contra un servidor simulado: todos los hallazgos, mapeo y modos (#9)."""
import io
import json
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path

from unittest.mock import patch

from omega import auth, catalog, data, defectdojo, gate, inteligencia


class FakeResponse(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): return False


class FakeOpener:
    def __init__(self, fail=None):
        self.requests, self.fail = [], fail
    def open(self, req, timeout=0):
        self.requests.append(req)
        if self.fail:
            raise urllib.error.HTTPError(req.full_url, self.fail, "x", {}, io.BytesIO(b'{"detail":"token invalido"}'))
        return FakeResponse(b'{"test": 77}')


class DefectDojoTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.saved = (data.ROOT, defectdojo.TOKEN_FILE, auth.BOOTSTRAP_FILE)
        data.ROOT = root / "datos"
        auth.BOOTSTRAP_FILE = root / "sin-alta"
        defectdojo.TOKEN_FILE = root / "token"
        data.initialize(); auth.initialize(); inteligencia.initialize(); defectdojo.initialize()
        inst = catalog.add("institution", "Inst")
        prod = catalog.add("product", "Home Banking", inst["id"])
        comp = catalog.add("component", "API Pagos", prod["id"])
        repo = catalog.add("repository", "pagos-api", comp["id"])
        self.repo = repo["id"]
        self.eid = data.create("demo", "normal", repository_id=repo["id"], branch="main")
        data.store_result(self.eid, "trivy", json.dumps({"SchemaVersion": 2, "Results": [{"Target": "pom.xml",
            "Vulnerabilities": [{"VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j-core", "InstalledVersion": "2.14.1",
                                 "FixedVersion": "2.17.1", "Severity": "CRITICAL", "Title": "Log4Shell",
                                 "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-44228"}]}]}).encode())
        data.store_result(self.eid, "semgrep", json.dumps({"version": "2.1.0", "runs": [{"results": [
            {"ruleId": "info.regla", "level": "note", "message": {"text": "informativo"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}]}]}]}).encode())
        data.set_state(self.eid, "partial", "x")

    def tearDown(self):
        data.ROOT, defectdojo.TOKEN_FILE, auth.BOOTSTRAP_FILE = self.saved
        self.temp.cleanup()

    def configure(self, mode="supervisado"):
        defectdojo.TOKEN_FILE.write_text("token-de-prueba-dd")
        return defectdojo.save_config("admin", {"url": "https://defectdojo.lab:8443/", "mode": mode, "product_type": "SAE"})

    def test_configuracion_valida_y_token_fuera_de_la_base(self):
        with self.assertRaises(ValueError):
            defectdojo.save_config("admin", {"url": "http://inseguro", "mode": "supervisado"})
        with self.assertRaises(ValueError):
            defectdojo.save_config("admin", {"url": "https://user:pw@host", "mode": "supervisado"})
        cfg = self.configure()
        self.assertTrue(cfg["listo"])
        self.assertEqual(cfg["url"], "https://defectdojo.lab:8443")
        self.assertNotIn("token", json.dumps(cfg).replace("token_configurado", ""))

    def test_tls_obligatorio_incluso_con_ajustes_anteriores(self):
        self.configure()
        with data.connect() as con:
            con.execute("UPDATE defectdojo_config SET verify_tls=0")
        self.assertTrue(defectdojo.config()["verify_tls"])
        with self.assertRaisesRegex(ValueError, "TLS"):
            defectdojo.save_config("admin", {"mode": "supervisado", "verify_tls": False})

    def test_envia_todos_los_hallazgos_con_mapeo(self):
        self.configure()
        opener = FakeOpener()
        result = defectdojo.send(self.eid, "rev.sae", opener=opener)
        self.assertEqual((result["state"], result["findings"], result["test_id"]), ("enviado", 2, 77))
        req = opener.requests[0]
        self.assertEqual(req.full_url, "https://defectdojo.lab:8443/api/v2/import-scan/")
        self.assertEqual(req.headers["Authorization"], "Token token-de-prueba-dd")
        body = req.data.decode()
        for expected in ("Generic Findings Import", "Repositorio de demostración", "Repo Repositorio de demostración",
                         "CVE-2021-44228", "Actualizar log4j-core de 2.14.1 a 2.17.1", '"severity": "Info"',
                         '"severity": "Critical"', "unique_id_from_tool"):
            self.assertIn(expected, body)
        self.assertIn('name="product_type_name"\r\n\r\nSAE', body)
        self.assertEqual(defectdojo.history(self.eid)[0]["state"], "enviado")

    def test_omega_figura_como_detector_y_nunca_como_duenio(self):
        self.configure()
        opener = FakeOpener()
        defectdojo.send(self.eid, "rev.sae", opener=opener)
        body = opener.requests[0].data.decode()
        for campo in ("product_type_name", "product_name", "engagement_name", "test_title"):
            valor = body.split(f'name="{campo}"\r\n\r\n', 1)[1].split("\r\n", 1)[0]
            self.assertNotIn("omega", valor.lower(), campo)
        documento = json.loads(body.split("Content-Type: application/json\r\n\r\n", 1)[1].rsplit("\r\n--", 1)[0])
        for hallazgo in documento["findings"]:
            self.assertNotIn("omega", hallazgo["tags"])
            self.assertIn("detectado-por-omega", hallazgo["tags"])
            self.assertIn("Detectado por OMEGA", hallazgo["description"])
            self.assertNotIn("Prioridad OMEGA", hallazgo["description"])
        self.assertIn('name="tags"\r\n\r\ndetectado-por-omega,' + self.eid, body)

    def test_sin_catalogo_se_envia_igual_y_solo_exige_la_rama(self):
        self.configure()
        suelta = data.create("demo", "normal")
        data.set_state(suelta, "succeeded", "")
        r = defectdojo.resumen(suelta)
        self.assertEqual(r["faltantes"], [defectdojo.SIN_RAMA])
        self.assertEqual((r["tipo_producto"], r["producto"], r["engagement"]),
                         ("SAE", "Repositorio de demostración", "Repo Repositorio de demostración"))
        opener = FakeOpener()
        with self.assertRaises(ValueError) as error:
            defectdojo.send(suelta, "rev.sae", opener=opener)
        self.assertIn("Rama declarada", str(error.exception))
        self.assertEqual(opener.requests, [])

    def test_tipo_de_producto_viene_de_ajustes_o_es_el_por_defecto(self):
        cfg = self.configure()
        self.assertEqual(cfg["product_type"], "SAE")
        self.assertEqual(defectdojo.resumen(self.eid)["tipo_producto"], "SAE")
        defectdojo.save_config("admin", {"url": "https://defectdojo.lab:8443/", "mode": "supervisado", "product_type": ""})
        self.assertEqual(defectdojo.resumen(self.eid)["tipo_producto"], defectdojo.TIPO_POR_DEFECTO)

    def test_envia_kev_ransomware_y_epss_porque_defectdojo_no_los_consulta(self):
        feed = {"catalogVersion": "2026.11.28", "vulnerabilities":
                [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "vulnerabilityName": "Log4Shell",
                  "knownRansomwareCampaignUse": "Known"}] +
                [{"cveID": f"CVE-2020-{1000 + i}", "dateAdded": "2020-01-01", "vulnerabilityName": "x",
                  "knownRansomwareCampaignUse": "Unknown"} for i in range(120)]}
        inteligencia.refresh_kev(force=True, fetch=lambda url, limit: json.dumps(feed).encode())
        inteligencia.refresh_epss(["CVE-2021-44228"], fetch=lambda url, limit: json.dumps({"data": [
            {"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.9995", "date": "2026-11-28"}]}).encode())
        self.configure()
        opener = FakeOpener()
        defectdojo.send(self.eid, "rev.sae", opener=opener)
        body = opener.requests[0].data.decode()
        documento = json.loads(body.split("Content-Type: application/json\r\n\r\n", 1)[1].rsplit("\r\n--", 1)[0])
        log4j = next(f for f in documento["findings"] if f.get("cve") == "CVE-2021-44228")
        self.assertEqual((log4j["known_exploited"], log4j["ransomware_used"], log4j["kev_date"]), (True, True, "2021-12-10"))
        self.assertEqual((log4j["epss_score"], log4j["epss_percentile"]), (0.97, 0.9995))
        otro = next(f for f in documento["findings"] if not f.get("cve"))
        for campo in ("known_exploited", "ransomware_used", "kev_date", "epss_score", "epss_percentile"):
            self.assertNotIn(campo, otro)

    def test_solo_campos_que_acepta_el_importador_generico(self):
        # Lista de campos permitidos de dojo/tools/generic/json_parser.py en DefectDojo 3.5.300: un campo fuera
        # de esta lista hace que DefectDojo rechace el archivo entero («Not allowed fields are present»).
        permitidos = {"title", "severity", "description", "date", "cwe", "cve", "epss_score", "epss_percentile",
                      "cvssv3", "cvssv3_score", "cvssv4", "cvssv4_score", "mitigation", "impact", "steps_to_reproduce",
                      "severity_justification", "references", "active", "verified", "false_p", "out_of_scope",
                      "risk_accepted", "under_review", "is_mitigated", "thread_id", "mitigated", "numerical_severity",
                      "param", "payload", "line", "file_path", "component_name", "component_version", "static_finding",
                      "dynamic_finding", "scanner_confidence", "unique_id_from_tool", "vuln_id_from_tool",
                      "sast_source_object", "sast_sink_object", "sast_source_line", "sast_source_file_path",
                      "nb_occurences", "publish_date", "service", "planned_remediation_date",
                      "planned_remediation_version", "effort_for_fixing", "tags", "kev_date", "known_exploited",
                      "ransomware_used", "fix_available", "fix_version", "endpoints", "vulnerability_ids", "cwes"}
        _, documento = defectdojo.payload(self.eid)
        for hallazgo in documento["findings"]:
            self.assertLessEqual(set(hallazgo), permitidos)
            self.assertLessEqual({"title", "severity", "description"}, set(hallazgo))

    def zip_con(self, archivos):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as z:
            for nombre, contenido in archivos.items():
                z.writestr(nombre, contenido)
        return buffer.getvalue()

    def campos(self, opener):
        body = opener.requests[0].data.decode()
        return {part.split('"', 1)[0]: part.split("\r\n\r\n", 1)[1].split("\r\n", 1)[0]
                for part in body.split('Content-Disposition: form-data; name="')[1:] if not part.startswith("file")}

    def test_trazabilidad_de_una_fuente_git(self):
        from omega.web import source
        blob = self.zip_con({"pagos-api-abc/VERSION": "2.3.1\n", "pagos-api-abc/app.py": "print(1)\n"})
        input_id = source.inspect(blob, "application/zip")["input_id"]
        with data.connect() as con:
            con.execute("INSERT INTO input_revisions VALUES(?,?,?,?)",
                        (input_id, "https://github.com/acme/pagos-api", "a" * 40, "release"))
        catalog.set_production_branch(self.repo, "release")
        eid = data.create(input_id, "normal", repository_id=self.repo, source_name="acme/pagos-api", branch="release")
        data.set_state(eid, "succeeded", "")
        self.configure()
        opener = FakeOpener()
        defectdojo.send(eid, "rev.sae", opener=opener)
        campos = self.campos(opener)
        self.assertEqual(campos["branch_tag"], "release")
        self.assertEqual(campos["commit_hash"], "a" * 40)
        self.assertEqual(campos["source_code_management_uri"], "https://github.com/acme/pagos-api")
        self.assertEqual(campos["version"], "2.3.1")
        self.assertEqual(campos["build_id"], eid)
        self.assertRegex(campos["scan_date"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(campos["environment"], "Production")
        r = defectdojo.resumen(eid)
        self.assertEqual(r["version"], "2.3.1 (pagos-api-abc/VERSION)")

    def test_zip_sin_git_toma_la_rama_del_nombre_y_no_inventa_commit(self):
        blob = self.zip_con({"bff-factoring-operaciones-master/app.py": "x = 1\n"})
        input_id = data.store_input(blob, "bff-factoring-operaciones-master.zip")
        comp = catalog.one(self.repo)["parent_id"]
        repo = catalog.add("repository", "bff-factoring-operaciones", comp)["id"]
        eid = data.create(input_id, "normal", repository_id=repo, source_name="bff-factoring-operaciones-master.zip")
        data.set_state(eid, "succeeded", "")
        r = defectdojo.resumen(eid)
        self.assertEqual(r["faltantes"], [])
        self.assertEqual(r["rama"], "master (nombre del archivo)")
        self.assertEqual(r["commit"], "No disponible (archivo sin Git)")
        self.assertEqual(r["ambiente"], "Development (el que usa DefectDojo por defecto)")
        self.configure()
        opener = FakeOpener()
        defectdojo.send(eid, "rev.sae", opener=opener)
        campos = self.campos(opener)
        self.assertEqual(campos["branch_tag"], "master")
        for campo in ("commit_hash", "source_code_management_uri", "version", "environment"):
            self.assertNotIn(campo, campos)

    def test_sin_rama_el_automatico_retiene_y_el_supervisado_no_envia(self):
        self.configure("automatico")
        sin_rama = data.create("demo", "normal", repository_id=self.repo, source_name="otro-nombre.zip")
        data.set_state(sin_rama, "succeeded", "")
        self.assertEqual(defectdojo.auto_pending(), [])
        self.assertEqual(defectdojo.retenidos(), [{"evaluation_id": sin_rama, "faltantes": [defectdojo.SIN_RAMA]}])
        with self.assertRaises(ValueError):
            defectdojo.send(sin_rama, "rev.sae", opener=FakeOpener())

    def test_version_declarada_solo_en_la_raiz_y_con_formato_valido(self):
        from omega.web import source
        self.assertEqual(source.version_declarada(self.zip_con({"VERSION": "1.0.47"}), ["VERSION"]), ("1.0.47", "VERSION"))
        self.assertIsNone(source.version_declarada(self.zip_con({"a/b/VERSION": "1.0"}), ["a/b/VERSION"]))
        self.assertIsNone(source.version_declarada(self.zip_con({"VERSION": "1.0; rm -rf /"}), ["VERSION"]))
        self.assertIsNone(source.version_declarada(self.zip_con({"x.py": ""}), ["x.py"]))
        # Carpeta raíz única (descarga de GitHub o GitLab): vale su VERSION.
        envuelto = {"repo-main/VERSION": "3.1.0", "repo-main/app.py": ""}
        self.assertEqual(source.version_declarada(self.zip_con(envuelto), list(envuelto)), ("3.1.0", "repo-main/VERSION"))
        # Sin carpeta raíz: un VERSION en una subcarpeta es de otro código (por ejemplo, una dependencia).
        suelto = {"app.py": "", "vendor/VERSION": "9.9.9"}
        self.assertIsNone(source.version_declarada(self.zip_con(suelto), list(suelto)))
        # Entradas con «./» delante (algunas herramientas arman así el ZIP).
        con_punto = {"./repo-main/VERSION": "4.0.0", "./repo-main/app.py": ""}
        self.assertEqual(source.version_declarada(self.zip_con(con_punto), list(con_punto)), ("4.0.0", "repo-main/VERSION"))
        self.assertEqual(source.version_declarada(self.zip_con({"./VERSION": "5.1"}), ["./VERSION"]), ("5.1", "VERSION"))
        # Si hay uno en la raíz, gana ese.
        ambos = {"VERSION": "1.2.3", "vendor/VERSION": "9.9.9"}
        self.assertEqual(source.version_declarada(self.zip_con(ambos), list(ambos)), ("1.2.3", "VERSION"))

    def test_campos_de_explotacion_validos(self):
        self.assertEqual(defectdojo.explotacion({"en_kev": True, "ransomware": False, "kev_fecha": "sin fecha"}),
                         {"known_exploited": True, "ransomware_used": False})
        self.assertEqual(defectdojo.explotacion({"epss": 1.7, "epss_percentil": True}), {})
        self.assertEqual(defectdojo.explotacion({}), {})

    def test_resumen_muestra_los_parametros_sin_token(self):
        self.configure()
        r = defectdojo.resumen(self.eid)
        self.assertEqual(r["tipo_producto"], "SAE")
        self.assertEqual(r["producto"], "Repositorio de demostración")
        self.assertEqual(r["engagement"], "Repo Repositorio de demostración")
        self.assertEqual(r["hallazgos"], 2)
        self.assertEqual(r["rama"], "main (declarada)")
        self.assertEqual(r["detectado_por"], "OMEGA")
        self.assertEqual(r["faltantes"], [])
        self.assertNotIn("token-de-prueba-dd", json.dumps(r))

    def test_secreto_en_claro_bloquea_el_envio(self):
        self.configure()
        token = "ghp_" + "a1B2" * 9
        ctx, documento = defectdojo.payload(self.eid)
        documento["findings"][0]["description"] += " " + token  # p. ej. evidencia que un motor no tapó
        opener = FakeOpener()
        with patch.object(defectdojo, "payload", return_value=(ctx, documento)):
            result = defectdojo.send(self.eid, "rev.sae", opener=opener)
        self.assertEqual(opener.requests, [])
        self.assertEqual(result["state"], "error")
        self.assertIn("secreto en claro en defectdojo", result["detail"])
        self.assertNotIn(token, result["detail"])

    def test_sin_opa_no_se_envia(self):
        self.configure()
        opener = FakeOpener()
        with patch.object(gate, "OPA", "/no/existe/opa"):
            result = defectdojo.send(self.eid, "rev.sae", opener=opener)
        self.assertEqual(opener.requests, [])
        self.assertIn("No se pudo ejecutar OPA", result["detail"])

    def test_error_http_queda_registrado(self):
        self.configure()
        result = defectdojo.send(self.eid, "rev.sae", opener=FakeOpener(fail=401))
        self.assertEqual(result["state"], "error")
        self.assertIn("401", result["detail"])

    def test_no_configurado_o_evaluacion_en_curso(self):
        with self.assertRaises(ValueError):
            defectdojo.send(self.eid, "rev.sae", opener=FakeOpener())
        self.configure()
        running = data.create("demo", "normal")
        with self.assertRaises(ValueError):
            defectdojo.send(running, "rev.sae", opener=FakeOpener())

    def test_automatico_solo_posteriores_y_con_tope_de_errores(self):
        self.configure("automatico")
        self.assertEqual(defectdojo.auto_pending(), [])  # la evaluación es anterior a la activación
        nueva = data.create("demo", "normal", repository_id=self.repo, branch="main")
        data.set_state(nueva, "succeeded", "")
        suelta = data.create("demo", "normal")
        data.set_state(suelta, "succeeded", "")
        self.assertEqual(defectdojo.auto_pending(), [nueva])
        self.assertEqual(defectdojo.retenidos(), [{"evaluation_id": suelta,
                                                   "faltantes": [defectdojo.SIN_RAMA]}])
        for _ in range(3):
            defectdojo.send(nueva, "automatico", opener=FakeOpener(fail=500))
        self.assertEqual(defectdojo.auto_pending(), [])


if __name__ == "__main__":
    unittest.main()
