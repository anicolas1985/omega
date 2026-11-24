"""Pruebas mínimas del contrato de almacenamiento y Jobs del clean break."""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from omega_v2 import data
from omega_v2.kube import job_spec, volume_name


def make_zip(name: str, contents: bytes) -> bytes:
    mem = io.BytesIO()
    with zipfile.ZipFile(mem, "w") as z:
        z.writestr(name, contents)
    return mem.getvalue()


class DataTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def test_control_command_snapshot_and_draft(self):
        from omega_v2 import control_commands as commands
        baseline = commands.descriptor("sast", "")["base"]
        edited = baseline.replace(" /repo", " --jobs 2 /repo")
        self.assertEqual(commands.parse("sast", edited), "2")
        with self.assertRaises(ValueError):
            commands.parse("sast", edited.replace("/repo", "/tmp"))
        with data.connect() as con:
            con.execute("INSERT INTO control_commands VALUES('sast','2')")
        first = data.create("demo", "normal", checks=["sast","data-rules"])
        draft = data.create("demo", "normal", checks=["sast"], trial=("sast","1"))
        with data.connect() as con:
            con.execute("UPDATE control_commands SET value='3'")
            def plan(eid):
                return json.loads(con.execute("SELECT commands FROM run_commands WHERE evaluation_id=?", (eid,)).fetchone()[0])["semgrep"]
            self.assertEqual(plan(first)[-3:], ["--jobs","2","/repo"])
            self.assertEqual(plan(first).count("--config"), 2)
            self.assertEqual(plan(draft)[-3:], ["--jobs","1","/repo"])
            self.assertEqual(commands.settings(con)["sast"], "3")

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def test_upload_priority_and_cancel(self):
        src = data.store_input(make_zip("a.py", b"print('ok')"))
        eid = data.create(src, "critica")
        self.assertTrue(data.get(eid))
        self.assertEqual(data.claim()["id"], eid)
        self.assertTrue(data.cancel(eid))
        self.assertEqual(data.state(eid), "cancelling")
        data.set_state(eid, "cancelled")
        self.assertEqual(data.state(eid), "cancelled")

    def test_reject_zip_traversal(self):
        for path in ("../secret", "/etc/passwd", "a/../../secret", "C:/secret"):
            with self.assertRaises(ValueError):
                data.validate_zip(make_zip(path, b"x"))

    def test_claim_priority_fifo(self):
        first = data.create("demo", "normal")
        second = data.create("demo", "critica")
        self.assertEqual(data.claim()["id"], second)
        self.assertEqual(data.claim()["id"], first)

    def test_dashboard_reports_observed_execution_only(self):
        eid = data.create("demo", "normal")
        overview = data.dashboard()
        self.assertEqual(overview["total"], 1)
        self.assertEqual(overview["active"], 1)
        self.assertEqual(overview["engine_count"], len(data.enabled_motors()))
        self.assertEqual(overview["complete_two_engines"], 0)
        self.assertIsNone(data.insights("ev-" + "0" * 20))
        self.assertEqual(data.insights(eid)["not_evaluated"],
                         data.enabled_motors())

    def test_insights_read_actual_sarif_and_sbom(self):
        import json
        eid = data.create("demo", "alta")
        data.store_result(eid, "cdxgen", json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"name": "example-lib", "version": "1.2", "type": "library"}]
        }).encode())
        data.store_result(eid, "semgrep", json.dumps({
            "version": "2.1.0", "runs": [{"results": [
                {"ruleId": "test.rule", "level": "warning",
                 "message": {"text": "example"},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "src/example.py"},
                     "region": {"startLine": 7}}}]}]}]
        }).encode())
        details = data.insights(eid)
        self.assertEqual(details["sbom"]["count"], 1)
        self.assertEqual(details["semgrep"]["count"], 1)
        self.assertEqual(details["semgrep"]["findings"][0]["path"], "src/example.py")
        self.assertEqual(details["not_evaluated"],
                         [m for m in data.enabled_motors() if m not in ("cdxgen", "semgrep")])

    def test_task_lifecycle_and_recovery(self):
        eid = data.create("demo", "normal")
        data.start_task(eid, "semgrep", "prepare")
        first = data.get(eid)["tasks"]
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["state"], "running")
        data.finish_task(eid, "semgrep", "prepare", "succeeded")
        data.start_task(eid, "semgrep", "scan")
        data.start_task(eid, "cdxgen", "cleanup")
        data.finish_task(eid, "cdxgen", "cleanup", "succeeded")
        data.interrupt_tasks()
        by_stage = {x["stage"]: x for x in data.get(eid)["tasks"]}
        self.assertEqual(by_stage["prepare"]["state"], "succeeded")
        self.assertEqual(by_stage["scan"]["state"], "interrupted")
        self.assertTrue(by_stage["scan"]["finished"])
        with self.assertRaises(ValueError):
            data.start_task(eid, "arbitrario", "scan")
        with self.assertRaises(ValueError):
            data.finish_task(eid, "semgrep", "scan", "fake-success")

    def test_identity_is_not_leaked(self):
        eid = data.create("demo", "baja")
        self.assertNotIn("token", data.get(eid))
        self.assertFalse(data.authenticated(eid, "incorrecto"))


class CatalogAndReportsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def test_collection_import_is_idempotent(self):
        from omega_v2 import catalog
        inst = catalog.add("institution","Entidad")
        prod = catalog.add("product","Producto",inst["id"])
        comp = catalog.add("component","Componente",prod["id"])
        for name in ["Principal","Principal","Secundaria"]:
            catalog.import_portfolio(name,comp["id"],["Repo uno","Repo dos"])
        groups = catalog.portfolios()
        self.assertEqual(len(groups),2)
        self.assertEqual(set(groups[0]["repositories"]),set(groups[1]["repositories"]))
        self.assertEqual(len(groups[0]["repositories"]),2)

    def test_inventory_uses_evaluated_zip(self):
        from omega_v2 import reporting
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer,"w") as archive:
            archive.writestr("backend/requirements.txt","")
            archive.writestr("backend/app.py",'import requests\n@api.get("/pagos")\ndef submit():\n    requests.post("https://example.test/path?key=hidden",json={"cliente":"sensitive-value"})')
            archive.writestr("openapi.json",json.dumps({"paths":{"/pagos":{"get":{}}}}))
        eid = data.create(data.store_input(buffer.getvalue()),"normal")
        inventory = reporting.report(eid,"tecnico")["source_inventory"]
        self.assertEqual(inventory["destinations"][0]["fields"],["cliente"])
        self.assertEqual(inventory["destinations"][0]["host"],"example.test")
        self.assertNotIn("sensitive-value",str(inventory))
        self.assertEqual(len(inventory["parts"]),1)
        self.assertEqual({(e["origen"],e["ruta"]) for e in inventory["endpoints"]},
                         {("FastAPI","/pagos"),("OpenAPI","/pagos")})

    def test_hierarchy_repository_link_and_duplicates(self):
        from omega_v2 import catalog
        org = catalog.add("institution", "Banco de Prueba")
        product = catalog.add("product", "Banca digital", org["id"])
        component = catalog.add("component", "API de usuarios", product["id"])
        repo = catalog.add("repository", "usuarios-api", component["id"])
        self.assertEqual(catalog.lineage(repo["id"])["institution"], "Banco de Prueba")
        self.assertEqual(len(catalog.nodes()), 4)
        with self.assertRaises(ValueError):
            catalog.add("component", "Rama inválida", org["id"])
        with self.assertRaises(ValueError):
            catalog.add("repository", "usuarios-api", component["id"])
        eid = data.create("demo", "normal", repository_id=repo["id"])
        self.assertEqual(data.get(eid)["repository_id"], repo["id"])
        with self.assertRaises(ValueError):
            data.create("demo", "normal", repository_id="cat-" + "0"*20)

    def test_reports_deduplicate_and_escape_html(self):
        from omega_v2 import reporting
        import json
        eid = data.create("demo", "alta")
        f = {"ruleId": "sql.injection", "level": "error",
             "message": {"text": "<script>alert(1)</script>"},
             "locations": [{"physicalLocation": {
                 "artifactLocation": {"uri": "src/app.py"},
                 "region": {"startLine": 8}}}]}
        data.store_result(eid, "semgrep", json.dumps({
            "version": "2.1.0", "runs": [{"results": [f, f]}]
        }).encode())
        data.store_result(eid, "cdxgen", json.dumps({
            "bomFormat": "CycloneDX", "components": [
                {"name": "libraryA", "version": "1.0", "type": "library"},
                {"name": "libraryA", "version": "1.0", "type": "library"}]
        }).encode())
        data.set_state(eid, "succeeded")
        result = reporting.analyze(eid)
        self.assertEqual(result["findings_count"], 1)
        self.assertEqual(result["components_count"], 1)
        self.assertEqual(result["findings"][0]["severity"], "alta")
        self.assertEqual(result["findings"][0]["priority"], "P2")
        self.assertCountEqual(result["not_evaluated"],
                         [m for m in data.enabled_motors() if m not in ("cdxgen", "semgrep")])
        html = reporting.as_html(reporting.report(eid, "tecnico")).decode()
        self.assertIn("&lt;script&gt;", html)
        self.assertEqual(html.count("<script"), 1)
        self.assertIn("<script>"+reporting.FILTER_SCRIPT+"</script>", html)
        self.assertIn("BORRADOR NO APROBADO", html)
        self.assertNotIn("findings", reporting.report(eid, "ejecutivo"))
        self.assertEqual(len(reporting.report(eid, "remediacion")["actions"]), 1)

class OfflineTrivyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def test_engine_lock_requires_digest(self):
        from omega_v2 import engines
        original = engines.LOCK
        try:
            lock = Path(self.temp.name) / "engine_lock.json"
            engines.LOCK = lock
            lock.write_text('{"schema":1,"trivy":{"image":"aquasec/trivy:latest"}}')
            self.assertNotIn("trivy", engines.enabled_images())
            lock.write_text('{"schema":1,"trivy":{"image":'
                            '"ghcr.io/anicolas1985/omega-v2-trivy-offline@sha256:' +
                            'a'*64 + '"}}')
            self.assertIn("trivy", engines.enabled_images())
        finally:
            engines.LOCK = original

    def test_trivy_result_normalization_and_scanner_isolation(self):
        from omega_v2 import reporting
        import json
        eid = data.create("demo","normal")
        data.store_result(eid,"trivy",json.dumps({
            "SchemaVersion":2,
            "Results":[{"Target":"pom.xml",
                        "Vulnerabilities":[
                           {"VulnerabilityID":"CVE-2099-0001","PkgName":"sample",
                            "InstalledVersion":"1.0","Severity":"HIGH","Title":"test"},
                           {"VulnerabilityID":"CVE-2099-0001","PkgName":"sample",
                            "InstalledVersion":"1.0","Severity":"HIGH","Title":"test"}]}]
        }).encode())
        result=reporting.analyze(eid)
        self.assertEqual(result["findings_count"],1)
        self.assertEqual(result["findings"][0]["severity"],"alta")
        self.assertEqual(result["findings"][0]["engine"],"trivy")
        eid="ev-"+"a"*20
        spec=job_spec(eid,"trivy","scan",
            "ghcr.io/anicolas1985/omega-v2-trivy-offline@sha256:"+"b"*64,
            "ghcr.io/anicolas1985/omega-v2-backend@sha256:"+"c"*64)
        pod=spec["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn("credential",[x["name"] for x in pod["volumes"]])
        # Sin copia de bases: el escaneo lee el snapshot de la imagen en solo lectura.
        self.assertNotIn("initContainers",pod)
        self.assertNotIn("cache",[x["name"] for x in pod["volumes"]])
        command=pod["containers"][0]["command"]
        self.assertEqual(command[command.index("--cache-dir")+1],"/opt/trivy-cache")
        self.assertEqual(command[command.index("--cache-backend")+1],"memory")
        self.assertTrue(pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
        self.assertIn("--skip-db-update",pod["containers"][0]["command"])
        self.assertIn("--offline-scan",pod["containers"][0]["command"])
        self.assertIn("--skip-version-check",pod["containers"][0]["command"])
        self.assertNotIn("--skip-check-update",pod["containers"][0]["command"])

class ArchitectureTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def _repo(self):
        from omega_v2 import catalog
        inst=catalog.add("institution","Organización de prueba")
        prod=catalog.add("product","Producto demo",inst["id"])
        comp=catalog.add("component","Componente API",prod["id"])
        return catalog.add("repository","Repo demo",comp["id"])["id"]

    def test_versioned_manual_diagram_and_conflict(self):
        from omega_v2 import architecture
        repo=self._repo()
        self.assertEqual(architecture.get(repo)["revision"],0)
        node1={"id":"n-"+("a"*16),"name":"Servicio de acceso","kind":"api","x":200,"y":120}
        node2={"id":"n-"+("b"*16),"name":"Base de usuarios","kind":"database","x":500,"y":120}
        edge={"id":"e-"+("a"*16),"source":node1["id"],"target":node2["id"],"kind":"consume"}
        saved=architecture.save(repo,0,{"nodes":[node1,node2],"edges":[edge]})
        self.assertEqual(saved["revision"],1)
        self.assertEqual((saved["nodes"][0]["estado"],saved["nodes"][0]["origin"]),("no_determinado","sae"))
        self.assertTrue(saved["sha256"])
        self.assertEqual(architecture.save(repo,1,{"nodes":[node1,node2],"edges":[edge]})["revision"],1)
        with self.assertRaises(architecture.RevisionConflict):
            architecture.save(repo,0,{"nodes":[],"edges":[]})
        self.assertEqual(architecture.save(repo,1,{"nodes":[],"edges":[]})["revision"],2)

    def test_reject_dangling_nodes_and_client_approval(self):
        from omega_v2 import architecture
        repo=self._repo()
        n={"id":"n-"+("a"*16),"name":"Mi API","kind":"api","x":100,"y":100,
           "validation":"validado","provenance":"detectado"}
        invalid={"id":"e-"+("b"*16),"source":n["id"],"target":"n-"+("b"*16),"kind":"conecta"}
        with self.assertRaises(ValueError):
            architecture.save(repo,0,{"nodes":[n],"edges":[invalid]})
        with self.assertRaises(ValueError):  # el navegador no puede declarar «detectado»
            architecture.save(repo,0,{"nodes":[dict(n,estado="detectado")],"edges":[]})
        with self.assertRaises(ValueError):  # validar requiere rol de revisor
            architecture.save(repo,0,{"nodes":[dict(n,estado="validado")],"edges":[]})
        valid=architecture.save(repo,0,{"nodes":[dict(n,estado="validado",origin="motor")],"edges":[]},can_validate=True)
        self.assertEqual(valid["nodes"][0]["estado"],"validado")
        self.assertEqual(valid["nodes"][0]["origin"],"sae")  # el origen lo decide el servidor
        with self.assertRaises(ValueError):
            architecture.save(repo,1,{"nodes":[{"id":"n-"+("b"*16),
               "name":"X","kind":"api","x":100,"y":100}],"edges":[]})


class JobTest(unittest.TestCase):
    def test_scanner_has_no_secret_or_token_or_network_exception(self):
        eid = "ev-" + "a" * 20
        image = "ghcr.io/anicolas1985/omega-v2-semgrep@sha256:" + "1" * 64
        backend = "ghcr.io/anicolas1985/omega-v2-backend@sha256:" + "2" * 64
        spec = job_spec(eid, "semgrep", "scan", image, backend)
        pod = spec["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn("credential", [v["name"] for v in pod["volumes"]])
        self.assertEqual(spec["spec"]["template"]["metadata"]["labels"]["omega-role"], "scanner")
        self.assertTrue(pod["containers"][0]["volumeMounts"][0]["readOnly"])

    def test_unique_pvc_by_engine(self):
        eid = "ev-" + "b" * 20
        self.assertNotEqual(volume_name(eid, "semgrep"), volume_name(eid, "cdxgen"))


class KubernetesJobDiagnosticsTest(unittest.TestCase):
    def test_preserves_failure_reason_and_last_terminated_state_without_logs(self):
        from omega_v2.kube import Kubernetes
        kube = object.__new__(Kubernetes)
        kube.get = lambda *_: {"status": {"conditions": [
            {"type": "Failed", "status": "True", "reason": "BackoffLimitExceeded"}]}}
        kube.list = lambda *_: [{"status": {
            "initContainerStatuses": [{"name": "prepare-offline-db",
                                        "state": {"terminated": {
                                            "reason": "Completed", "exitCode": 0}}}],
            "containerStatuses": [{"name": "scan",
                                   "state": {"waiting": {"reason": "PodInitializing"}},
                                   "lastState": {"terminated": {
                                       "reason": "Error", "exitCode": 1}}}]}}]
        detail = kube.job_diagnostic("omega-fixture-trivy-scan")
        self.assertIn("job:failed:BackoffLimitExceeded", detail)
        self.assertIn("scan:last:Error:exit1", detail)
        self.assertIn("prepare-offline-db:Completed:exit0", detail)
        self.assertNotIn("message", detail)



if __name__ == "__main__":
    unittest.main()


class SecretosIacYDagTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()

    def test_normaliza_secretos_sin_valor_e_iac_fallido(self):
        from omega_v2 import reporting
        eid = data.create("demo", "normal")
        data.store_result(eid, "trivy-fs", json.dumps({"SchemaVersion": 2, "Results": [
            {"Target": "app/config.py", "Secrets": [
                {"RuleID": "aws-access-key-id", "Severity": "CRITICAL", "Title": "AWS Access Key ID",
                 "StartLine": 2, "Match": "AKIA****************"}]},
            {"Target": "infra/main.tf", "Misconfigurations": [
                {"AVDID": "AVD-AWS-0107", "Title": "SG abierto", "Message": "22 a 0.0.0.0/0",
                 "Severity": "CRITICAL", "Status": "FAIL", "CauseMetadata": {"StartLine": 11}},
                {"AVDID": "AVD-AWS-0001", "Title": "OK", "Severity": "LOW", "Status": "PASS"}]}]}).encode())
        result = reporting.analyze(eid)
        caps = sorted(f["capability"] for f in result["findings"])
        self.assertEqual(caps, ["IaC", "Secretos"])
        secret = [f for f in result["findings"] if f["capability"] == "Secretos"][0]
        self.assertEqual((secret["path"], secret["line"], secret["severity"]), ("app/config.py", 2, "critica"))
        self.assertNotIn("AKIA", json.dumps(result))
        self.assertIn("coverage", result)

    def test_cobertura_por_capacidad_es_explicita(self):
        from omega_v2 import engines, reporting
        plan = engines.coverage_plan()
        self.assertEqual(set(plan), set(engines.CAPABILITIES))
        sensitive = ["presidio"] if "presidio" in data.enabled_motors() else []
        self.assertEqual(plan["Datos sensibles"], sensitive)
        eid = data.create("demo", "normal")
        data.store_result(eid, "semgrep", json.dumps({"version": "2.1.0", "runs": []}).encode())
        coverage = reporting.analyze(eid)["coverage"]
        self.assertEqual(coverage["SAST"]["estado"], "cubierta")
        self.assertEqual(coverage["Datos sensibles"]["estado"], "sin_evidencia" if sensitive else "sin_cobertura")
        self.assertIn(coverage["SBOM"]["estado"], ("sin_evidencia", "sin_cobertura"))

    def test_dag_bloquea_dependientes_y_continua_ramas_independientes(self):
        from omega_v2 import worker
        original = worker.MOTOR_IMAGES
        worker.MOTOR_IMAGES = {m: "img" for m in ("cdxgen", "semgrep", "trivy", "trivy-fs")}
        try:
            eid = data.create("demo", "normal")
            data.set_state(eid, "running")
            calls = []
            def runner(_kube, evaluation, motor):
                calls.append(motor)
                return "failed" if motor in ("cdxgen", "semgrep") else "succeeded"
            results = worker.run_dag(None, {"id": eid}, runner=runner)
            self.assertEqual(results["cdxgen"], "failed")
            self.assertEqual(results["semgrep"], "failed")
            self.assertEqual(results["trivy-fs"], "succeeded")
            self.assertEqual(results["trivy"], "blocked")
            self.assertNotIn("trivy", calls)
            task = [t for t in data.get(eid)["tasks"] if t["motor"] == "trivy"][0]
            self.assertEqual(task["state"], "blocked")
        finally:
            worker.MOTOR_IMAGES = original

    def test_dependencia_sin_imagen_bloquea_solo_su_rama(self):
        from unittest.mock import patch
        from omega_v2 import worker
        eid = data.create("demo", "normal")
        data.set_state(eid, "running")
        seen = []
        with patch.object(worker, "MOTOR_IMAGES", {"trivy": "img", "semgrep": "img"}):
            results = worker.run_dag(None, {"id": eid}, lambda k, e, m: seen.append(m) or "succeeded")
        self.assertEqual(seen, ["semgrep"])
        self.assertEqual(results, {"trivy": "blocked", "semgrep": "succeeded"})

    def test_dag_ejecuta_dependiente_despues_de_su_dependencia(self):
        from omega_v2 import worker
        original = worker.MOTOR_IMAGES
        worker.MOTOR_IMAGES = {m: "img" for m in ("cdxgen", "semgrep", "trivy", "trivy-fs")}
        try:
            eid = data.create("demo", "normal")
            data.set_state(eid, "running")
            order = []
            results = worker.run_dag(None, {"id": eid},
                                     runner=lambda _k, _e, m: order.append(m) or "succeeded")
            self.assertEqual(set(results.values()), {"succeeded"})
            self.assertLess(order.index("cdxgen"), order.index("trivy"))
        finally:
            worker.MOTOR_IMAGES = original

    def test_job_trivy_fs_sin_red_ni_secretos(self):
        spec = job_spec("ev-" + "a" * 20, "trivy-fs", "scan",
                        "ghcr.io/anicolas1985/omega-v2-trivy-offline@sha256:" + "b" * 64,
                        "ghcr.io/anicolas1985/omega-v2-backend@sha256:" + "c" * 64)
        pod = spec["spec"]["template"]["spec"]
        command = pod["containers"][0]["command"]
        self.assertEqual(command[:4], ["trivy", "fs", "--scanners", "secret,misconfig"])
        self.assertIn("--skip-check-update", command)
        self.assertNotIn("credential", [v["name"] for v in pod["volumes"]])

