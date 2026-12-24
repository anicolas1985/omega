import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from omega import catalog, data
from omega.web.portfolio import overview
from tests.test_priorizacion import trivy

class Panel(unittest.TestCase):
    def test_backlog_por_tecnologia_en_fuente_mixta(self):
        import io
        import zipfile
        from omega.web import backlog
        from omega.web.control_library import controls
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr("ok.py", "a=1")
                archive.writestr("app.rs", "fn main(){}")
            src = data.store_input(buf.getvalue())
            run = data.create(src, "normal", checks=["secrets"])
            rows = backlog.listing()
            self.assertEqual([r["technology"] for r in rows if r["capability"]=="SAST"], ["rust"])
            self.assertTrue(all(r["evaluation_id"]==run for r in rows))
            self.assertEqual({c["motor"] for c in controls() if c["group"]=="SCA"}, {"trivy","grype","osv","dotnet"})
            smoke = (Path(__file__).resolve().parents[1] / "ops/omega/smoke-cleanbreak.sh").read_text()
            self.assertEqual(set(re.search(r'"SCA"}=={([^}]+)}', smoke)[1].replace('"', "").split(",")),
                             {c["motor"] for c in controls() if c["group"]=="SCA"}, "smoke-cleanbreak.sh quedó desactualizado")
            controls(["secrets"])
            other = data.create(src, "normal", checks=["secrets"])
            self.assertFalse(any(r["evaluation_id"]==other for r in backlog.listing()))

    def test_historia_reemplaza_evidencia_del_motor_y_excluye_rama_no_productiva(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            institution = catalog.add("institution", "Banco")["id"]
            product = catalog.add("product","Pagos",institution)["id"]
            component = catalog.add("component","Backend",product)["id"]
            catalog.add("component","Móvil",product)
            repo = catalog.add("repository","pagos-api",component)["id"]
            catalog.set_production_branch(repo,"prod")
            for age, branch, severity in [(12,"prod","HIGH"),(1,"prod",None),(0,"dev","CRITICAL")]:
                run = data.create("demo","normal",repository_id=repo,branch=branch)
                evidence = trivy(("RULE-test","demo",severity,"2")) if severity else trivy()
                data.store_result(run,"trivy",evidence)
                data.set_state(run,"succeeded","")
                date = (datetime.now(timezone.utc)-timedelta(days=age,minutes=1)).isoformat()
                with data.connect() as con:
                    con.execute("UPDATE artifacts SET created=? WHERE evaluation_id=?",(date,run))
            d = overview(product,30)
            self.assertEqual(d["components_total"],2)
            self.assertEqual(d["findings_count"],0)
            self.assertTrue(any(p["counts"].get("alta")==1 for p in d["series"]))
            self.assertEqual(d["series"][-1]["counts"],{})
            self.assertEqual(d["series"][0]["lanes"],0)
            self.assertEqual(d["series"][-1]["lanes"],1)

    def test_seleccion_por_capacidad_se_conserva_hasta_el_worker(self):
        from omega.engines import scan_command
        with tempfile.TemporaryDirectory() as tmp, patch.object(data, "ROOT", Path(tmp)):
            data.initialize()
            eid = data.create("demo","normal",checks=["cbom","sca","data-rules","iac"])
            plan = data.get(eid)
            self.assertEqual(plan["dependencies"]["trivy"],["cdxgen"])
            claimed = data.claim()
            self.assertEqual(set(claimed["checks"]),set(plan["checks"]))
            self.assertIn("--include-crypto",scan_command("cdxgen",claimed["checks"]))
            self.assertIn("misconfig",scan_command("trivy-fs",claimed["checks"]))
            self.assertNotIn("secret,misconfig",scan_command("trivy-fs",claimed["checks"]))
            self.assertNotIn("/salida/reglas_omega.yml",scan_command("semgrep",claimed["checks"]))
            self.assertIn("/salida/reglas_datos.yaml",scan_command("semgrep",claimed["checks"]))

    def test_todas_seleccion_y_periodo_incluyen_repositorios_del_catalogo(self):
        from omega import catalog
        from omega.web.dashboard import dashboard
        from omega.web.control_library import controls
        with tempfile.TemporaryDirectory() as tmp, patch.object(data,"ROOT",Path(tmp)):
            data.initialize()
            inst=catalog.add("institution","Inst")
            prod=catalog.add("product","Home Banking",inst["id"])
            comp=catalog.add("component","API",prod["id"])
            repo_a=catalog.add("repository","repo-a",comp["id"])
            repo_b=catalog.add("repository","repo-b",comp["id"])
            a=data.create("demo","normal",repository_id=repo_a["id"],source_name="repo-a")
            b=data.create("demo","normal",repository_id=repo_b["id"],source_name="repo-b")
            for eid,day in [(a,"2026-10-02"),(b,"2026-11-04")]:
                data.store_result(eid,"trivy",trivy(("RULE-test","demo","HIGH","2")))
                data.set_state(eid,"succeeded","")
                with data.connect() as con:
                    con.execute("UPDATE evaluations SET created=? WHERE id=?",(day+"T10:00:00+00:00",eid))
            self.assertEqual(dashboard({})["counts"]["alta"],2)
            self.assertEqual(dashboard({"scope":"selected","ids":[a]})["latest"]["id"],a)
            self.assertEqual(dashboard({"scope":"selected","ids":[]})["runs"],0)
            filtered=dashboard({"from":"2026-11-04","to":"2026-11-04"})
            self.assertEqual((filtered["with_evidence"],filtered["total"],len(filtered["series"])),(1,1,1))
            self.assertEqual(filtered["top"][0]["source"],"repo-b")
            controls(["sca","cbom"])
            self.assertEqual([c["id"] for c in controls() if c["default"]],["sca","cbom"])
