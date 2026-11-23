import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from omega_v2 import catalog, data
from omega_v2.v3.portfolio import overview
from tests.test_priorizacion import trivy

class Panel(unittest.TestCase):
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
        from omega_v2.engines import scan_command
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
            self.assertNotIn("/reglas/omega.yml",scan_command("semgrep",claimed["checks"]))
            self.assertIn("/salida/reglas_datos.yaml",scan_command("semgrep",claimed["checks"]))
