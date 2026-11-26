"""E2E de interfaz en navegador real (Chrome headless): sesión, informes y aprobación SAE.

Uso: python3 tests/ui_e2e.py [directorio-de-capturas]
Levanta el Core en un puerto local con datos temporales; no usa Kubernetes.
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
SHOTS = Path(sys.argv[1]) if len(sys.argv) > 1 else None
ADMIN = "clave-admin-e2e-navegador"
USERS = {"ana.lista": ("analista", "clave-analista-e2e-01"), "rev.sae": ("revisor", "clave-revisor-e2e-01")}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def prepare(datadir: Path, secret: Path) -> str:
    code = f"""
import json, sys
sys.path.insert(0, {str(ROOT)!r})
from omega_v2 import data, auth, approvals, catalog
data.initialize(); auth.initialize(); approvals.initialize()
for name, (role, pw) in {USERS!r}.items():
    auth.create_user("e2e", name, name.title(), role, pw)
auth.create_user("e2e", "ssh.local", "Acceso SSH", "admin", {ADMIN!r})
inst = catalog.add("institution", "Institución E2E")
prod = catalog.add("product", "Home Banking", inst["id"])
comp = catalog.add("component", "API de pagos", prod["id"])
repo = catalog.add("repository", "pagos-api", comp["id"])
eid = data.create("demo", "alta", repository_id=repo["id"], branch="release/pagos")
data.store_result(eid, "semgrep", json.dumps({{"version": "2.1.0", "runs": [{{"results": [
  {{"ruleId": "omega.secreto", "level": "error", "message": {{"text": "Clave embebida"}},
   "locations": [{{"physicalLocation": {{"artifactLocation": {{"uri": "app/config.py"}},
                                        "region": {{"startLine": 3}}}}}}]}}]}}]}}).encode())
data.store_result(eid, "trivy-fs", json.dumps({{"SchemaVersion": 2, "Results": [{{"Target": "infra/main.tf",
  "Misconfigurations": [{{"AVDID": "AVD-AWS-0086", "Title": "S3 público", "Message": "acl public-read", "Severity": "HIGH",
  "Status": "FAIL", "CauseMetadata": {{"StartLine": 3, "Resource": "aws_s3_bucket.comprobantes"}}}}]}}]}}).encode())
data.set_state(eid, "partial", "semgrep: succeeded, trivy-fs: succeeded, cdxgen: failed")
print(eid)
"""
    env = dict(os.environ, OMEGA_V2_DATA=str(datadir), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret))
    return subprocess.check_output([sys.executable, "-c", code], env=env, text=True).strip().splitlines()[-1]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        secret = tmp / "admin-password"
        secret.write_text(ADMIN)
        eid = prepare(tmp / "datos", secret)
        port = free_port()
        env = dict(os.environ, OMEGA_V2_DATA=str(tmp / "datos"), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret), OMEGA_INTELIGENCIA_FONDO="0",
                   PYTHONPATH=str(ROOT), OMEGA_PORT=str(port))
        server = subprocess.Popen([sys.executable, "-m", "omega_v2.api"], env=env, cwd=ROOT,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        base = f"http://127.0.0.1:{port}"
        try:
            for _ in range(50):
                try:
                    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(base + "/salud", timeout=1)
                    break
                except OSError:
                    time.sleep(0.2)
            run(base, eid, tmp / "datos")
        finally:
            server.terminate()
            server.wait(10)
    print("UI E2E: sesión, borrador, revisión con cuatro ojos, publicación y auditoría verificados")


def shot(page, name):
    if SHOTS:
        SHOTS.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=True)


def login(page, base, user, password):
    page.goto(base + "/v2")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#login-user", user)
    page.fill("#login-password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#login-screen")).to_be_hidden()
    expect(page.locator("#session-user")).to_contain_text(user.title() if user != "admin" else "Administración")


def logout(page):
    page.click("#logout")
    expect(page.locator("#login-screen")).to_be_visible()


def run(base, eid, datadir):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("CHROME_BIN","/usr/bin/google-chrome"), headless=True,
                                    args=["--no-proxy-server"])
        page = browser.new_page(viewport={"width": 1400, "height": 950})
        accept_dialog = lambda dialog: dialog.accept()
        page.on("dialog", accept_dialog)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" and not m.text.startswith("Failed to load resource") else None)
        # Sin sesión: no hay datos, solo la pantalla de ingreso.
        page.goto(base + "/v2")
        expect(page.locator("#login-screen")).to_be_visible()
        shot(page, "01-login")
        page.fill("#login-user", "ana.lista")
        page.fill("#login-password", "clave-incorrecta-xx")
        page.click("#login-form button[type=submit]")
        expect(page.locator("#login-status")).to_contain_text("incorrectos")
        # Analista: prepara y envía el borrador.
        login(page, base, "ana.lista", USERS["ana.lista"][1])
        page.goto(base + "/v2#evaluaciones")
        finished = page.locator("#evaluations tr", has_text="release/pagos")
        expect(finished).to_contain_text("Home Banking")
        finished.get_by_role("button", name="Ver resultado").click()
        expect(page.locator("#detail-body")).to_contain_text("pagos-api")
        expect(page.locator("#detail-body a", has_text="Abrir informe técnico")).to_be_visible()
        page.fill("#run-branch", "test/seguimiento")
        page.click("#new-evaluation button[type=submit]")
        expect(page.locator("#detail-body")).to_contain_text("test/seguimiento")
        expect(page.locator("#detail-body")).to_contain_text("Esperando la primera etapa")
        runtime_path = page.locator("#detail-body .meta").inner_text().split(" · ")[2]
        import sqlite3
        with sqlite3.connect(datadir / "omega-v2.sqlite3") as con:
            con.execute("UPDATE evaluations SET state='running' WHERE id=?", (runtime_path,))
            con.execute("INSERT INTO engine_tasks(evaluation_id,motor,stage,state,started) VALUES(?,?,?,?,?)",
                        (runtime_path,"semgrep","scan","running","2026-01-01T12:00:00+00:00"))
        expect(page.locator("#detail-body .run-stage", has_text="Analizar").filter(has_text="En ejecución")).to_be_visible(timeout=12000)
        shot(page, "02-seguimiento")
        page.goto(base + "/v2#hallazgos")
        page.select_option("#finding-evaluation", eid)
        page.select_option("#finding-filters [name=engine]", "semgrep")
        expect(page.locator("#findings-body tr")).to_have_count(1)
        expect(page.locator("#finding-filters output")).to_contain_text("1 de 2")
        document = page.request.get(base+"/api/evaluations/"+eid+"/reports/tecnico")
        with tempfile.TemporaryDirectory() as local:
            saved = Path(local) / "report.html"
            saved.write_bytes(document.body())
            offline = browser.new_context(offline=True)
            tab = offline.new_page()
            tab.goto(saved.as_uri())
            tab.fill("#report-filters [name=query]","infra/main.tf")
            expect(tab.locator("#report-filters output")).to_contain_text("1 de 2")
            offline.close()
        page.goto(base + "/v2#informes")
        page.select_option("#reports-evaluation", eid)
        row = page.locator(".report-row", has_text="Evaluación Técnica")
        row.get_by_role("button", name="Crear borrador versionado").click()
        page.goto(base + "/v2#aprobaciones")
        page.select_option("#approvals-filter", "")
        version_row = page.locator("#approvals-body tr", has_text="Evaluación Técnica")
        expect(version_row).to_contain_text("Borrador")
        version_row.get_by_role("button", name="Enviar a revisión").click()
        expect(version_row).to_contain_text("En revisión")
        expect(version_row).to_contain_text("Cuatro ojos")
        expect(version_row.get_by_role("button", name="Aprobar")).to_have_count(0)
        shot(page, "02-analista-en-revision")
        # Arquitectura: reconciliar con la evaluación agrega lo detectado sin tocar lo manual.
        page.goto(base + "/v2#arquitectura")
        repo_value = page.locator("#architecture-repository option", has_text="pagos-api").get_attribute("value")
        page.select_option("#architecture-repository", repo_value)
        page.click("#architecture-load")
        page.select_option("#architecture-evaluation", eid)
        page.click("#architecture-reconcile")
        expect(page.locator("#architecture-node-list")).to_contain_text("aws_s3_bucket.comprobantes")
        expect(page.locator("#architecture-status")).to_contain_text("Reconciliado: 1 agregados")
        shot(page, "02b-arquitectura-reconciliada")
        logout(page)
        # Revisor: parcial sin justificación falla; con justificación aprueba y publica.
        login(page, base, "rev.sae", USERS["rev.sae"][1])
        page.goto(base + "/v2#aprobaciones")
        version_row = page.locator("#approvals-body tr", has_text="Evaluación Técnica")
        version_row.get_by_role("button", name="Aprobar").click()
        page.click("#approval-confirm")
        expect(page.locator("#approval-status")).to_contain_text("parcial")
        page.fill("#approval-justification", "Se acepta el resultado parcial: falta SBOM; SCA no se informa en esta versión.")
        page.click("#approval-confirm")
        expect(version_row).to_contain_text("Aprobado")
        version_row.get_by_role("button", name="Publicar").click()
        expect(version_row).to_contain_text("Publicado")
        shot(page, "03-revisor-publicado")
        href = version_row.get_by_role("link", name="HTML").get_attribute("href")
        doc = browser.new_page()
        doc.context.add_cookies(page.context.cookies())
        doc.goto(base + href)
        expect(doc.locator("body")).to_contain_text("APROBADO Y PUBLICADO POR SAE")
        expect(doc.locator("body")).to_contain_text("rev.sae")
        shot(doc, "04-informe-publicado")
        doc.close()
        logout(page)
        # Administración: usuarios y auditoría visibles solo para admin.
        login(page, base, "admin", ADMIN)
        page.goto(base + "/v2#panel")
        expect(page.locator("#capability-coverage")).to_contain_text("Datos sensibles")
        if json.loads((ROOT / "omega_v2" / "extended_lock.json").read_text()).get("presidio"):
            expect(page.locator("#capability-coverage")).to_contain_text("presidio", ignore_case=True)
        else:
            expect(page.locator("#capability-coverage")).to_contain_text("Sin cobertura")
        shot(page, "05a-panel-cobertura")
        page.goto(base + "/v2#administracion")
        expect(page.locator("#users-body")).to_contain_text("rev.sae")
        expect(page.locator("#audit-body")).to_contain_text("informe.publicado")
        shot(page, "05-admin-auditoria")
        # La interfaz v3 debe preparar una fuente real y persistir la selección del usuario.
        import io, zipfile
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("app.py", "print('demo')")
        page.goto(base + "/v3")
        expect(page.locator("#metrics")).to_contain_text("Hallazgos")
        expect(page.get_by_role("heading", name="Panel de Seguridad")).to_be_visible()
        expect(page.locator("#latest-scan")).to_contain_text("Abrir informe técnico")
        expect(page.locator("#risk-profile meter")).to_have_count(4)
        expect(page.locator('#sidebar a[href="#resumen"]')).to_contain_text("Panel de Seguridad")
        expect(page.locator("#trend-chart")).to_be_visible()
        expect(page.locator("#coverage-percent")).to_be_visible()
        page.locator("#metrics").get_by_role("button", name="Hallazgos altos").click()
        expect(page.locator("#filter-severity")).to_have_value("alta")
        expect(page.locator("#search-findings h2")).to_contain_text("coincidencias")
        page.locator('#sidebar a[href="#resumen"]').click()
        nav = page.locator("#sidebar .nav")
        hrefs = [nav.nth(i).get_attribute("href") for i in range(nav.count())]
        assert hrefs[0] == "#resumen" and {"#historial","#hallazgos","#productos","#ajustes"} <= set(hrefs), hrefs
        expect(page.locator('#sidebar a[href="#arquitectura"]')).to_have_count(0)
        page.locator("#view-scope").select_option("selected")
        page.locator("#run-picker summary").click()
        page.locator('#reference input[value="'+eid+'"]').check()
        expect(page.locator("#metrics .tarjeta").first.locator("h2")).to_have_text("1")
        page.locator("#period").select_option("custom")
        page.locator("#to-date").fill("2000-01-01")
        expect(page.locator("#metrics .tarjeta").first.locator("h2")).to_have_text("0")
        page.locator("#view-scope").select_option("")
        page.locator("#period").select_option("7")
        page.locator("#search-input").fill("pagos")
        expect(page.locator("#results")).to_contain_text("pagos")
        page.keyboard.press("Escape")
        shot(page, "00a-portada-inicial")
        page.get_by_role("link", name="Ajustes", exact=True).click()
        expect(page.locator("#service-status")).to_contain_text("Semgrep",ignore_case=True)
        shot(page,"v3-ajustes")
        expect(page.locator("#controls-library")).to_be_visible()
        sca = page.locator("#control-list > details").filter(has=page.locator("summary",has_text="SCA ·"))
        expect(sca).to_contain_text("Grype")
        expect(sca).to_contain_text("OSV-Scanner")
        expect(sca).to_contain_text("CycloneDX")
        page.get_by_role("button",name="Backlog de cobertura",exact=True).click()
        expect(page.locator("#backlog-rows")).not_to_be_empty()
        assert page.locator('a[href^="/v2"],script[src^="/v2"],link[href^="/v2"]').count()==0
        page.get_by_role("button",name="Biblioteca de controles",exact=True).click()
        group = page.locator("#control-list > details").filter(has_text="Inventario criptográfico")
        group.locator(":scope > summary").click()
        cdx = group.locator('[data-control="cbom"]')
        cdx.locator("summary").click()
        expect(cdx.locator("pre").first).to_contain_text("--include-crypto")
        expect(cdx).to_contain_text("UID 10001")
        original = cdx.locator("pre").first.inner_text()
        cdx.get_by_role("button",name="Editar comando").click()
        cdx.locator("textarea").fill(original.replace(" /repo"," --spec-version 1.6 /repo"))
        cdx.get_by_role("button",name="Guardar comando").click()
        expect(cdx.locator("pre").first).to_contain_text("--spec-version 1.6")
        cdx.get_by_role("button",name="Probar comando").click()
        expect(cdx.locator("output")).to_contain_text("ev-")
        page.locator('#control-list input[value="cbom"]').uncheck()
        page.locator("#save-controls").click()
        expect(page.locator("#control-result")).to_contain_text("guardada")
        page.get_by_role("button",name="Integraciones",exact=True).click()
        page.locator("#allow-gitlab").uncheck()
        page.get_by_role("button",name="Guardar proveedores").click()
        expect(page.locator("#settings-result")).to_have_text("Cambios guardados.")
        page.reload()
        expect(page.locator("#service-status")).to_contain_text("semgrep")
        expect(page.locator("#allow-gitlab")).not_to_be_checked()
        page.locator('#sidebar a[href="#historial"]').click()
        page.locator("#history-query").fill("sin-coincidencias-e2e")
        expect(page.locator("#history-count")).to_contain_text("Sin coincidencias")
        page.locator("#history-query").fill("")
        page.locator("#history-kind").select_option("report")
        expect(page.locator("#history a:visible").filter(has_text="Informe técnico").first).to_be_visible()
        page.locator("#history-kind").select_option("")
        page.locator("#new-history").click()
        expect(page.get_by_role("radio",name="GitLab")).to_be_disabled()
        page.get_by_role("link",name="Ajustes",exact=True).click()
        page.get_by_role("button",name="Priorización y servicio",exact=True).click()
        expect(page.locator("#service-status")).to_be_visible()
        page.get_by_role("button",name="Integraciones",exact=True).click()
        page.locator("#allow-gitlab").check()
        page.get_by_role("button",name="Guardar proveedores").click()
        expect(page.locator("#settings-result")).to_have_text("Cambios guardados.")
        page.get_by_role("link",name="Ajustes",exact=True).click()
        page.get_by_role("button",name="Productos y colecciones",exact=True).click()
        expect(page.locator("#productos-back")).to_have_text("← Ajustes")
        page.locator("#catalog-edit summary").click()
        page.locator("#branch-repo").select_option(repo_value)
        page.locator("#production").fill("release/pagos")
        page.locator("#branch-form button").click()
        expect(page.locator("#portfolio-inventory")).to_contain_text("2 motores con evidencia")
        page.locator("#collection-form [name=name]").fill("Pagos comité")
        page.locator("#member-component").select_option(label="Institución E2E / Home Banking / API de pagos")
        page.locator("#collection-form [name=repos]").fill("pagos-api")
        page.locator("#collection-form button").click()
        page.locator('#sidebar a[href="#resumen"]').click()
        page.locator("#view-scope").select_option(label="Colección · Pagos comité")
        expect(page.locator("#findings")).to_contain_text("omega.secreto")
        expect(page.locator("#portfolio-inventory")).to_contain_text("release/pagos")
        expect(page.locator("#alerts")).to_contain_text("omega.secreto")
        shot(page,"00-portada-v3")
        page.set_viewport_size({"width":390,"height":844})
        expect(page.locator("#new-cta")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "La portada desborda en móvil"
        shot(page,"00b-portada-movil")
        page.set_viewport_size({"width":1400,"height":950})
        page.locator('#sidebar a[href="#historial"]').click()
        page.locator("#new-history").click()
        expect(page.locator("#source-fields")).to_be_hidden()
        for provider in ["GitHub","GitLab"]:
            page.get_by_role("radio",name=provider,exact=True).check()
            expect(page.locator("#git-label")).to_have_text("URL del repositorio en "+provider)
            expect(page.locator("#file")).to_be_hidden()
            expect(page.locator("#token")).to_be_visible()
        page.get_by_role("radio",name="Archivo ZIP o tar.gz").check()
        expect(page.locator("#git-project")).to_be_hidden()
        page.locator("#file").set_input_files({"name":"demo.zip", "mimeType":"application/zip", "buffer":archive.getvalue()})

        expect(page.locator("#technology-fields")).to_contain_text("python")
        page.get_by_role("button",name="Elegir controles").click()
        expect(page.locator("#profile")).to_contain_text("python")
        for check in ("sbom","cbom","sca","sast","data-rules","secrets","iac"):
            expect(page.locator(f'#motors input[value="{check}"]')).to_have_count(1)
        for engine in ("presidio","scorecard","grype","osv","bearer","guarddog"):
            if engine in json.loads((ROOT / "omega_v2" / "extended_lock.json").read_text()):
                expect(page.locator(f'#motors input[value="{engine}"]')).to_have_count(1)
        expect(page.locator('#motors input[value="cbom"]')).not_to_be_checked()
        for box in page.locator("#motors input").all():
            box.set_checked(box.get_attribute("value") == "sast")
        page.locator('select[data-variant="sast"]').select_option("yes")
        page.get_by_role("button", name="Continuar a confirmar").click()
        page.get_by_role("button", name="Ejecutar ahora").click()
        expect(page.locator("#progress")).to_contain_text("En cola")
        expect(page.locator(".workflow-lane")).to_have_count(1)
        expect(page.locator(".workflow-track .step")).to_have_count(4)
        with sqlite3.connect(datadir / "omega-v2.sqlite3") as con:
            assert con.execute("SELECT motors FROM run_selection ORDER BY rowid DESC LIMIT 1").fetchone()[0] == '["semgrep"]'
        shot(page, "06-v3-ejecucion")
        with sqlite3.connect(datadir / "omega-v2.sqlite3") as con:
            newest = con.execute("SELECT evaluation_id FROM run_selection ORDER BY rowid DESC LIMIT 1").fetchone()[0]
            con.execute("UPDATE evaluations SET state='partial' WHERE id=?", (newest,))
        expect(page.locator("#run-results")).to_contain_text("Cobertura pendiente",timeout=12000)
        assert page.url.endswith("#live/" + newest)
        expect(page.locator("#live-back")).to_be_visible()
        page.get_by_role("button", name="Crear programación").click()
        page.locator("#schedule-frequency").select_option("daily")
        page.get_by_role("button", name="Guardar programación").click()
        expect(page.locator("#agenda-list")).to_contain_text("Diaria")
        page.get_by_role("button", name="Reprogramar").click()
        page.locator("#schedule-change").select_option("series")
        page.locator("#schedule-frequency").select_option("weekly")
        page.get_by_role("button", name="Guardar programación").click()
        expect(page.locator("#agenda-list")).to_contain_text("Semanal")
        page.get_by_role("button", name="Pausar").click()
        expect(page.locator("#agenda-list")).to_contain_text("Pausada")
        page.get_by_role("button", name="Reanudar", exact=True).click()
        expect(page.locator("#agenda-list")).to_contain_text("Activa")
        page.remove_listener("dialog", accept_dialog)
        page.once("dialog", lambda dialog: dialog.dismiss())
        page.get_by_role("button", name="Eliminar", exact=True).click()
        expect(page.locator("#agenda-list")).to_contain_text("Semanal")
        page.on("dialog", accept_dialog)
        page.get_by_role("button", name="Eliminar", exact=True).click()
        expect(page.locator("#agenda-list")).to_contain_text("Todavía no tenés")
        page.locator('#sidebar a[href="#pipeline"]').click()
        expect(page.locator("#pipeline-outcome")).to_contain_text("Incompleta")
        expect(page.locator("#pipeline-controls")).to_contain_text("Bloqueante")
        expect(page.locator("#pipeline-controls")).to_contain_text("Sin evidencia completa")
        shot(page, "v3-pipeline")
        page.get_by_role("button", name="Integración CI").click()
        expect(page.locator("#pipeline-ci-example")).to_contain_text("OMEGA_CI_TOKEN")
        page.locator("#search-input").fill("omega.secreto")
        page.locator("#results a").filter(has_text="todos los hallazgos").click()
        page.locator("#search-findings article a").first.click()
        expect(page.locator("#run-results")).to_contain_text("app/config.py")
        page.goto(base + "/v3#live/" + newest)
        page.get_by_role("button",name="Repetir la misma revisión").click()
        expect(page.locator("#run-title")).to_have_text("En cola")
        repeated=page.url.split("/")[-1]
        assert repeated!=newest
        page.locator('#sidebar a[href="#historial"]').click()
        with sqlite3.connect(datadir / "omega-v2.sqlite3") as con:
            con.execute("UPDATE evaluations SET state='failed',note='fallo de prueba' WHERE id=?",(repeated,))
        expect(page.locator("#run-notice")).to_contain_text("Fallida",timeout=15000)
        assert page.url.endswith("#historial")
        shot(page,"v3-evaluaciones")
        page.locator("#run-notice a").click()
        expect(page.locator("#run-title")).to_have_text("Fallida")
        # Arquitectura del componente: diagramas, reconciliación con vista previa y edición de SAE.
        page.goto(base + "/v3#productos")
        repo_box = page.locator("#portfolio-inventory details").filter(has_text="pagos-api").first
        repo_box.locator("summary").click()
        repo_box.get_by_role("link", name="Ver arquitectura").click()
        expect(page.locator("#arch-title")).to_contain_text("pagos-api")
        expect(page.locator('#sidebar a[href="#productos"]')).to_have_attribute("aria-current", "page")
        expect(page.locator("#arch-back")).to_have_text("← Productos")
        expect(page.locator("#arch-diagram-tabs button")).to_have_count(4)
        expect(page.locator("#dg-arquitectura")).to_be_visible(timeout=12000)
        page.locator("#arch-diagram-tabs").get_by_role("button", name="Grafo de dependencias").click()
        expect(page.locator("#dg-dependencias")).to_be_visible()
        expect(page.locator("#dg-arquitectura")).to_be_hidden()
        assert page.locator("#arch-diagrams script").count() == 0
        page.locator("#arch-tabs").get_by_role("button", name="Arquitectura validada").click()
        # La parte v2 de esta prueba ya reconcilió el repositorio: se parte de esa revisión.
        expect(page.locator("#arch-revision")).to_contain_text("Revisión")
        revision = lambda: int(re.search(r"Revisión (\d+)", page.locator("#arch-revision").inner_text())[1])
        inicial = revision()
        expect(page.locator("#arch-pending")).to_contain_text("ya incluye todo")
        expect(page.locator("#arch-canvas .nodo-arq").first).to_be_visible()
        page.locator("#arch-edit").click()
        page.locator("#arch-node-name").fill("Usuarios finales")
        page.locator("#arch-node-kind").select_option("external")
        page.locator("#arch-node-submit").click()
        expect(page.locator("#arch-dirty")).to_be_visible()
        page.locator("#arch-save").click()
        expect(page.locator("#arch-revision")).to_contain_text(f"Revisión {inicial + 1}")
        expect(page.locator("#arch-nodes")).to_contain_text("Usuarios finales")
        # Quitar un elemento detectado hace que la evaluación lo vuelva a proponer, sin tocar lo de SAE.
        page.locator("#arch-nodes tr").filter(has_text="aws_s3_bucket.comprobantes").get_by_role("button", name="Editar").click()
        page.locator("#arch-node-remove").click()
        page.locator("#arch-save").click()
        expect(page.locator("#arch-revision")).to_contain_text(f"Revisión {inicial + 2}")
        expect(page.locator("#arch-pending")).to_contain_text("1 elementos nuevos")
        page.get_by_role("button", name="Reconciliar con esta evaluación").click()
        expect(page.locator("#arch-status")).to_contain_text("reconciliada")
        expect(page.locator("#arch-revision")).to_contain_text(f"Revisión {inicial + 3}")
        expect(page.locator("#arch-nodes")).to_contain_text("aws_s3_bucket.comprobantes")
        expect(page.locator("#arch-nodes")).to_contain_text("Usuarios finales")
        ref_eid = page.locator("#arch-evaluation").input_value()
        arch_route = page.url.split("#", 1)[1]
        page.goto(base + "/v3#" + arch_route + "/" + ref_eid + "/" + ref_eid)
        expect(page.locator("#arch-title")).to_contain_text("pagos-api")
        expect(page.locator("#arch-back")).to_have_text("← Evaluación")
        expect(page.locator("#arch-back")).to_have_attribute("href", "#live/" + ref_eid)
        shot(page, "v3-arquitectura")
        page.goto(base + "/v3#live/" + eid)
        page.get_by_role("link",name="Ver informe").click()
        expect(page.locator("#resumen .titulo-seccion")).to_have_text("Resumen",timeout=12000)
        expect(page.get_by_role("link",name="← Evaluación en OMEGA")).to_have_attribute("href","/v3#live/"+eid)
        expect(page.locator("#herramientas")).to_contain_text("Semgrep")
        with page.expect_download() as event:
            page.get_by_role("link",name="Descargar informe HTML").click()
        assert event.value.suggested_filename.endswith(".html")
        url = base + "/api/evaluations/" + eid + "/reports/tecnico?format=v3&download=1"
        response = page.request.get(url)
        assert response.ok and "attachment" in response.headers["content-disposition"]
        with tempfile.TemporaryDirectory() as local:
            saved = Path(local) / "omega-v3.html"
            saved.write_bytes(response.body())
            offline = browser.new_context(offline=True)
            tab = offline.new_page()
            tab.goto(saved.as_uri())
            tab.fill("#f-texto","infra/main.tf")
            expect(tab.locator("#cuantos")).to_have_text("1 de 2")
            expect(tab.locator("section.seccion")).to_have_count(10)
            offline.close()
        # Probar el formulario contra el adaptador SSH y el Core, con una sesión vacía.
        import importlib.util, socketserver, threading
        spec = importlib.util.spec_from_file_location("ssh_gateway", ROOT / "ops/v2/acceso-ssh.py")
        gateway = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gateway)
        gateway.ROOT = datadir.parent
        gateway.ROOT.joinpath("omega-password").write_text(ADMIN)
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), gateway.Handler) as server:
            server.app = "omega3"
            port = server.server_address[1]
            gateway.TARGETS["omega3"] = (port, int(base.rsplit(":", 1)[1]))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            direct = browser.new_page()
            direct.goto(base + "/v3")
            direct.locator("#login [name=username]").fill("admin")
            direct.locator("#login [name=password]").fill("admin")
            direct.locator("#login button").click()
            expect(direct.locator("#ssh-help")).to_be_visible()
            assert direct.url == base + "/v3"
            direct.close()
            guest = browser.new_page()
            try:
                url = f"http://127.0.0.1:{port}/v3"
                guest.goto("data:text/html,<a href='" + url + "'>OMEGA</a>")
                guest.get_by_role("link", name="OMEGA").click()
                guest.locator("#login [name=username]").fill("admin")
                guest.locator("#login [name=password]").fill("admin")
                guest.locator("#login button").click()
                expect(guest.locator("#metrics")).to_contain_text("Hallazgos")
                guest.reload()
                expect(guest.locator("#workspace")).to_be_visible()
            finally:
                guest.close()
                server.shutdown()
        if errors:
            raise SystemExit("Errores de consola: " + json.dumps(errors[:5], ensure_ascii=False))
        browser.close()


if __name__ == "__main__":
    main()

