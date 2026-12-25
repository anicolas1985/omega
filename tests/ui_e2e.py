"""E2E de interfaz en navegador real (Chrome headless): sesión, informes por evaluación y administración.

Uso: python3 tests/ui_e2e.py [directorio-de-capturas]
Levanta el Core en un puerto local con datos temporales; no usa Kubernetes.
"""
import json
import os
import re
import sqlite3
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
ADMIN_NUEVA = "clave-admin-rotada-e2e-02"
USERS = {"ana.lista": ("analista", "clave-analista-e2e-01"), "rev.sae": ("revisor", "clave-revisor-e2e-01")}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def prepare(datadir: Path, secret: Path) -> list:
    code = f"""
import json, sys
sys.path.insert(0, {str(ROOT)!r})
from omega import data, auth, avisos, catalog, informes_guardados
data.initialize(); auth.initialize(); informes_guardados.initialize(); avisos.initialize()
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
# Otra evaluación, con un hallazgo de severidad crítica: genera el aviso que se ve arriba de la pantalla.
critica = data.create("demo", "alta", source_name="cobros-api", branch="main")
data.store_result(critica, "trivy-fs", json.dumps({{"SchemaVersion": 2, "Results": [{{"Target": "infra/db.tf",
  "Misconfigurations": [{{"AVDID": "AVD-AWS-0080", "Title": "RDS sin cifrar", "Message": "storage_encrypted false",
  "Severity": "CRITICAL", "Status": "FAIL", "CauseMetadata": {{"StartLine": 2, "Resource": "aws_db_instance.cobros"}}}}]}}]}}).encode())
data.set_state(critica, "succeeded", "trivy-fs: succeeded")
# Evidencia historica: SARIF unido de la imagen anterior de Semgrep, con el estado de sus dos pasadas.
historica = data.create("demo", "alta", source_name="legado-api", branch="main")
data.store_result(historica, "semgrep", json.dumps({{"version": "2.1.0", "runs": [{{"results": [],
  "properties": {{"omegaPasadas": {{"semgrep": "ok", "opengrep": "partial"}}}}}}]}}).encode())
data.set_state(historica, "succeeded", "semgrep: succeeded")
print(eid, historica)
"""
    env = dict(os.environ, OMEGA_DATA=str(datadir), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret))
    return subprocess.check_output([sys.executable, "-c", code], env=env, text=True).strip().splitlines()[-1].split()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        secret = tmp / "admin-password"
        secret.write_text(ADMIN)
        eid, historica = prepare(tmp / "datos", secret)
        port = free_port()
        env = dict(os.environ, OMEGA_DATA=str(tmp / "datos"), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret), OMEGA_INTELIGENCIA_FONDO="0",
                   PYTHONPATH=str(ROOT), OMEGA_PORT=str(port))
        server = subprocess.Popen([sys.executable, "-m", "omega.api"], env=env, cwd=ROOT,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        base = f"http://127.0.0.1:{port}"
        try:
            for _ in range(50):
                try:
                    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(base + "/salud", timeout=1)
                    break
                except OSError:
                    time.sleep(0.2)
            run(base, eid, tmp / "datos", historica)
        finally:
            server.terminate()
            server.wait(10)
    print("UI E2E: sesión, informes por evaluación, catálogo, administración y auditoría verificados")


def lento():
    """OMEGA_E2E_LENTO=1 emula un runner cargado: latencia de red y CPU 4x más lenta en cada página."""
    return os.environ.get("OMEGA_E2E_LENTO", "") not in ("", "0")


def ralentizar(destino):
    """Aplica por CDP latencia de red y CPU lenta a una página o a todas las páginas de un contexto.

    No hace nada sin OMEGA_E2E_LENTO. Es el mismo recurso que usó #519 para reproducir carreras de render.
    OMEGA_E2E_LATENCIA_MS (300 por omisión) y OMEGA_E2E_CPU (4 por omisión) ajustan la severidad.
    """
    if not lento():
        return destino
    if hasattr(destino, "new_cdp_session"):  # BrowserContext
        for pagina in destino.pages:
            ralentizar(pagina)
        destino.on("page", ralentizar)
        return destino
    sesion = destino.context.new_cdp_session(destino)
    sesion.send("Network.enable")
    sesion.send("Network.emulateNetworkConditions", {"offline": False, "latency": int(os.environ.get("OMEGA_E2E_LATENCIA_MS", "300")),
                                                      "downloadThroughput": -1, "uploadThroughput": -1})
    sesion.send("Emulation.setCPUThrottlingRate", {"rate": float(os.environ.get("OMEGA_E2E_CPU", "4"))})
    return destino


def shot(page, name):
    if SHOTS:
        SHOTS.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=True)


def login(page, base, user, password, new_password=None):
    # La interfaz puede mantener recursos de fondo abiertos mientras ya tiene el DOM listo.
    # Esperar `load` aquí vuelve flaky el reingreso de ui_curls; las aserciones siguientes
    # comprueban igualmente que la pantalla y la sesión estén operativas.
    page.goto(base + "/v3", wait_until="domcontentloaded")
    expect(page.locator("#login")).to_be_visible()
    page.fill("#login [name=username]", user)
    page.fill("#login [name=password]", password)
    page.click("#login button")
    if new_password:
        # Cuenta inicial: el Core exige cambiar la contraseña antes de mostrar el espacio de trabajo.
        form = page.locator("#password-form")
        expect(form).to_be_visible()
        expect(page.locator("#workspace")).to_be_hidden()
        shot(page, "00-cambio-contrasena-obligatorio")
        page.fill("#pw-current", password)
        page.fill("#pw-new", new_password)
        form.get_by_role("button", name="Cambiar contraseña").click()
    expect(page.locator("#workspace")).to_be_visible()
    expect(page.locator("#identity")).to_contain_text(user.title() if user != "admin" else "Administración")


def logout(page):
    # «Salir» recarga la página tras el POST: esperar esa navegación evita que el siguiente goto se cruce con la recarga.
    with page.expect_navigation(wait_until="domcontentloaded"):
        page.click("#logout")
    expect(page.locator("#login")).to_be_visible()


def run(base, eid, datadir, historica):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("CHROME_BIN","/usr/bin/google-chrome"), headless=True,
                                    args=["--no-proxy-server"])
        page = ralentizar(browser.new_page(viewport={"width": 1400, "height": 950}))
        # La confirmación es un <dialog> propio de OMEGA (no el confirm() del navegador): se acepta sola salvo cuando un paso la cancela.
        confirmacion = page.locator("dialog.confirmar")
        aceptar = lambda dialogo: dialogo.locator("button.primary, button.danger").click()
        page.add_locator_handler(confirmacion, aceptar)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" and not m.text.startswith("Failed to load resource") else None)
        # Sin sesión: solo la pantalla de ingreso.
        page.goto(base + "/v3")
        expect(page.locator("#login")).to_be_visible()
        shot(page, "01-login")
        page.fill("#login [name=username]", "ana.lista")
        page.fill("#login [name=password]", "clave-incorrecta-xx")
        page.click("#login button")
        expect(page.locator("#login .action-notice")).to_contain_text("incorrectos")
        # Analista: ve sus evaluaciones y sus informes, y prepara versiones para aprobar.
        login(page, base, "ana.lista", USERS["ana.lista"][1])
        # Aviso de hallazgos críticos arriba de la pantalla, hasta que alguien lo marca como visto.
        aviso = page.locator("#critical-notice")
        page.reload()
        expect(aviso).to_contain_text("Una evaluación terminó con hallazgos críticos")
        expect(aviso).to_contain_text("cobros-api (main)")
        shot(page, "01b-aviso-critico")
        aviso.get_by_role("button", name="Marcar como visto").click()
        expect(aviso).to_be_hidden()
        page.goto(base + "/v3#ajustes")
        expect(page.locator('#settings-sections button[data-area="audit"]')).to_be_hidden()
        expect(page.locator('#settings-sections button[data-area="access"]')).to_be_hidden()
        # El panel de la API (Swagger) es solo para administradores: ni la tarjeta ni la página.
        expect(page.locator("#api-docs")).to_be_hidden()
        assert page.request.get(base + "/v3/api").status == 403
        assert page.request.get(base + "/api/openapi.json").status == 403
        # Versión y entorno visibles en el pie; «Novedades» degrada con aviso claro si CI no generó la lista.
        page.goto(base + "/v3#resumen")
        expect(page.locator("#pie-version")).to_contain_text("Entorno: prod")
        expect(page.locator("#pie-version")).to_contain_text("versión")
        page.locator("#pie-version").get_by_role("link", name="Novedades").click()
        expect(page.locator("#novedades h1")).to_be_visible()
        if (ROOT / "omega" / "novedades.json").exists():
            expect(page.locator("#novedades-lista li").first).to_be_visible()
        else:
            expect(page.locator("#novedades-aviso")).to_contain_text("No hay lista de novedades")
        page.goto(base + "/v3#live/" + eid)
        expect(page.locator("#live")).to_contain_text("pagos-api")
        # Resumen: primero el resultado (veredicto del informe ejecutivo); el detalle por herramienta, plegado.
        expect(page.locator("#run-outcome")).to_contain_text("Evaluación incompleta")
        expect(page.locator("#run-outcome .run-badge")).to_have_attribute("data-state", "partial")
        expect(page.locator("#run-outcome")).to_contain_text("2 altas")
        expect(page.get_by_role("button",name="Reintentar cdxgen",exact=True)).to_be_hidden()
        page.locator("#run-summary details.engine-detail > summary").click()
        expect(page.get_by_role("button",name="Reintentar cdxgen",exact=True)).to_be_visible()
        expect(page.get_by_role("button",name="Reintentar Semgrep",exact=True)).to_have_count(0)
        page.locator("#run-tabs").get_by_role("tab", name="Hallazgos").click()
        expect(page.locator("#run-tabs").get_by_role("tab", name="Hallazgos")).to_have_attribute("aria-selected", "true")
        expect(page.locator("#run-tabs").get_by_role("tab", name="Resumen")).to_have_attribute("tabindex", "-1")
        expect(page.locator("#run-tabs")).to_have_attribute("role", "tablist")
        page.locator("#run-tabs").get_by_role("tab", name="Hallazgos").press("ArrowRight")
        expect(page.locator("#run-tabs").get_by_role("tab", name="Ejecución")).to_have_attribute("aria-selected", "true")
        page.locator("#run-tabs").get_by_role("tab", name="Ejecución").press("ArrowLeft")
        expect(page.locator("#run-results")).to_contain_text("Clave embebida")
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
        page.locator("#run-tabs").get_by_role("tab", name="Informes").click()
        expect(page.locator("#run-reports")).to_contain_text("Evidencia cruda de las herramientas")
        expect(page.locator("#run-reports").get_by_role("link", name="semgrep")).to_be_visible()
        # Dos motores, cada uno con el estado de su ejecución (esta evaluación no selecciona Opengrep).
        expect(page.locator("#run-reports .sast-engines")).to_have_text("Semgrep: finalizada · Opengrep: sin ejecutar")
        assert "pasada" not in page.locator("#run-reports").inner_text()
        # Evidencia historica con omegaPasadas: se sigue leyendo y se rotula como anterior.
        page.goto(base + "/v3#live/" + historica)
        page.locator("#run-tabs").get_by_role("tab", name="Informes").click()
        expect(page.locator("#run-reports .sast-engines")).to_have_text(
            "Semgrep: finalizada · Opengrep: parcial (evidencia anterior)")
        page.goto(base + "/v3#live/" + eid)
        page.locator("#run-tabs").get_by_role("tab", name="Informes").click()
        # Aprobación con cuatro ojos: el analista congela una versión y la envía; no puede decidirla.
        page.locator("#run-reports").get_by_role("button", name="Crear versión para aprobar").click()
        aprobacion = page.locator("#run-reports table", has_text="Evaluación Técnica v1")
        expect(aprobacion).to_contain_text("Borrador")
        aprobacion.get_by_role("button", name="Enviar a revisión").click()
        expect(aprobacion).to_contain_text("En revisión")
        expect(aprobacion.get_by_role("group")).to_have_count(0)  # sin «Decidir»: el analista no aprueba
        pdf_href = page.locator("#run-reports").get_by_role("link", name="Descargar PDF").get_attribute("href")
        assert page.request.get(base + pdf_href).body()[:5] == b"%PDF-"
        # Informe ejecutivo y plan de remediación, en HTML, PDF y JSON, desde la misma evaluación.
        ejecutivo = page.locator("#run-reports .row", has_text="Informe ejecutivo:")
        assert page.request.get(base + ejecutivo.get_by_role("link", name="PDF").get_attribute("href")).body()[:5] == b"%PDF-"
        remediacion = page.locator("#run-reports .row", has_text="Plan de remediación:")
        plan = json.loads(page.request.get(base + remediacion.get_by_role("link", name="JSON").get_attribute("href")).body())
        assert plan["report_type"] == "remediacion" and "approval" not in plan
        shot(page, "02-analista-informes")
        # Arquitectura: reconciliar con la evaluación agrega lo detectado sin tocar lo manual.
        page.goto(base + "/v3#live/" + eid)
        page.locator("#run-tabs").get_by_role("tab", name="Informes").click()
        arch_link = page.locator("#run-reports").get_by_role("link", name="Arquitectura del componente")
        repo_value = arch_link.get_attribute("href").split("/")[1]
        arch_link.click()
        expect(page.locator("#arch-title")).to_be_visible()
        page.locator("#arch-tabs").get_by_role("tab", name="Arquitectura validada").click()
        page.get_by_role("button", name="Reconciliar con esta evaluación").click()
        expect(page.locator("#arch-nodes")).to_contain_text("aws_s3_bucket.comprobantes")
        shot(page, "02b-arquitectura-reconciliada")
        logout(page)
        # Revisor: decide la versión desde Aprobaciones (la dirección vieja #revision lleva ahí) y la publica.
        login(page, base, "rev.sae", USERS["rev.sae"][1])
        page.goto(base + "/v3#revision")
        expect(page.locator("#aprobaciones")).to_be_visible()
        fila = page.locator("#approvals-list tr", has_text="Evaluación Técnica v1")
        fila.locator("summary", has_text="Decidir").click()
        fila.get_by_label("Justificación de la decisión").fill("Se acepta sin SBOM: cdxgen falló en esta corrida.")
        fila.get_by_role("button", name="Aprobar").click()
        fila = page.locator("#approvals-list tr", has_text="Evaluación Técnica v1")
        expect(fila).to_contain_text("Aprobado, sin publicar")
        fila.get_by_role("button", name="Publicar").click()
        expect(page.locator("#approvals-list")).not_to_contain_text("Evaluación Técnica v1")
        shot(page, "03-aprobaciones")
        page.goto(base + "/v3#live/" + eid + "/informes")
        publicada = page.locator("#run-reports table", has_text="Evaluación Técnica v1")
        expect(publicada).to_contain_text("Publicado")
        version_href = publicada.get_by_role("link", name="Evaluación Técnica v1").get_attribute("href")
        assert "APROBADO CON CUATRO OJOS Y PUBLICADO" in page.request.get(base + version_href).text()
        doc = ralentizar(browser.new_page())
        doc.context.add_cookies(page.context.cookies())
        doc.goto(base + "/api/evaluations/" + eid + "/reports/ejecutivo?format=html")
        expect(doc.locator("body")).to_contain_text("INFORME EJECUTIVO GENERADO POR OMEGA")
        expect(doc.locator("body")).to_contain_text("se gestiona en DefectDojo")
        shot(doc, "04-informe-por-evaluacion")
        doc.close()
        logout(page)
        # Administración: usuarios, auditoría, SSO y KEV/EPSS en Ajustes, solo para admin.
        login(page, base, "admin", ADMIN, new_password=ADMIN_NUEVA)
        page.goto(base + "/v3#ajustes")
        nav = page.locator("#settings-sections")
        nav.get_by_role("button", name="Acceso y usuarios").click()
        expect(page.locator("#users-body")).to_contain_text("rev.sae")
        page.locator("#user-form").get_by_label("Usuario", exact=True).fill("nuevo.auditor")
        page.locator("#user-form").get_by_label("Nombre visible").fill("Nuevo Auditor")
        page.locator("#user-form").get_by_label("Contraseña inicial (mínimo 12)").fill("clave-nueva-segura-01")
        page.locator("#user-form button").click()
        expect(page.locator("#user-status")).to_contain_text("Usuario creado.")
        expect(page.locator("#users-body")).to_contain_text("nuevo.auditor")
        nav.get_by_role("button", name="Auditoría").click()
        expect(page.locator("#audit-body")).to_contain_text("usuario.alta")
        nav.get_by_role("button", name="Identidad (SSO)").click()
        expect(page.locator("#sso-chip")).to_be_visible()
        nav.get_by_role("button", name="Integraciones").click()
        expect(page.locator("#intel-status")).to_contain_text("KEV")
        # Tokens de solo escritura: el admin los ve; fuera de Kubernetes, guardar da un error claro y el campo se vacía.
        expect(page.locator("#token-settings")).to_be_visible()
        expect(page.locator("#dojo-token-state")).to_contain_text("Sin token")
        page.locator("#dojo-token-value").fill("token-de-prueba-0123456789")
        page.locator("#dojo-token-form").get_by_role("button", name="Guardar token").click()
        expect(page.locator("#token-result")).to_contain_text("Kubernetes")
        expect(page.locator("#dojo-token-value")).to_have_value("")
        shot(page, "v3-tokens")
        nav.get_by_role("button", name="Priorización y servicio").click()
        expect(page.locator("#bases-status")).to_contain_text("Trivy")
        page.get_by_role("button", name="Actualizar Grype").click()
        expect(page.locator("#bases-motores")).to_contain_text("En cola")
        expect(page.get_by_role("button", name="Actualizar Trivy")).to_be_disabled()
        shot(page, "05-administracion")
        shot(page, "05-admin-auditoria")
        # Panel de la API con Swagger UI: solo lectura, sin recursos externos ni violaciones de la CSP.
        nav.get_by_role("button", name="Priorización y servicio").click()
        expect(page.locator("#api-docs")).to_be_visible()
        assert page.locator("#api-docs-link").get_attribute("href") == "/v3/api"
        avisos = []
        def consola(m):
            if m.type == "error":
                avisos.append(m.text)
        def pedido(r):
            if not r.url.startswith(base):
                avisos.append("externo: " + r.url)
        page.on("console", consola)
        page.on("request", pedido)
        page.goto(base + "/v3/api")
        expect(page.locator(".opblock-tag").first).to_be_visible(timeout=20000)
        assert page.locator(".opblock-tag").count() >= 8
        page.locator(".opblock-tag").first.click()
        page.locator(".opblock-summary").first.click()
        expect(page.locator(".opblock-body").first).to_be_visible()
        assert page.locator(".try-out__btn").count() == 0, "El panel de la API tiene que ser de solo lectura"
        shot(page, "05-api-swagger")
        page.remove_listener("console", consola)
        page.remove_listener("request", pedido)
        assert not avisos, avisos
        page.goto(base + "/v3#ajustes")
        # La interfaz v3 debe preparar una fuente real y persistir la selección del usuario.
        import io, zipfile
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("app.py", "print('demo')")
        page.goto(base + "/v3")
        expect(page.locator("#metrics")).to_contain_text("Hallazgos")
        expect(page.get_by_role("heading", name="Inicio", exact=True)).to_be_visible()
        expect(page.locator("#todo li").first).to_be_visible()
        expect(page.locator("#risk-profile .risk-bar")).to_have_count(4)
        expect(page.locator('#sidebar a[href="#resumen"]')).to_contain_text("Inicio")
        expect(page.locator("article.trend")).to_be_hidden()  # una sola fecha con evidencia: no hay tendencia
        expect(page.locator("#recent a").first).to_be_visible()
        page.locator("#metrics").get_by_role("button", name="Hallazgos altos").click()
        expect(page.locator("#filter-severity")).to_have_value("alta")
        expect(page.locator("#search-findings h2")).to_contain_text("coincidencias")
        page.locator('#sidebar a[href="#resumen"]').click()
        nav = page.locator("#sidebar .nav")
        hrefs = [nav.nth(i).get_attribute("href") for i in range(nav.count())]
        assert hrefs[0] == "#resumen" and {"#historial","#ajustes"} <= set(hrefs) and "#hallazgos" not in hrefs and "#productos" not in hrefs, hrefs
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
        # Consola v1: rama Git del entorno y modos exclusivos; quien administra entra por «Administración».
        expect(page.locator("#git-branch")).to_have_text("Entorno: prod")
        expect(page.locator('#sidebar a[href="#ajustes"]')).to_be_hidden()
        page.get_by_role("button", name="Administración", exact=True).click()
        expect(page.locator("#sidebar")).to_be_hidden()
        expect(page.get_by_role("button", name="Administración", exact=True)).to_have_attribute("aria-pressed", "true")
        expect(page).to_have_title(re.compile(r"· OMEGA$"))
        expect(page.locator("#service-status")).to_contain_text("Semgrep",ignore_case=True)
        # Quien administra entra a Ajustes por el estado de la plataforma: qué está listo y qué falta.
        expect(page.locator("#platform-status")).to_be_visible()
        expect(page.locator("#platform-status")).to_contain_text("DefectDojo")
        expect(page.locator("#platform-status")).to_contain_text("Falta el token")
        shot(page,"v3-ajustes")
        page.locator("#platform-status").get_by_role("row", name=re.compile("DefectDojo")).get_by_role("button").click()
        expect(page.locator("#dojo-settings")).to_be_visible()
        page.locator('#settings-sections [data-area="controls"]').click()
        expect(page.locator("#controls-library")).to_be_visible()
        sca = page.locator("#control-list > details").filter(has=page.locator("summary",has_text="SCA ·"))
        expect(sca).to_contain_text("Grype")
        expect(sca).to_contain_text("OSV-Scanner")
        expect(sca).to_contain_text("CycloneDX")
        page.get_by_role("button",name="Imágenes @sha256 y GitOps",exact=True).click()
        expect(page.locator("#images-body")).to_contain_text("sha256:")
        page.get_by_role("button",name="Pruebas cURL y OPA",exact=True).click()
        expect(page.locator("#curl-form")).to_be_hidden()
        page.locator("#opa-url").fill("https://169.254.169.254/latest")
        page.locator("#opa-sim").get_by_role("button", name="Simular").click()
        expect(page.locator("#opa-result")).to_contain_text(re.compile("Violación|Error técnico"))
        page.once("dialog", lambda d: d.accept())
        page.locator("#curl-example").click()
        expect(page.locator("#curl-list")).to_contain_text("Ejemplo: example.com responde")
        expect(page.locator("#curl-vars-catalogo")).to_have_count(0)  # sin variables manuales por nodo
        page.locator("#curl-new").click()
        expect(page.locator("#curl-form")).to_be_visible()
        expect(page.locator("#curl-insert")).to_contain_text("${commit}")
        shot(page,"v3-curls")
        page.locator("#curl-cancel").click()
        expect(page.locator("#curl-form")).to_be_hidden()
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
        page.get_by_role("button", name="Trabajo", exact=True).click()
        page.locator('#sidebar a[href="#historial"]').click()
        page.locator("#history-query").fill("sin-coincidencias-e2e")
        expect(page.locator("#history-count")).to_contain_text("Sin coincidencias")
        page.locator("#history-query").fill("")
        page.locator("#history-kind").select_option("report")
        expect(page.locator("#history a:visible").filter(has_text="Informe técnico").first).to_be_visible()
        page.locator("#history-kind").select_option("")
        page.locator("#new-history").click()
        expect(page.get_by_role("radio",name="GitLab")).to_be_disabled()
        page.get_by_role("button",name="Administración",exact=True).click()
        page.get_by_role("button",name="Priorización y servicio",exact=True).click()
        expect(page.locator("#service-status")).to_be_visible()
        page.get_by_role("button",name="Integraciones",exact=True).click()
        page.locator("#allow-gitlab").check()
        page.get_by_role("button",name="Guardar proveedores").click()
        expect(page.locator("#settings-result")).to_have_text("Cambios guardados.")
        page.get_by_role("button",name="Administración",exact=True).click()
        expect(page.get_by_role("button",name="Productos y colecciones",exact=True)).to_have_count(0)
        page.evaluate("location.hash = '#productos'")
        expect(page.locator("#historial")).to_be_visible()
        page.locator('#sidebar a[href="#resumen"]').click()
        expect(page.locator("#alerts")).to_contain_text("omega.secreto")
        shot(page,"00-portada-v3")
        page.set_viewport_size({"width":390,"height":844})
        expect(page.locator("#new-cta")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "La portada desborda en móvil"
        shot(page,"00b-portada-movil")
        page.set_viewport_size({"width":1400,"height":950})
        page.get_by_role("button", name="Trabajo", exact=True).click()
        page.locator('#sidebar a[href="#historial"]').click()
        page.locator("#new-history").click()
        expect(page.locator("#source-fields")).to_be_hidden()
        expect(page.locator("#prepare legend").first).to_have_text("Paso 1 de 3 · Origen")
        for provider in ["GitHub","GitLab"]:
            page.get_by_role("radio",name=provider,exact=True).check()
            expect(page.locator("#git-label")).to_have_text("URL del repositorio en "+provider)
            expect(page.locator("#file")).to_be_hidden()
            expect(page.locator("#secret-alias")).to_be_visible()
        page.get_by_role("radio",name="Archivo ZIP o tar.gz").check()
        expect(page.locator("#git-project")).to_be_hidden()
        # Un rechazo del acceso al servidor (página HTML, no JSON) se explica con un mensaje legible.
        page.route("**/api/v3/inspect", lambda route: route.fulfill(status=413, content_type="text/html", body="<!DOCTYPE HTML><html><body>413</body></html>"))
        page.locator("#file").set_input_files({"name":"grande.zip", "mimeType":"application/zip", "buffer":archive.getvalue()})
        expect(page.locator("#prepare")).to_contain_text("HTTP 413")
        expect(page.locator("#prepare")).not_to_contain_text("Unexpected token")
        page.unroute("**/api/v3/inspect")
        page.locator("#file").set_input_files({"name":"demo.zip", "mimeType":"application/zip", "buffer":archive.getvalue()})

        expect(page.locator("#technology-fields")).to_contain_text("python")
        # Al salir y volver a "Nueva evaluación" no queda nada de la anterior.
        page.evaluate("location.hash='#historial'")
        page.evaluate("location.hash='#nuevo'")
        expect(page.locator("#plan")).to_be_hidden()
        expect(page.locator("#file")).to_have_value("")
        expect(page.locator("#repo")).to_have_value("")
        page.get_by_role("radio",name="Archivo ZIP o tar.gz").check()
        page.locator("#file").set_input_files({"name":"demo.zip", "mimeType":"application/zip", "buffer":archive.getvalue()})
        expect(page.locator("#technology-fields")).to_contain_text("python")
        page.get_by_role("button",name="Elegir controles").click()
        expect(page.locator("#profile")).to_contain_text("python")
        for check in ("sbom","cbom","sca","sast","data-rules","secrets"):
            expect(page.locator(f'#motors input[value="{check}"]')).to_have_count(1)
        # Sin Dockerfile, Kubernetes ni Terraform, IaC no aplica y se informa por qué.
        expect(page.locator('#motors input[value="iac"]')).to_have_count(0)
        expect(page.locator("#not-applicable")).to_contain_text("IaC")
        for engine in ("presidio","scorecard","grype","osv","bearer","guarddog"):
            if engine in json.loads((ROOT / "omega" / "extended_lock.json").read_text()):
                expect(page.locator(f'#motors input[value="{engine}"]')).to_have_count(1)
        expect(page.locator('#motors input[value="cbom"]')).not_to_be_checked()
        for box in page.locator("#motors input").all():
            box.set_checked(box.get_attribute("value") == "sast")
        page.locator('select[data-variant="sast"]').select_option("yes")
        page.get_by_role("button", name="Continuar a confirmar").click()
        expect(page.locator("#ws-source")).to_have_text("ZIP")
        page.get_by_role("radio", name="Compuerta de PR").check()
        expect(page.locator("#pr-gate-help")).to_be_visible()
        expect(page.get_by_role("button", name="Ejecutar ahora")).to_be_hidden()
        page.get_by_role("radio", name="Ahora").check()
        page.get_by_role("button", name="Ejecutar ahora").click()
        expect(page.locator("#run-state")).to_have_text("En cola")
        expect(page.locator(".metro .metro-line-name")).to_have_count(1)
        expect(page.locator(".metro .station")).to_have_count(4)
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
        page.remove_locator_handler(confirmacion)
        page.get_by_role("button", name="Eliminar", exact=True).click()
        confirmacion.get_by_role("button", name="Cancelar").click()
        expect(page.locator("#agenda-list")).to_contain_text("Semanal")
        page.add_locator_handler(confirmacion, aceptar)
        page.get_by_role("button", name="Eliminar", exact=True).click()
        expect(page.locator("#agenda-list")).to_contain_text("Todavía no hay evaluaciones programadas")
        # Las excepciones se gestionan en DefectDojo: OMEGA ya no tiene esa pantalla.
        expect(page.locator('#sidebar a[href="#excepciones"]')).to_have_count(0)
        page.locator('#sidebar a[href="#pipeline"]').click()
        expect(page.locator("#pipeline-outcome")).to_contain_text("No aprobada")
        expect(page.locator("#pipeline-controls")).to_contain_text("Bloqueante")
        expect(page.locator("#pipeline-controls")).to_contain_text("Falló (bloquea)")
        shot(page, "v3-pipeline")
        page.get_by_role("tab", name="Integración CI").click()
        expect(page.locator("#pipeline-ci-example")).to_contain_text("OMEGA_CI_TOKEN")
        page.locator("#search-input").fill("omega.secreto")
        page.locator("#results a").filter(has_text="todos los hallazgos").click()
        page.locator("#search-findings article a").first.click()
        detail = page.locator("#run-results")
        expect(detail).to_contain_text("app/config.py")
        expect(detail.get_by_role("heading", name="Cómo remediarlo")).to_be_visible()
        expect(detail.get_by_role("link", name="Plan de remediación")).to_have_attribute(
            "href", re.compile(r"/reports/remediacion\?format=html$"))
        expect(detail.get_by_role("link", name="Descargar evidencia")).to_have_attribute(
            "href", re.compile(r"/artifacts/semgrep$"))
        shot(page, "detalle-evidencia")
        detail.get_by_role("link", name="Todos los hallazgos de esta evaluación").click()
        expect(detail.get_by_role("heading", name="Hallazgos de la evaluación")).to_be_visible()
        page.locator("#live-back").click()
        expect(page.locator("#finding-term")).to_have_value("omega.secreto")
        expect(page.locator("#search-findings article a").first).to_be_focused()
        page.goto(base + "/v3#live/" + newest)
        page.get_by_role("button",name="Repetir la misma revisión").click()
        expect(page.locator("#run-state")).to_have_text("En cola")
        repeated=page.url.split("/")[-1]
        assert repeated!=newest
        page.locator('#sidebar a[href="#historial"]').click()
        with sqlite3.connect(datadir / "omega-v2.sqlite3") as con:
            con.execute("UPDATE evaluations SET state='failed',note='fallo de prueba' WHERE id=?",(repeated,))
        expect(page.locator("#run-notice")).to_contain_text("Fallida",timeout=15000)
        assert page.url.endswith("#historial")
        shot(page,"v3-evaluaciones")
        page.locator("#run-notice a").click()
        expect(page.locator("#run-state")).to_have_text("Fallida")
        # Arquitectura del componente: diagramas, reconciliación con vista previa y edición de SAE.
        page.goto(base + "/v3#arquitectura/" + repo_value)
        expect(page.locator("#arch-title")).to_contain_text("pagos-api")
        expect(page.locator("#arch-back")).to_have_text("← Evaluaciones")
        expect(page.locator("#arch-diagram-tabs button")).to_have_count(4)
        expect(page.locator("#dg-arquitectura")).to_be_visible(timeout=12000)
        page.locator("#arch-diagram-tabs").get_by_role("tab", name="Grafo de dependencias").click()
        expect(page.locator("#dg-dependencias")).to_be_visible()
        expect(page.locator("#dg-arquitectura")).to_be_hidden()
        assert page.locator("#arch-diagrams script").count() == 0
        page.locator("#arch-tabs").get_by_role("tab", name="Arquitectura validada").click()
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
            saved = Path(local) / "omega.html"
            saved.write_bytes(response.body())
            offline = browser.new_context(offline=True)
            tab = offline.new_page()
            tab.goto(saved.as_uri())
            tab.fill("#f-texto","infra/main.tf")
            expect(tab.locator("#cuantos")).to_have_text("1 de 2")
            expect(tab.locator("section.seccion")).to_have_count(5)
            expect(tab.locator("#resumen .decision-informe")).to_contain_text("No concluyente para el pase")
            tab.locator('#herramientas > summary').click()
            expect(tab.locator("#herramientas")).to_contain_text("Semgrep")
            offline.close()
        # Probar el formulario contra el adaptador SSH y el Core, con una sesión vacía.
        import importlib.util, socketserver, threading
        spec = importlib.util.spec_from_file_location("ssh_gateway", ROOT / "ops/omega/acceso-ssh.py")
        gateway = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gateway)
        gateway.ROOT = datadir.parent
        gateway.ROOT.joinpath("omega-password").write_text(ADMIN)
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), gateway.Handler) as server:
            server.app = "omega"
            port = server.server_address[1]
            gateway.TARGETS["omega"] = (port, int(base.rsplit(":", 1)[1]))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            direct = ralentizar(browser.new_page())
            direct.goto(base + "/v3")
            direct.locator("#login [name=username]").fill("admin")
            direct.locator("#login [name=password]").fill("admin")
            direct.locator("#login button").click()
            expect(direct.locator("#ssh-help")).to_be_visible()
            assert direct.url == base + "/v3"
            direct.close()
            guest = ralentizar(browser.new_page())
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

