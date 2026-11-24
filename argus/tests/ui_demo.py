"""Recorrido de operador contra el Core levantado por CI."""
import os
from pathlib import Path
from datetime import datetime, timedelta
from playwright.sync_api import expect, sync_playwright

def capture(page,name):
    dest=os.environ.get("ARGUS_UI_SHOTS")
    if dest:
        folder=Path(dest)
        folder.mkdir(parents=True,exist_ok=True)
        page.screenshot(path=str(folder/(name+".png")),full_page=True)


with sync_playwright() as driver:
    browser = driver.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    page = browser.new_page()
    page.goto("http://127.0.0.1:18982")
    page.locator("#access-token").fill("local-only-admin-token-12345678")
    page.locator("#login-form button").click()
    page.locator("#nav [data-view=administration]").click()
    capture(page,"ajustes")
    for view,kind in [("openscap","openscap"),("podman","podman"),("certificates","tls"),("akamai","akamai")]:
        page.locator(f"#nav [data-view={view}]").click()
        expect(page.locator(f"#view-{view} #host-config")).to_be_visible()
        expect(page.locator("#host-config [name=kind]")).to_have_value(kind)
    page.locator("#nav [data-view=certificates]").click()
    profile=page.locator("#setup-acme")
    profile.locator("summary").click()
    profile.get_by_label("Nombre del perfil").fill("PKI laboratorio")
    profile.get_by_label("Plantilla AD CS").fill("LabWebServer")
    profile.get_by_role("button",name="Guardar perfil").click()
    expect(profile.locator("output")).to_contain_text("versión 1")
    with page.expect_response(lambda r: r.url.endswith("/api/v1/setup-profiles") and r.ok):
        page.locator("#refresh-button").click()
    expect(profile.locator("details")).not_to_have_attribute("open","")
    profile.locator("summary").click()
    expect(profile.get_by_label("Plantilla AD CS")).to_have_value("LabWebServer")
    page.locator("#nav [data-view=kubernetes]").click()
    expect(page.locator("#kube-settings")).to_contain_text("Kubescape")
    page.locator("#nav [data-view=inventory]").click()
    expect(page.locator("#inventory-result")).to_be_visible()
    page.locator("#nav [data-view=administration]").click()
    page.get_by_role("button", name="Funciones y comandos").click()
    card = page.locator("#function-library article").first
    card.locator("summary").click()
    card.locator("input[type=number]").fill("300")
    card.locator("input[type=checkbox]").check()
    card.get_by_role("button", name="Guardar comando").click()
    expect(card.locator("pre")).to_contain_text("python3 -u")
    card.get_by_role("button", name="Probar comando").click()
    page.locator("#authorize-asset summary").click()
    page.locator("#asset-name").fill("demo-ui")
    page.locator("#asset-form button").click()
    page.locator("#asset-list label").filter(has_text="demo-ui").locator("input").check()
    later = datetime.now() + timedelta(days=2)
    page.locator("#execution-due").fill(later.strftime("%Y-%m-%dT%H:%M"))
    page.get_by_role("button",name="Crear evaluación").click()
    expect(page.locator("#execution-title")).to_contain_text("Programada")
    expect(page.locator("#execution-recipe")).to_contain_text("300 s")
    page.locator("#new-due").fill((later + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M"))
    with page.expect_response(lambda r: r.url.endswith("/api/v1/reschedule") and r.ok):
        page.get_by_role("button",name="Reprogramar").click()
    page.locator("#nav [data-view=overview]").click()
    expect(page.locator("#title-overview")).to_be_visible()
    expect(page.locator("#title-overview")).to_have_text("Panel de Seguridad")
    expect(page.locator("#control-profile meter")).to_have_count(4)
    page.locator("#nav [data-view=jobs]").click()
    expect(page.locator("#execution-title")).to_contain_text("Programada")
    expect(page.locator("#job-summary")).to_contain_text("Programadas")
    capture(page,"evaluaciones")
    page.locator("#nav [data-view=overview]").click()
    capture(page,"panel")
    page.set_viewport_size({"width":390,"height":844})
    expect(page.locator("#control-focus")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth<=innerWidth"),"El panel desborda en móvil"
    capture(page,"panel-movil")
    page.get_by_role("button",name="Secciones de ARGUS").click()
    page.locator("#nav [data-view=kubernetes]").click()
    expect(page.locator("#kube-settings")).to_be_visible()
    page.go_back()
    expect(page.locator("#control-focus")).to_be_visible()
    browser.close()
