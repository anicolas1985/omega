"""Recorrido local de selección por teclado. Ejecutar con python3 tests/ui_nueva_evaluacion.py."""
import io
import os
import zipfile
from contextlib import redirect_stdout
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright

import ui_e2e


def nueva_evaluacion(base, _eid, _datadir, _historica):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ.get("CHROME_BIN", "/usr/bin/google-chrome"),
                                             headless=True, args=["--no-proxy-server"])
        page = ui_e2e.ralentizar(browser.new_page(viewport={"width": 390, "height": 844}))
        def sin_desborde():
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "Desborde en móvil"

        errores = []
        page.on("pageerror", lambda exc: errores.append(str(exc)))
        ui_e2e.login(page, base, "ana.lista", ui_e2e.USERS["ana.lista"][1])
        page.locator("#new-cta").click()
        page.route("**/api/boveda?source_type=github", lambda route: route.fulfill(json={
            "env": "desa", "secretos": [{"alias": "git-prueba", "last_test": "OK"}]}))
        page.get_by_role("radio", name="GitHub", exact=True).press("Space")
        page.locator("#project").fill("grupo")
        page.locator("#project").press("Enter")
        # La credencial es opcional: el formulario avanza sin elegirla y pide la URL completa.
        expect(page.locator("#secret-alias")).not_to_have_attribute("required", "")
        page.locator("#secret-alias").select_option("git-prueba")
        page.locator("#project").press("Enter")
        expect(page.locator("#git-project")).to_contain_text("URL HTTPS completa")
        expect(page.locator("#project")).to_be_focused()
        page.get_by_role("radio", name="Archivo ZIP o tar.gz").press("Space")
        archivo = page.locator("#file")
        sin_desborde()
        archivo.set_input_files({"name": "vacio.zip", "mimeType": "application/zip", "buffer": b""})
        expect(page.locator("#file-error")).to_contain_text("vacío")
        datos = io.BytesIO()
        with zipfile.ZipFile(datos, "w") as z:
            z.writestr("app.py", "print(42)")
        archivo.set_input_files({"name": "demo.zip", "mimeType": "application/zip", "buffer": datos.getvalue()})
        expect(page.locator("#technology-step h2")).to_be_focused()
        sin_desborde()
        page.locator("#use-technologies").press("Enter")
        expect(page.locator("#control-step h2")).to_be_focused()
        sin_desborde()
        seleccion = page.locator("#motors input:checked")
        iniciales = seleccion.count()
        assert iniciales > 0
        page.locator("#clear-checks").press("Enter")
        expect(seleccion).to_have_count(0)
        expect(page.locator("#confirm-step")).to_be_disabled()
        expect(page.locator("#selection-help")).to_contain_text("Elegí al menos")
        page.locator("#restore-checks").press("Enter")
        expect(seleccion).to_have_count(iniciales)
        page.locator("#clear-checks").press("Enter")
        buscar = page.locator("#filter-checks")
        buscar.fill("inexistente-000")
        expect(page.locator("#filter-result")).to_contain_text("Sin coincidencias")
        buscar.fill("semgrep")
        expect(page.locator('#motors input[value="sbom"]')).to_be_hidden()
        page.locator('#motors input[value="sast"]').press("Space")
        buscar.press("Escape")
        expect(buscar).to_have_value("")
        expect(seleccion).to_have_count(1)
        page.locator("#confirm-step").press("Enter")
        expect(page.locator("#run-confirm")).to_contain_text("Semgrep")
        sin_desborde()
        page.locator("#change-controls").press("Enter")
        expect(seleccion).to_have_count(1)
        page.locator("#review-checks").press("Enter")
        page.locator("#run").press("Enter")
        expect(page.locator("#run-state")).to_have_text("En cola")
        expect(page.locator(".metro .metro-line-name")).to_have_count(1)
        assert not errores, errores
        browser.close()


if __name__ == "__main__":
    # Reutilizar el Core temporal sin repetir el recorrido completo.
    with patch.object(ui_e2e, "run", nueva_evaluacion), redirect_stdout(io.StringIO()):
        ui_e2e.main()
    print("Nueva evaluación: validaciones, selección con teclado y envío verificados en móvil")
