"""E2E de interfaz: Ajustes → Biblioteca de controles → «Reglas de los motores SAST».

Uso: python3 tests/ui_biblioteca_reglas.py [directorio-de-capturas]
Se corre dos veces contra un Core real con datos temporales: con una base nueva y con una base heredada (versión de
migraciones anterior, sin las tablas de estados de reglas), como la de un entorno ya desplegado. Verifica la lista (muchas
reglas, contadores, «Ver más»), los filtros (motor, texto, OWASP, estado), que pasar una regla a bloqueante persiste tras
recargar y queda en la auditoría (ajustes.reglas), la acción por categoría, el error de la API con reversión del selector
y que a 390 px no hay scroll horizontal. Falla ante cualquier error de JavaScript o de red.
"""
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from playwright.sync_api import expect, sync_playwright

from ui_e2e import ADMIN, ADMIN_NUEVA, ROOT, free_port, login, shot, ralentizar

SEMBRAR = """
from omega import data, auth, avisos, informes_guardados
data.initialize(); auth.initialize(); informes_guardados.initialize(); avisos.initialize()
"""

# Base de un despliegue anterior: sin las tablas de estados de reglas y en la versión previa de migraciones.
HEREDAR = """
from omega import data, migraciones
with data.connect() as con:
    con.execute("DROP TABLE IF EXISTS regla_estados")
    con.execute("DROP TABLE IF EXISTS evaluacion_reglas_estado")
    con.execute("PRAGMA user_version=%d")
    assert migraciones.version(con) == %d
"""


def main():
    for heredada in (False, True):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            secret = tmp / "admin-password"
            secret.write_text(ADMIN)
            port = free_port()
            env = dict(os.environ, OMEGA_DATA=str(tmp / "datos"), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret), PYTHONPATH=str(ROOT),
                       OMEGA_INTELIGENCIA_FONDO="0", OMEGA_PORT=str(port), OMEGA_RELEASE="e2e1234")
            subprocess.check_call([sys.executable, "-c", SEMBRAR], env=env, cwd=ROOT, stdout=subprocess.DEVNULL)
            if heredada:
                from omega import migraciones
                anterior = len(migraciones.MIGRACIONES) - 1
                subprocess.check_call([sys.executable, "-c", HEREDAR % (anterior, anterior)], env=env, cwd=ROOT,
                                      stdout=subprocess.DEVNULL)
            core = subprocess.Popen([sys.executable, "-m", "omega.api"], env=env, cwd=ROOT, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.STDOUT)
            base = f"http://127.0.0.1:{port}"
            try:
                for _ in range(50):
                    try:
                        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(base + "/salud", timeout=1)
                        break
                    except OSError:
                        time.sleep(0.2)
                run(base, heredada)
            finally:
                core.terminate()
                core.wait(10)
    print("UI biblioteca de reglas: lista, filtros, estado por regla y categoría, auditoría y 390 px, con base nueva y heredada")


def filas(page):
    return page.locator("#reglas-cuerpo tr")


def contador(page, estado):
    texto = page.locator(f'#reglas-contadores [data-estado="{estado}"]').inner_text()
    return int(texto.rsplit(":", 1)[1])


def abrir(page, base):
    page.goto(base + "/v3#ajustes")
    page.locator("#settings-sections").get_by_role("button", name="Biblioteca de controles", exact=True).click()
    expect(page.locator("#reglas-sast")).to_be_visible()
    expect(filas(page).first).to_be_visible()


def sin_scroll_horizontal(page):
    return page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")


def run(base, heredada):
    errores, red = [], []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("CHROME_BIN", "/usr/bin/google-chrome"), headless=True,
                                    args=["--no-proxy-server"])
        page = ralentizar(browser.new_page(viewport={"width": 1400, "height": 950}))
        page.on("pageerror", lambda e: errores.append("pageerror: " + str(e)))
        page.on("console", lambda m: errores.append(m.text) if m.type == "error" and not m.text.startswith("Failed to load resource") else None)
        page.on("response", lambda r: red.append(f"{r.status} {r.url}") if r.status >= 400 and not r.url.endswith("/api/session") else None)
        page.goto(base + "/v3", wait_until="domcontentloaded")
        login(page, base, "admin", ADMIN, new_password=ADMIN_NUEVA)
        sufijo = "-heredada" if heredada else ""
        abrir(page, base)

        # Lista: más de 700 reglas, 50 por página, contadores que suman el total y lo que ya mostraba la pantalla.
        expect(page.locator("#control-list")).not_to_be_empty()
        expect(page.locator("#reglas-pos")).to_contain_text("de 7")
        assert filas(page).count() == 50
        total = sum(contador(page, e) for e in ("informativa", "bloqueante", "deshabilitada", "heredada"))
        assert total > 700, total
        assert contador(page, "bloqueante") == 0 and contador(page, "deshabilitada") == 0
        shot(page, "reglas-01-lista" + sufijo)
        page.locator("#reglas-mas").click()
        expect(filas(page)).to_have_count(100)
        page.locator("#reglas-mas").click()
        expect(filas(page)).to_have_count(150)
        page.locator("#reglas-mas").click()
        expect(page.locator("#reglas-pos")).to_contain_text("Reglas 51 a 200")
        assert filas(page).count() == 150  # la ventana nunca pasa de 150 filas
        page.locator("#reglas-antes").click()
        expect(page.locator("#reglas-pos")).to_contain_text("Reglas 1 a 150")
        abrir(page, base)

        # Filtros: cada uno cambia el resultado.
        expect(page.locator("#reglas-pos")).to_contain_text(f"de {total}")
        page.select_option("#reglas-motor", "semgrep")
        expect(page.locator("#reglas-pos")).not_to_contain_text(f"de {total}")
        assert filas(page).first.inner_text()
        page.select_option("#reglas-motor", "")
        expect(page.locator("#reglas-pos")).to_contain_text(f"de {total}")
        page.fill("#reglas-texto", "X509-subject-name")
        expect(page.locator("#reglas-pos")).to_contain_text("de 1")
        expect(filas(page)).to_have_count(1)
        regla = filas(page).first.locator("code").inner_text()
        assert "X509-subject-name" in regla
        page.fill("#reglas-texto", "")
        page.select_option("#reglas-owasp", "A07:2021")
        expect(page.locator("#reglas-pos")).not_to_contain_text(f"de {total}")
        page.select_option("#reglas-owasp", "")
        page.select_option("#reglas-estado", "heredada")
        expect(page.locator("#reglas-pos")).not_to_contain_text(f"de {total}")
        page.select_option("#reglas-estado", "")
        page.fill("#reglas-texto", "zzz-no-existe-zzz")
        expect(page.locator("#reglas-cuerpo")).to_contain_text("Ninguna regla coincide")
        page.fill("#reglas-texto", "")
        expect(page.locator("#reglas-pos")).to_contain_text(f"de {total}")

        # Una regla a bloqueante: persiste tras recargar y queda en la auditoría.
        page.fill("#reglas-texto", regla)
        expect(filas(page)).to_have_count(1)
        fila = filas(page).first
        fila.get_by_label("Estado de " + regla).select_option("bloqueante")
        expect(page.locator("#reglas-aviso")).to_contain_text("bloqueante")
        expect(page.locator('#reglas-contadores [data-estado="bloqueante"]')).to_contain_text(": 1")
        fila = filas(page).first
        fila.get_by_label("Severidad de " + regla).select_option("critica")
        expect(page.locator("#reglas-aviso")).to_contain_text("bloqueante")
        # Con latencia en la red, los permisos llegan después del clic en la sección y no deben cambiarla.
        red_lenta = page.context.new_cdp_session(page)
        red_lenta.send("Network.enable")
        red_lenta.send("Network.emulateNetworkConditions", {"offline": False, "latency": 300, "downloadThroughput": -1, "uploadThroughput": -1})
        page.reload()
        abrir(page, base)
        page.wait_for_timeout(1500)
        expect(page.locator("#reglas-sast")).to_be_visible()
        red_lenta.send("Network.emulateNetworkConditions", {"offline": False, "latency": 0, "downloadThroughput": -1, "uploadThroughput": -1})
        page.select_option("#reglas-estado", "bloqueante")
        expect(filas(page)).to_have_count(1)
        assert filas(page).first.locator("code").inner_text() == regla
        expect(filas(page).first.get_by_label("Estado de " + regla)).to_have_value("bloqueante")
        expect(filas(page).first.get_by_label("Severidad de " + regla)).to_have_value("critica")
        shot(page, "reglas-02-bloqueante" + sufijo)
        page.select_option("#reglas-estado", "")
        page.locator("#settings-sections").get_by_role("button", name="Auditoría", exact=True).click()
        expect(page.locator("#audit-body")).to_contain_text("ajustes.reglas")
        expect(page.locator("#audit-body")).to_contain_text("regla:" + regla)

        # Acción por categoría: deshabilitar A07:2021 cambia los contadores y se puede quitar.
        abrir(page, base)
        antes = contador(page, "deshabilitada")
        page.select_option("#reglas-cat-clave", "A07:2021")
        page.select_option("#reglas-cat-estado", "deshabilitada")
        n_a07 = int(re.search(r"A07:2021 · [^(]*\((\d+)\)", page.locator("#reglas-cat-clave option[value='A07:2021']").inner_text()).group(1))
        # Deshabilitar una categoría pide confirmación con el diálogo propio y dice cuántas reglas afecta.
        page.locator("#reglas-cat-aplicar").click()
        dialogo = page.locator("dialog.confirmar[open]")
        expect(dialogo).to_contain_text(f"Vas a deshabilitar {n_a07} reglas de A07:2021")
        shot(page, "reglas-03a-confirmar-categoria" + sufijo)
        dialogo.get_by_role("button", name="Cancelar").click()
        expect(dialogo).to_have_count(0)
        expect(page.locator("#reglas-cat-clave")).not_to_contain_text("deshabilitada")
        assert contador(page, "deshabilitada") == antes
        # Bloqueante también pide confirmación.
        page.select_option("#reglas-cat-estado", "bloqueante")
        page.locator("#reglas-cat-aplicar").click()
        expect(dialogo).to_contain_text(f"Vas a marcar como bloqueantes {n_a07} reglas de A07:2021")
        dialogo.get_by_role("button", name="Cancelar").click()
        expect(dialogo).to_have_count(0)
        expect(page.locator("#reglas-cat-clave")).not_to_contain_text("bloqueante")
        page.select_option("#reglas-cat-estado", "deshabilitada")
        page.locator("#reglas-cat-aplicar").click()
        dialogo.get_by_role("button", name="Deshabilitar").click()
        expect(page.locator("#reglas-aviso")).to_contain_text("Categoría A07:2021")
        expect(page.locator("#reglas-cat-clave")).to_contain_text("deshabilitada")
        assert contador(page, "deshabilitada") > antes
        shot(page, "reglas-03-categoria" + sufijo)
        page.select_option("#reglas-cat-estado", "")
        page.locator("#reglas-cat-aplicar").click()
        expect(page.locator("#reglas-cat-clave")).not_to_contain_text("deshabilitada")
        assert contador(page, "deshabilitada") == antes

        # Error de la API: el selector vuelve a su valor y el motivo queda visible en el aviso.
        page.fill("#reglas-texto", regla)
        expect(filas(page)).to_have_count(1)
        selector = filas(page).first.get_by_label("Estado de " + regla)
        valor = selector.input_value()
        page.route("**/api/controles/reglas", lambda r: r.fulfill(
            status=400, content_type="application/json", body='{"error":"Regla inexistente en el catálogo"}')
            if r.request.method == "PATCH" else r.continue_())
        selector.select_option("deshabilitada")
        expect(page.locator("#reglas-aviso")).to_contain_text("No se pudo cambiar")
        expect(page.locator("#reglas-aviso")).to_contain_text("Regla inexistente")
        expect(selector).to_have_value(valor)
        page.unroute("**/api/controles/reglas")
        assert red == [f"400 {base}/api/controles/reglas"], red  # el 400 simulado es lo único que falló
        red.clear()
        page.fill("#reglas-texto", "")

        # Móvil: sin scroll horizontal en la pantalla, con la lista, los filtros y las acciones.
        page.set_viewport_size({"width": 390, "height": 844})
        abrir(page, base)
        assert sin_scroll_horizontal(page), "scroll horizontal a 390 px"
        page.locator("#reglas-mas").click()
        expect(filas(page)).to_have_count(100)
        assert sin_scroll_horizontal(page), "scroll horizontal a 390 px con más filas"
        shot(page, "reglas-04-movil" + sufijo)
        browser.close()
    assert not errores, errores
    assert not red, red


if __name__ == "__main__":
    main()
