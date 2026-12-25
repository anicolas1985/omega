"""E2E de coherencia visual: lienzo de arquitectura, ancho legible, foco visible e insignias de severidad.

Uso: python3 tests/ui_coherencia.py [directorio-de-capturas]
Mide 390x844, 1920x1080 y 2560x1440. Levanta el Core con datos temporales (misma preparación que ui_e2e.py).
"""
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ui_e2e  # noqa: E402

ROOT = ui_e2e.ROOT
SHOTS = Path(sys.argv[1]) if len(sys.argv) > 1 else None
RESOLUCIONES = [(390, 844), (1920, 1080), (2560, 1440)]
fallos = []
errores_js = []  # excepciones de JavaScript sin atrapar en cualquier página

LIENZO = """() => {
  const svg = document.querySelector('#arch-canvas svg'), caja = document.querySelector('#arch-canvas');
  const vb = svg.viewBox.baseVal, r = svg.getBoundingClientRect(), c = caja.getBoundingClientRect();
  const nodos = [...document.querySelectorAll('#arch-canvas .nodo-arq')].map(g => {
    const rect = g.querySelector('rect').getBBox();
    return [...g.querySelectorAll('text')].every(t => t.getBBox().width <= rect.width - 4);
  });
  return {escala: r.width / vb.width, ancho: r.width, caja: c.width, alto: r.height, vh: innerHeight,
          textoDentro: nodos.every(Boolean), nodos: nodos.length};
}"""


def comprobar(condicion, mensaje):
    if not condicion:
        fallos.append(mensaje)


def captura(page, nombre, ancho):
    if SHOTS:
        SHOTS.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(SHOTS / f"coherencia-{nombre}-{ancho}.png"), full_page=True)


def vistas(page, base, eid, ancho):
    # Arquitectura validada: reconciliar una vez y medir el lienzo.
    page.goto(base + "/v3#live/" + eid)
    page.locator("#run-tabs").get_by_role("tab", name="Informes").click()
    enlace = page.locator("#run-reports").get_by_role("link", name="Arquitectura del componente")
    enlace.click()
    expect(page.locator("#arch-title")).to_be_visible()
    # El diagrama de «Diagramas» trae «Cómo leerlo»: su ancho debe ser legible.
    expect(page.locator("#dg-arquitectura")).to_be_visible(timeout=12000)
    leer = page.locator("#arch-diagrams .leer").first
    if leer.count():
        comprobar(leer.bounding_box()["width"] <= 900, f"@{ancho}: «Cómo leerlo» mide {leer.bounding_box()['width']:.0f}px (> 900)")
    page.locator("#arch-tabs").get_by_role("tab", name="Arquitectura validada").click()
    if not page.locator("#arch-canvas .nodo-arq").count():
        page.get_by_role("button", name="Reconciliar con esta evaluación").click()
    expect(page.locator("#arch-canvas .nodo-arq").first).to_be_visible()
    m = page.evaluate(LIENZO)
    comprobar(m["escala"] <= 1.5 + .02, f"@{ancho}: el lienzo se amplía {m['escala']:.2f}x (> 1,5x)")
    comprobar(m["escala"] >= .88, f"@{ancho}: el lienzo se reduce a {m['escala']:.2f}x (< 0,9x, texto ilegible)")
    comprobar(m["textoDentro"], f"@{ancho}: el texto de un nodo excede su rectángulo")
    comprobar(m["alto"] <= m["vh"] * .7 + 2, f"@{ancho}: el lienzo mide {m['alto']:.0f}px de alto (> 70vh)")
    if ancho >= 1280:
        comprobar(m["ancho"] <= m["caja"] + 1, f"@{ancho}: el lienzo desborda su contenedor")
    desborde = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    comprobar(desborde <= 1, f"@{ancho}: Arquitectura validada desborda la página en {desborde}px")
    captura(page, "arch-canvas", ancho)

    # Ancho máximo del contenido.
    caja = page.evaluate("document.querySelector('#omega .contenido').getBoundingClientRect().width")
    comprobar(caja <= 1440 + 1, f"@{ancho}: el contenido mide {caja:.0f}px (> 1440)")

    # Hallazgos: filtros con placeholder e insignia de severidad con color distinto del texto base.
    page.goto(base + "/v3#hallazgos")
    page.reload()
    for campo in ("product", "engine", "repo"):
        comprobar(bool(page.locator("#filter-" + campo).get_attribute("placeholder")), f"@{ancho}: #filter-{campo} sin placeholder")
    comprobar(page.evaluate("document.querySelector('#hallazgos h1').closest('.tarjeta,.panel') === null"),
              f"@{ancho}: el h1 de Hallazgos queda dentro de una tarjeta")
    page.get_by_role("button", name="Buscar").click()
    insignia = page.locator("#search-findings .severity").first
    expect(insignia).to_be_visible()
    texto = insignia.inner_text()
    comprobar(texto in ("Crítica", "Alta", "Media", "Baja", "Info"), f"@{ancho}: insignia de severidad sin texto legible: {texto!r}")
    colores = page.evaluate("""() => { const s = document.querySelector('#search-findings .severity');
        return [getComputedStyle(s).color, getComputedStyle(document.querySelector('#search-findings h3')).color]; }""")
    comprobar(colores[0] != colores[1], f"@{ancho}: la insignia de severidad no tiene color propio ({colores[0]})")
    comprobar("critica" not in page.locator("#search-findings").inner_text(), f"@{ancho}: «critica» sin tilde en la lista")
    captura(page, "hallazgos", ancho)

    # Foco visible en un botón recorrido con el teclado.
    for vista in ("historial", "hallazgos", ""):  # el tope de 1440 px rige en todas las vistas, no solo en Arquitectura
        page.goto(base + "/v3#" + vista)
        page.reload()
        caja = page.evaluate("document.querySelector('#omega .contenido').getBoundingClientRect().width")
        comprobar(caja <= 1440 + 1, f"@{ancho}: el contenido de «{vista or 'panel'}» mide {caja:.0f}px (> 1440)")
    page.goto(base + "/v3#historial")
    page.reload()
    # Esperar a que el arranque termine de pintar la lista: si no, refresh() reemplaza el botón enfocado y el foco
    # vuelve a <body> (outline none) justo antes de medirlo.
    expect(page.locator("#history article").first).to_be_visible()
    expect(page.locator("#history-count")).to_contain_text("evaluaciones")
    page.keyboard.press("Tab")
    for _ in range(40):
        page.keyboard.press("Tab")
        if page.evaluate("document.activeElement && document.activeElement.tagName === 'BUTTON'"):
            break
    contorno = page.evaluate("""() => { const e = document.activeElement, s = getComputedStyle(e);
        return [s.outlineStyle, parseFloat(s.outlineWidth), e.tagName]; }""")
    comprobar(contorno[2] == "BUTTON", f"@{ancho}: el foco no quedó en un botón ({contorno})")
    comprobar(contorno[0] != "none" and contorno[1] >= 2, f"@{ancho}: el botón enfocado no muestra contorno ({contorno})")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        secret = tmp / "admin-password"
        secret.write_text(ui_e2e.ADMIN)
        eid, _ = ui_e2e.prepare(tmp / "datos", secret)
        port = ui_e2e.free_port()
        env = dict(os.environ, OMEGA_DATA=str(tmp / "datos"), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret),
                   OMEGA_INTELIGENCIA_FONDO="0", PYTHONPATH=str(ROOT), OMEGA_PORT=str(port))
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
            with sync_playwright() as p:
                browser = p.chromium.launch(executable_path=os.environ.get("CHROME_BIN", "/usr/bin/google-chrome"),
                                            headless=True, args=["--no-proxy-server"])
                for i, (ancho, alto) in enumerate(RESOLUCIONES):
                    ctx = ui_e2e.ralentizar(browser.new_context(viewport={"width": ancho, "height": alto}))
                    page = ctx.new_page()
                    page.on("pageerror", lambda e: errores_js.append(str(e)))  # JS sin atrapar: falla la prueba
                    page.goto(base + "/v3", wait_until="domcontentloaded")
                    ui_e2e.login(page, base, "admin", ui_e2e.ADMIN if i == 0 else ui_e2e.ADMIN_NUEVA,
                                 new_password=ui_e2e.ADMIN_NUEVA if i == 0 else None)
                    vistas(page, base, eid, ancho)
                    ctx.close()
                browser.close()
        finally:
            server.terminate()
            server.wait(10)
    assert not errores_js, "Errores de JavaScript: " + "; ".join(errores_js[:5])
    assert not fallos, "Coherencia visual:\n" + "\n".join(fallos)
    print("UI coherencia: lienzo, ancho legible, foco e insignias de severidad correctos en",
          ", ".join(f"{a}x{b}" for a, b in RESOLUCIONES))


if __name__ == "__main__":
    main()
