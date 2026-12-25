"""E2E liviano de resolución: sin scroll horizontal en las vistas principales de la consola.

Uso: python3 tests/ui_resolucion.py [directorio-de-capturas] [--todas]
Por defecto mide 390x844 (móvil) y 1920x1080; con --todas suma 768x1024, 1280x800, 1440x900 y 2560x1440.
Levanta el Core en un puerto local con datos temporales (misma preparación que ui_e2e.py).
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
ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
SHOTS = Path(ARGS[0]) if ARGS else None
TODAS = "--todas" in sys.argv
RESOLUCIONES = [(390, 844), (1920, 1080)]
if TODAS:
    RESOLUCIONES = [(390, 844), (768, 1024), (1280, 800), (1440, 900), (1920, 1080), (2560, 1440)]
# Tolerancia de subpíxeles al comparar scrollWidth con clientWidth.
TOLERANCIA = 1

MEDIR = """() => {
  const doc = document.documentElement, ancho = doc.clientWidth;
  const fuera = [];
  for (const e of document.querySelectorAll("body *")) {
    const r = e.getBoundingClientRect();
    if (!r.width || !r.height || r.right <= ancho + 1) continue;
    const s = getComputedStyle(e);
    if (s.visibility === "hidden" || s.display === "none" || s.position === "fixed") continue;
    // Si un ancestro recorta o hace scroll propio (tablas, bloques de código), no desborda la página.
    let a = e.parentElement, contenido = false;
    while (a && a !== document.body) {
      const o = getComputedStyle(a);
      if (/(auto|scroll|hidden|clip)/.test(o.overflowX) && a.getBoundingClientRect().right <= ancho + 1) { contenido = true; break; }
      a = a.parentElement;
    }
    if (!contenido) fuera.push((e.id ? "#" + e.id : e.tagName.toLowerCase() + (e.className && typeof e.className === "string" ? "." + e.className.trim().split(/\\s+/)[0] : "")) + " " + Math.round(r.right));
  }
  return {scroll: doc.scrollWidth, ancho, fuera: fuera.slice(0, 6)};
}"""

hallazgos = []
errores_js = []  # excepciones de JavaScript sin atrapar en cualquier página

DENSIDAD = """() => {
  const alto = (s) => { const e = [...document.querySelectorAll(s)].find(x => x.getBoundingClientRect().height > 0); return e ? e.getBoundingClientRect().height : null; };
  return {fuente: parseFloat(getComputedStyle(document.querySelector("#omega")).fontSize), barra: alto(".omega-bar"),
          boton: alto("#omega main button"), casilla: alto("#omega main input[type=checkbox],#omega main input[type=radio]"), campo: alto("#omega main select, #omega main input:not([type=checkbox]):not([type=radio])")};
}"""


def densidad(browser, base, fino, ancho):
    """Escritorio (puntero fino) es denso; con puntero grueso los controles miden al menos 44 px."""
    ctx = ui_e2e.ralentizar(browser.new_context(viewport={"width": ancho, "height": 1080}, has_touch=not fino))
    page = ctx.new_page()
    page.on("pageerror", lambda e: errores_js.append(str(e)))
    ui_e2e.login(page, base, "admin", ui_e2e.ADMIN_NUEVA)
    # Casillas y radios viven en Nueva evaluación; campos de texto y selects, en Hallazgos.
    page.goto(base + "/v3#nuevo")
    page.reload()
    page.wait_for_timeout(600)
    casilla = page.evaluate(DENSIDAD)["casilla"]
    page.goto(base + "/v3#hallazgos")
    page.reload()
    page.wait_for_timeout(600)
    m = page.evaluate(DENSIDAD)
    m["casilla"] = casilla
    et = f"@{ancho}" if fino else f"táctil @{ancho}"
    if page.evaluate("matchMedia('(pointer:coarse)').matches") == fino:
        hallazgos.append(f"densidad {et}: emulación de puntero inesperada (fino={fino})")
    elif fino:
        if not 12.5 <= m["fuente"] <= 13.5:
            hallazgos.append(f"densidad {et}: texto base {m['fuente']}px fuera de 12.5-13.5px")
        if m["barra"] is None or m["barra"] > 48:
            hallazgos.append(f"densidad {et}: barra {m['barra']}px > 48px")
        for k in ("boton", "campo"):
            if m[k] is None or not 26 <= m[k] <= 32:
                hallazgos.append(f"densidad {et}: {k} {m[k]}px fuera de 26-32px")
    else:
        if m["fuente"] < 15:
            hallazgos.append(f"densidad {et}: texto base {m['fuente']}px < 15px")
        if m["barra"] is None or m["barra"] < 60:
            hallazgos.append(f"densidad {et}: barra {m['barra']}px < 60px")
        for k in ("boton", "campo"):
            if m[k] is None or m[k] < 44:
                hallazgos.append(f"densidad {et}: {k} {m[k]}px < 44px")
    if m["casilla"] is not None and m["casilla"] > 26:
        hallazgos.append(f"densidad {et}: casilla {m['casilla']}px > 26px")
    ctx.close()


def medir(page, nombre, ancho):
    # Deja que la vista termine de pintar (listas asíncronas, gráficos).
    page.wait_for_timeout(400)
    if SHOTS:
        SHOTS.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(SHOTS / f"{nombre}-{ancho}.png"), full_page=True)
    m = page.evaluate(MEDIR)
    if m["scroll"] > m["ancho"] + TOLERANCIA:
        hallazgos.append(f"{nombre} @{ancho}: scroll horizontal {m['scroll']} > {m['ancho']}; fuera: {m['fuera']}")
    return m


def vistas(page, base, eid, ancho, admin):
    medir(page, "03-inicio", ancho)
    for nombre, ruta in (("04-nuevo", "#nuevo"), ("05-historial", "#historial"), ("06-hallazgos", "#hallazgos"),
                         ("07-evaluacion", "#live/" + eid), ("08-informes", "#live/" + eid + "/informes")):
        page.goto(base + "/v3" + ruta)
        page.reload()
        page.wait_for_load_state("domcontentloaded")
        medir(page, nombre, ancho)
    page.goto(base + "/v3#live/" + eid)
    page.locator("#run-tabs").get_by_role("tab", name="Hallazgos").click()
    medir(page, "07b-evaluacion-hallazgos", ancho)
    page.goto(base + "/v3#ajustes")
    page.reload()
    medir(page, "09-ajustes", ancho)
    for area in ("catalog", "access", "audit", "curls", "profiles"):
        boton = page.locator(f'#settings-sections button[data-area="{area}"]')
        if boton.count() and boton.is_visible():
            boton.click()
            medir(page, f"10-ajustes-{area}", ancho)
    page.goto(base + "/v3/api")
    expect(page.locator(".opblock-tag").first).to_be_visible(timeout=20000)
    page.locator(".opblock-tag").first.click()
    medir(page, "11-swagger", ancho)
    for formato, nombre in (("ejecutivo?format=html", "12-informe-ejecutivo"), ("tecnico?format=v3", "13-informe-tecnico")):
        page.goto(f"{base}/api/evaluations/{eid}/reports/{formato}")
        medir(page, nombre, ancho)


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
                    expect(page.locator("#login")).to_be_visible()
                    medir(page, "01-login", ancho)
                    ui_e2e.login(page, base, "admin", ui_e2e.ADMIN if i == 0 else ui_e2e.ADMIN_NUEVA,
                                 new_password=ui_e2e.ADMIN_NUEVA if i == 0 else None)
                    vistas(page, base, eid, ancho, True)
                    ctx.close()
                for ancho in (1440, 1920, 2560, 3840):
                    densidad(browser, base, True, ancho)
                densidad(browser, base, False, 1440)
                browser.close()
        finally:
            server.terminate()
            server.wait(10)
    assert not errores_js, "Errores de JavaScript: " + "; ".join(errores_js[:5])
    assert not hallazgos, "Desbordes horizontales:\n" + "\n".join(hallazgos)
    print("UI resolución: sin scroll horizontal en", ", ".join(f"{a}x{b}" for a, b in RESOLUCIONES))


if __name__ == "__main__":
    main()
