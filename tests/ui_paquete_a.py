"""E2E de interfaz del paquete A de UX: arranque por rol, textos sin jerga, confirmaciones propias y objetivos táctiles.

Uso: python3 tests/ui_paquete_a.py
Levanta el Core en un puerto local con datos temporales; no usa Kubernetes.
"""
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

import ui_e2e
from ui_e2e import ADMIN, ADMIN_NUEVA, ROOT, free_port, login

LECTOR = ("lector.pagos", "clave-lector-e2e-0001")
AUDITOR = ("aud.ito", "clave-auditor-e2e-001")
ANALISTA = ("ana.lista", ui_e2e.USERS["ana.lista"][1])
# Lo que no puede verse como texto en las pantallas principales: nombres de campos internos y estados del motor.
JERGA = re.compile(r"source_type|secretAliasUsed|\bskipped\b|Secreto git|Heredado|Override|Usabilidad")
ID_EVALUACION = re.compile(r"\bev-[0-9a-f]{20}\b")
MINIMO = 24
SIN_ALERTA = "no incluye este recurso"


def preparar(datadir: Path, secret: Path) -> dict:
    code = f"""
import json, sys
sys.path.insert(0, {str(ROOT)!r})
from omega import alcance, auth, avisos, catalog, data, informes_guardados
data.initialize(); auth.initialize(); informes_guardados.initialize(); avisos.initialize(); alcance.initialize()
for name, role, pw in (("ana.lista", "analista", {ANALISTA[1]!r}), ("aud.ito", "auditor", {AUDITOR[1]!r}),
                       ("lector.pagos", "lector", {LECTOR[1]!r})):
    auth.create_user("e2e", name, name.title(), role, pw)
auth.create_user("e2e", "ssh.local", "Acceso SSH", "admin", {ADMIN!r})
inst = catalog.add("institution", "Banco Ejemplo")
ids = {{}}
for producto, componente, repositorio in (("Home Banking", "API de pagos", "pagos-api"), ("Cobranzas", "Motor de cobros", "motor-cobros")):
    pr = catalog.add("product", producto, inst["id"])
    co = catalog.add("component", componente, pr["id"])
    ids[repositorio] = (catalog.add("repository", repositorio, co["id"])["id"], pr["id"])
alcance.asignar("e2e", "lector.pagos", [ids["pagos-api"][1]])
rep = {{"version": "2.1.0", "runs": [{{"results": [{{"ruleId": "omega.secreto", "level": "error", "message": {{"text": "Clave embebida"}},
  "locations": [{{"physicalLocation": {{"artifactLocation": {{"uri": "app/config.py"}}, "region": {{"startLine": 3}}}}}}]}}]}}]}}
propia = data.create("demo", "alta", repository_id=ids["pagos-api"][0], branch="release/pagos")
data.store_result(propia, "semgrep", json.dumps(rep).encode())
data.set_state(propia, "succeeded", "semgrep: succeeded")
ajena = data.create("demo", "alta", repository_id=ids["motor-cobros"][0], branch="main")
data.store_result(ajena, "semgrep", json.dumps(rep).encode())
data.set_state(ajena, "succeeded", "semgrep: succeeded")
with data.connect() as con:
    con.execute("INSERT OR REPLACE INTO input_sources(input_id, source_type, secret_alias) VALUES('demo','gitlab','git-pagos')")
print(json.dumps({{"propia": propia, "ajena": ajena}}))
"""
    env = dict(os.environ, OMEGA_DATA=str(datadir), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret))
    import json
    return json.loads(subprocess.check_output([sys.executable, "-c", code], env=env, text=True).strip().splitlines()[-1])


def texto_visible(page, selector="main"):
    return page.locator(selector).inner_text()


def sin_jerga(page, contexto):
    texto = texto_visible(page) + "\n" + texto_visible(page, "header")
    assert not JERGA.search(texto), (contexto, JERGA.search(texto).group(0))
    assert not ID_EVALUACION.search(texto), (contexto, ID_EVALUACION.search(texto).group(0))


def objetivos_chicos(page):
    """Enlaces, botones, casillas y selectores visibles de la pantalla que miden menos de 24 px."""
    return page.evaluate("""(minimo) => {
      const chicos = [];
      for (const e of document.querySelectorAll('a, button, summary, select, input:not([type=hidden])')) {
        if (e.closest('[hidden], dialog:not([open])') || e.matches('.skip, .sr-only')) continue;
        const r = e.getBoundingClientRect();
        if (!r.width || !r.height) continue;
        const estilo = getComputedStyle(e);
        if (estilo.visibility === 'hidden' || estilo.display === 'none') continue;
        if (r.height < minimo - 0.5 || r.width < minimo - 0.5) {
          chicos.push((e.tagName + '#' + e.id + '.' + e.className + ' «' + (e.innerText || e.name || '').trim().slice(0, 25) + '» ' + Math.round(r.width) + 'x' + Math.round(r.height)));
        }
      }
      return chicos;
    }""", MINIMO)


def con_aceptacion(page):
    """Cada confirmación llega como el <dialog> propio de OMEGA; un test decide si acepta o cancela."""
    return page.locator("dialog.confirmar")


def ejecutar(base, ids, datadir):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("CHROME_BIN", "/usr/bin/google-chrome"), headless=True,
                                    args=["--no-proxy-server"])
        errores = []

        def pagina(ancho=1440, alto=900):
            page = browser.new_page(viewport={"width": ancho, "height": alto})
            page.on("pageerror", lambda exc: errores.append(str(exc)))
            page.on("dialog", lambda d: errores.append("confirm() nativo: " + d.message) or d.dismiss())
            return page

        # UX-01: el arranque no se corta por recursos que el rol no puede leer. Ningún rol ve el aviso de alcance en Inicio.
        for rol, (usuario, clave) in (("lector", LECTOR), ("analista", ANALISTA), ("auditor", AUDITOR)):
            page = pagina()
            respuestas = []
            page.on("response", lambda r, acc=respuestas: acc.append((r.status, r.url)) if "/api/" in r.url and r.status == 403 else None)
            login(page, base, usuario, clave)
            expect(page.locator("#resumen h1")).to_have_text("Inicio")
            page.wait_for_timeout(800)
            assert SIN_ALERTA not in texto_visible(page, "#error") + texto_visible(page, "main"), rol
            assert page.locator("#error").inner_text().strip() == "", (rol, page.locator("#error").inner_text())
            if rol == "lector":
                # Sin listados por diseño del alcance: lo dice con palabras y no llama a los recursos que no puede leer.
                expect(page.locator("#todo")).to_contain_text("enlace directo")
                assert not [u for _, u in respuestas if "/git-providers" in u or "/api/catalog" in u or "/v3/evaluations" in u], respuestas
                expect(page.locator("#rutas-entorno")).to_be_hidden()
                # Por enlace directo sí abre su evaluación, y no la ajena.
                page.goto(base + "/v3#live/" + ids["propia"])
                expect(page.locator("#live")).to_be_visible()
                expect(page.locator("#error")).not_to_contain_text(SIN_ALERTA)
            else:
                expect(page.locator("#recent")).to_contain_text("pagos-api")
                expect(page.locator("#rutas-entorno")).to_be_hidden()
                expect(page.locator("#view-scope")).to_have_count(1)
            page.close()

        # Entorno: solo para quien administra, agrupado bajo «Entorno».
        page = pagina()
        login(page, base, "admin", ADMIN, new_password=ADMIN_NUEVA)
        expect(page.locator("#rutas-entorno")).to_be_visible()
        expect(page.locator("#rutas-entorno")).to_contain_text("Entorno:")
        expect(page.get_by_role("button", name="Trabajo", exact=True)).to_be_visible()
        expect(page.get_by_role("button", name="Usabilidad")).to_have_count(0)
        # El buscador entra completo a 1440 px.
        assert page.evaluate("(() => { const i = document.getElementById('search-input'); return i.scrollWidth <= i.clientWidth; })()")

        # UX-08: sin jerga ni ids como dato principal, en Inicio, Evaluaciones, la evaluación y el asistente.
        sin_jerga(page, "inicio")
        page.goto(base + "/v3#historial")
        expect(page.locator("#history article").first).to_be_visible()
        sin_jerga(page, "evaluaciones")
        tarjeta = page.locator("#history article").first
        expect(tarjeta).to_contain_text("Origen: GitLab")
        expect(tarjeta).to_contain_text("Con credencial de la bóveda (git-pagos)")
        expect(tarjeta.locator("a").first).to_have_attribute("title", re.compile("ev-"))
        # Los selectores de búsqueda por id siguen sirviendo.
        page.locator("#history-query").fill(ids["propia"])
        expect(page.locator("#history article:visible")).to_have_count(1)
        page.locator("#history-query").fill("")
        page.goto(base + "/v3#live/" + ids["propia"])
        expect(page.locator("#live")).to_be_visible()
        page.wait_for_timeout(800)
        sin_jerga(page, "evaluación")
        page.goto(base + "/v3#nuevo")
        page.get_by_role("radio", name="Archivo ZIP o tar.gz").press("Space")
        import io, zipfile
        datos = io.BytesIO()
        with zipfile.ZipFile(datos, "w") as z:
            z.writestr("app.py", "print(1)")
        page.locator("#file").set_input_files({"name": "demo.zip", "mimeType": "application/zip", "buffer": datos.getvalue()})
        expect(page.locator("#technology-step h2")).to_be_focused()
        page.locator("#use-technologies").click()
        expect(page.locator("#control-step h2")).to_be_focused()
        sin_jerga(page, "asistente paso 2")
        page.locator("#confirm-step").click()
        expect(page.locator("#confirmation h2")).to_be_focused()
        sin_jerga(page, "asistente paso 3")
        expect(page.locator("#ws-source")).to_have_text("ZIP")

        # UX-14: la confirmación es el <dialog> propio; cancelar no ejecuta y aceptar sí.
        page.goto(base + "/v3#ajustes")
        page.locator("#settings-sections").get_by_role("button", name="Pruebas cURL y OPA", exact=True).click()
        page.locator("#curl-hosts-form").locator("xpath=ancestor::details[1]").locator("summary").first.click()
        page.locator("#curl-hosts").fill("servicio.ejemplo.test")
        page.locator("#curl-hosts-form button").click()
        dialogo = con_aceptacion(page)
        expect(dialogo).to_be_visible()
        expect(dialogo).to_contain_text("servicio.ejemplo.test")
        expect(dialogo.get_by_role("button", name="Cancelar")).to_be_focused()
        dialogo.get_by_role("button", name="Cancelar").click()
        expect(dialogo).to_have_count(0)
        assert page.request.get(base + "/api/curls/ajustes").json()["hosts_permitidos"] == []
        page.locator("#curl-hosts-form button").click()
        expect(dialogo).to_be_visible()
        dialogo.get_by_role("button", name="Permitir hosts").click()
        expect(page.locator("#curl-hosts-result")).to_contain_text("Guardado")
        assert page.request.get(base + "/api/curls/ajustes").json()["hosts_permitidos"] == ["servicio.ejemplo.test"]
        page.close()

        # UX-17: objetivos de al menos 24 px en Inicio, Evaluaciones y Hallazgos, en escritorio y en móvil.
        for ancho, alto in ((1440, 900), (390, 844)):
            page = pagina(ancho, alto)
            login(page, base, "admin", ADMIN_NUEVA)
            for ruta in ("#resumen", "#historial", "#hallazgos"):
                page.goto(base + "/v3" + ruta)
                page.reload()
                expect(page.locator("#workspace")).to_be_visible()
                page.wait_for_timeout(1200)
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), ("desborde", ancho, ruta)
                chicos = objetivos_chicos(page)
                assert not chicos, (ancho, ruta, chicos)
            page.close()
        assert not errores, errores
        browser.close()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        secret = tmp / "admin-password"
        secret.write_text(ADMIN)
        ids = preparar(tmp / "datos", secret)
        port = free_port()
        env = dict(os.environ, OMEGA_DATA=str(tmp / "datos"), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret), OMEGA_INTELIGENCIA_FONDO="0",
                   PYTHONPATH=str(ROOT), OMEGA_PORT=str(port))
        server = subprocess.Popen([sys.executable, "-m", "omega.api"], env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        base = f"http://127.0.0.1:{port}"
        try:
            for _ in range(50):
                try:
                    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(base + "/salud", timeout=1)
                    break
                except OSError:
                    time.sleep(0.2)
            ejecutar(base, ids, tmp / "datos")
        finally:
            server.terminate()
            server.wait(10)
    print("UI paquete A: arranque por rol, textos sin jerga, confirmaciones propias y objetivos táctiles verificados")


if __name__ == "__main__":
    main()
