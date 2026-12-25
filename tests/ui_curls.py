"""E2E de interfaz en Chrome para las pruebas curl: pantalla de administración, ejecución, captura SVG e informe.

Uso: python3 tests/ui_curls.py [directorio-de-capturas]
Levanta un Core real en un puerto local con datos temporales y un servicio HTTP de prueba (con respuestas hostiles) en
otro hilo. El Core sale al servicio como destino interno de prueba (OMEGA_DESTINOS_INTERNOS) y, como el gate OPA rechaza
http en loopback, solo ese gate se reemplaza en el proceso del Core; todo lo demás es el camino de producción.
"""
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from playwright.sync_api import expect, sync_playwright

import ui_e2e
from curls_servidor import Manejador, TOKEN
from ui_e2e import ADMIN, ADMIN_NUEVA, ROOT, free_port, login, logout, shot, ralentizar

LECTOR = ("lector.a", "clave-lector-e2e-0001")
# Valores que el servicio de prueba devuelve (/filtra) y que no pueden aparecer en ningún lado de la interfaz.
SECRETOS = (TOKEN, "hunter2-hunter2", "otra-clave-larga", "ak-0123456789", "valor-cookie-xyz", "apikey-ABCDEFGH")
HOSTIL = ('<script>window.__xss=1</script><img src=x onerror="window.__xss=1"></svg><script>window.__xss=1</script>'
          '<a href="javascript:window.__xss=1">x</a><foreignObject><body onload="window.__xss=1"/></foreignObject>'
          '&lt;&amp;&#x3c;&#60; \x01\x1b[31m \u202e fin')
# Tope agregado de capturas por informe dentro del Core de esta prueba (en producción son 4 MB): permite ver el aviso
# «Capturas omitidas» sin generar megabytes de SVG. Una evaluación con pocas capturas entra; la de CAPTURAS, no.
TOPE_SVG = 20_000
CAPTURAS = 8


class ServicioPrueba(Manejador):
    """El servicio de curls_servidor.py más /hostil: cuerpo y cabecera con marcado que no debe ejecutarse nunca."""

    def _atender(self):
        if self.path.split("?")[0] != "/hostil":
            return super()._atender()
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        return self._responder(200, HOSTIL.encode("utf-8"), [("Content-Type", "text/html; charset=utf-8"),
                                                              ("X-Evil", "<script>window.__xss=1</script>")])

    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _atender


def entorno(datadir: Path, secret: Path, **extra) -> dict:
    return dict(os.environ, OMEGA_DATA=str(datadir), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret), PYTHONPATH=str(ROOT),
                OMEGA_DESTINOS_INTERNOS="127.0.0.1", **extra)


def correr_codigo(codigo: str, env: dict) -> dict:
    salida = subprocess.check_output([sys.executable, "-c", codigo], env=env, text=True, cwd=ROOT)
    return json.loads(salida.strip().splitlines()[-1])


CATALOGO = """
import json, sys
from omega import data, auth, avisos, catalog, informes_guardados, alcance
data.initialize(); auth.initialize(); informes_guardados.initialize(); avisos.initialize(); alcance.initialize()
inst = catalog.add("institution", "Institución E2E")
ids = {}
for clave, producto, repo in (("a", "Pagos", "pagos-api"), ("b", "Cobros", "cobros-api")):
    prod = catalog.add("product", producto, inst["id"])
    comp = catalog.add("component", "Servicio " + producto, prod["id"])
    ids["producto_" + clave] = prod["id"]
    ids["repo_" + clave] = catalog.add("repository", repo, comp["id"])["id"]
    if clave == "a":
        ids["repo_c"] = catalog.add("repository", "capturas-api", comp["id"])["id"]
auth.create_user("e2e", %(usuario)r, %(usuario)r.title(), "lector", %(clave)r)
alcance.asignar("e2e", %(usuario)r, [ids["producto_a"]])
print(json.dumps(ids))
"""

# Evaluaciones sembradas por el camino real: pruebas guardadas con el almacén y ejecutadas con evaluacion.ejecutar_evaluacion.
SEMBRAR = """
import json
from omega import data, gate
from omega.curls import almacen, evaluacion
gate.evaluar = lambda entrada: []
ids = json.loads(%(ids)r)
almacen.guardar_hosts_globales(almacen.hosts_globales() + ["127.0.0.1:1"])
for n in range(%(capturas)d):
    almacen.guardar(ids["repo_c"], {"version": 1, "nombre": "Captura %%d" %% (n + 1), "hosts_permitidos": [%(host)r],
                                    "severidad": "info", "pasos": [{"id": "uno", "curl": "curl -sS http://%(host)s/json",
                                    "criterio": {"tipo": "estado", "igual": 200}}]}, "e2e")
almacen.guardar(ids["repo_b"], {"version": 1, "nombre": "Sin red", "hosts_permitidos": ["127.0.0.1:1"], "severidad": "media",
                                "pasos": [{"id": "uno", "curl": "curl -sS http://127.0.0.1:1/x",
                                           "criterio": {"tipo": "estado", "igual": 200}}]}, "e2e")
evaluaciones = {}
for clave, nombre in (("a", "pagos-api"), ("b", "cobros-api"), ("c", "capturas-api")):
    repo = ids["repo_" + clave]
    eid = data.create("demo", "normal", repository_id=repo, source_name=nombre, branch="main", checks=["sast"])
    data.set_state(eid, "running")
    evaluaciones[clave] = {"id": eid, "resumen": evaluacion.ejecutar_evaluacion(eid)}
    data.set_state(eid, "succeeded", "sast: succeeded")
print(json.dumps(evaluaciones))
"""

ARRANQUE_CORE = """
import sys
sys.path.insert(0, %(raiz)r)
from omega import gate
gate.evaluar = lambda entrada: []
from omega.curls import evaluacion
evaluacion.MAX_SVG_INFORME = %(tope)d
from omega import api
api.main()
"""


def main():
    servicio = ThreadingHTTPServer(("127.0.0.1", 0), ServicioPrueba)
    servicio.daemon_threads = True
    servicio.estado = {}
    threading.Thread(target=servicio.serve_forever, daemon=True).start()
    host = "127.0.0.1:%d" % servicio.server_address[1]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        secret = tmp / "admin-password"
        secret.write_text(ADMIN)
        env = entorno(tmp / "datos", secret)
        ids = correr_codigo(CATALOGO % {"usuario": LECTOR[0], "clave": LECTOR[1]}, env)
        port = free_port()
        core = subprocess.Popen([sys.executable, "-c", ARRANQUE_CORE % {"raiz": str(ROOT), "tope": TOPE_SVG}],
                                env=dict(env, OMEGA_INTELIGENCIA_FONDO="0", OMEGA_PORT=str(port)), cwd=ROOT,
                                stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        base = f"http://127.0.0.1:{port}"
        try:
            for _ in range(50):
                try:
                    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(base + "/salud", timeout=1)
                    break
                except OSError:
                    time.sleep(0.2)
            run(base, host, ids, env)
        finally:
            core.terminate()
            core.wait(10)
            servicio.shutdown()
    print("UI curls: administración, ejecución, captura SVG hostil, informe HTML y alcance del lector verificados")


def instrumentar(page, errores, violaciones):
    """Registra errores de consola, excepciones de la página y violaciones de CSP (evento y mensaje del navegador)."""
    page.on("pageerror", lambda e: errores.append("pageerror: " + str(e)))
    page.on("console", lambda m: errores.append(m.text) if m.type == "error" and not m.text.startswith("Failed to load resource") else None)
    page.on("console", lambda m: violaciones.append(m.text) if "Content Security Policy" in m.text else None)


INICIO_CSP = """
window.__csp = [];
document.addEventListener('securitypolicyviolation', e => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));
"""


def violaciones_csp(page, violaciones):
    return violaciones + page.evaluate("window.__csp || []")


def esperar_curls_listo(page):
    """renderCurls termina al pintar el catálogo de plantillas; antes de eso pisa #curl-hosts con lo que trae la API.
    Sin esta espera, el valor escrito por la prueba se perdía a veces en el Chrome lento de CI."""
    expect(page.locator("#curl-pl-node option").first).to_be_attached()
    page.wait_for_load_state("networkidle")


def agregar_condicion(page, bloque, tipo, campo="", valor=""):
    bloque.get_by_role("button", name="Agregar condición").click()
    fila = bloque.locator("[data-curl-fila]").last
    fila.get_by_label("Tipo de condición").select_option(tipo)
    if campo:
        fila.get_by_label("Nombre o ruta").fill(campo)
    if valor:
        fila.get_by_label("Valor", exact=True).fill(valor)


def crear_prueba(page, nombre, repo, curl, condiciones, severidad="media", bloqueante=False, error_cuenta=False):
    """Carga una prueba desde el formulario. condiciones: [(tipo, nombre o ruta, valor)]."""
    page.locator("#curl-new").click()
    expect(page.locator("#curl-form")).to_be_visible()
    page.locator("#curl-name").fill(nombre)
    page.locator("#curl-repo").select_option(repo)
    page.locator("#curl-text").fill(curl)
    page.locator("#curl-severity").select_option(severidad)
    if bloqueante:
        page.locator("#curl-bloqueante").check()
    if error_cuenta:
        page.locator("#curl-error-cuenta").check()
    # La prueba nueva trae una condición («el estado es 200») para no quedar sin verificación: se quita y se arman las pedidas.
    while page.locator("#curl-conditions [data-curl-fila]").count():
        page.locator("#curl-conditions [data-curl-fila]").first.get_by_role("button", name="Quitar condición").click()
    for tipo, campo, valor in condiciones:
        agregar_condicion(page, page.locator("[data-curl-paso]").first, tipo, campo, valor)
    page.locator("#curl-form").get_by_role("button", name="Guardar prueba").click()
    expect(page.locator("#curl-form")).to_be_hidden()
    expect(page.locator("#curl-run-result")).to_contain_text("Prueba «" + nombre + "» guardada.")


def formulario_a_la_vista(page, nombre):
    """El formulario de edición aparece dentro de la pantalla, con foco en el nombre y la prueba precargada."""
    expect(page.locator("#curl-form")).to_be_visible()
    expect(page.locator("#curl-name")).to_have_value(nombre)
    expect(page.locator("#curl-name")).to_be_focused()
    expect(page.locator("#curl-text")).not_to_have_value("")
    # El scroll es suave en algunos navegadores: se espera a que el título quede dentro del alto de la ventana.
    expect(page.locator("#curl-form-title")).to_be_in_viewport()


def hojas(criterio):
    """Cantidad de condiciones (hojas) de un criterio, como las cuenta el formulario."""
    if not criterio:
        return 0
    if criterio["tipo"] in ("todas", "alguna", "ninguna"):
        return sum(hojas(x) for x in criterio["de"])
    return 1


def url_de_curl(curl, host=None):
    """La URL completa que trae el curl de una plantilla (el primer argumento http/https), con el host real si se cargó con uno."""
    url = next(x for x in shlex.split(curl) if x.startswith(("http://", "https://")))
    return url.replace("SONAR_HOST", host) if host else url


def verificar_editor_plantilla(page, t, host=None):
    """El formulario de Editar de una de las 18 pruebas: URL completa en un campo, panel de variables visible, un click en una
    variable la inserta donde está el cursor y la vista previa muestra la URL resuelta con el secreto enmascarado."""
    pasos = t["prueba"]["pasos"]
    expect(page.locator("#curl-variables")).to_be_visible()
    expect(page.locator("#curl-form-sistema button").first).to_be_visible()
    filas = page.evaluate("""() => [...document.querySelectorAll('#curl-form-sistema [data-curl-sistema] tr')].filter(tr => tr.querySelector('button'))
        .map(tr => [tr.querySelector('button').textContent, tr.querySelector('td:last-child').textContent])""")
    valores = {n: v for n, v in filas if v not in ("Se completa al evaluar", "") and not v.startswith("Varía")}
    assert {n for n, _ in filas} >= {"repo", "url", "ruta", "rama", "commit", "lenguaje", "lenguaje_sonar", "institucion", "producto",
                                     "componente", "evaluacion", "fecha"}, filas
    expect(page.locator("#curl-form-sistema")).to_contain_text("Se completa al evaluar")

    def resuelta(texto):
        return re.sub(r"\$\{([a-z][a-z0-9_]*)\}", lambda m: valores.get(m.group(1), m.group(0)), texto)

    for i, paso in enumerate(pasos):
        esperada = url_de_curl(paso["curl"], host)
        bloque = page.locator("[data-curl-paso]").nth(i)
        expect(bloque.locator("[data-curl-url]")).to_have_value(esperada)
        expect(bloque.locator("[data-curl-vista]")).to_be_visible()
        expect(bloque.locator("[data-curl-vista]")).to_contain_text(resuelta(esperada))
        if "SECRETO:" in paso["curl"]:
            expect(bloque.locator("[data-curl-vista]")).to_contain_text("Authorization: Bearer ••••")
            expect(bloque.locator("[data-curl-vista]")).not_to_contain_text("SECRETO")
    expect(page.locator("#curl-url")).to_have_value(url_de_curl(pasos[0]["curl"], host))
    expect(page.locator("#curl-headers")).to_have_value(re.compile(r"Authorization: Bearer \$\{SECRETO:sonar-token\}"))
    # Un click en una variable la inserta en el campo enfocado, en la posición del cursor, y todo se sincroniza.
    esperada = url_de_curl(pasos[0]["curl"], host)
    page.locator("#curl-url").click()
    page.keyboard.press("End")
    page.locator("#curl-form-sistema").get_by_role("button", name="repo", exact=True).click()
    expect(page.locator("#curl-url")).to_have_value(esperada + "${repo}")
    expect(page.locator("#curl-text")).to_have_value(re.compile(re.escape(esperada + "${repo}")))
    expect(page.locator("#curl-preview")).to_contain_text(resuelta(esperada + "${repo}"))
    page.locator("#curl-headers").click()
    page.keyboard.press("Control+Home")
    page.locator("#curl-form-sistema").get_by_role("button", name="rama", exact=True).click()
    expect(page.locator("#curl-headers")).to_have_value(re.compile(r"^\$\{rama\}Authorization"))
    expect(page.locator("#curl-text")).to_have_value(re.compile(r"-H '\$\{rama\}Authorization"))
    # El alias de un secreto de la bóveda también se inserta (solo el alias).
    page.locator("#curl-cuerpo").click()
    if page.locator("#curl-secretos button").count():
        page.locator("#curl-secretos button").first.click()
        expect(page.locator("#curl-cuerpo")).to_have_value(re.compile(r"^\$\{SECRETO:"))


def verificar_editor_peticion(page, base):
    """Sincronización de los campos con el comando curl en los dos sentidos, curl que no se puede separar, variable
    desconocida, y sin scroll horizontal en un celular."""
    page.locator("#curl-new").click()
    expect(page.locator("#curl-form")).to_be_visible()
    curl = ("curl -sS -L -X POST 'https://a.test:8443/p/q?x=${repo}&y=2' -H \"Accept: application/json\" -H 'X-Dos: dos' "
            "--data-raw '{\"k\":\"v it'\"'\"'s\"}' -m 5")
    page.locator("#curl-text").fill(curl)
    expect(page.locator("#curl-metodo")).to_have_value("POST")
    expect(page.locator("#curl-url")).to_have_value("https://a.test:8443/p/q?x=${repo}&y=2")
    expect(page.locator("#curl-headers")).to_have_value("Accept: application/json\nX-Dos: dos")
    expect(page.locator("#curl-cuerpo")).to_have_value('{"k":"v it\'s"}')
    expect(page.locator("#curl-timeout")).to_have_value("5")
    expect(page.locator("#curl-preview")).to_contain_text("POST https://a.test:8443/p/q?x=")
    page.locator("#curl-url").fill("https://b.test/otra?z=1")
    expect(page.locator("#curl-text")).to_have_value(re.compile(r"^curl -sS -L -X POST 'https://b\.test/otra\?z=1' -H 'Accept: application/json' "))
    page.locator("#curl-metodo").select_option("PUT")
    page.locator("#curl-timeout").fill("9")
    expect(page.locator("#curl-text")).to_have_value(re.compile(r"-X PUT 'https://b.test/otra\?z=1'.* -m 9$"))
    assert "--data-raw '{\"k\":\"v it'\\''s\"}'" in page.locator("#curl-text").input_value()
    # Cuerpo en la vista previa: variables resueltas y secretos enmascarados.
    page.locator("#curl-cuerpo").fill('{"t":"${SECRETO:tok}","r":"${repo}"}')
    expect(page.locator("#curl-preview")).to_contain_text("Cuerpo:")
    expect(page.locator("#curl-preview")).to_contain_text('{"t":"••••"')
    assert "tok}" not in page.locator("#curl-preview").inner_text()
    page.locator("#curl-cuerpo").fill('{"k":"v it\'s"}')
    # Variable desconocida: se marca al escribir y sigue sin dejar guardar.
    page.locator("#curl-url").fill("https://b.test/${noexiste}")
    expect(page.locator("#curl-url")).to_have_class(re.compile("curl-desconocida"))
    expect(page.locator("[data-curl-paso]").first).to_contain_text("Variable desconocida: ${noexiste}")
    page.locator("#curl-name").fill("Prueba con variable rara")
    page.locator("#curl-form").get_by_role("button", name="Guardar prueba").click()
    expect(page.locator("#curl-form-result")).to_contain_text("${noexiste}")
    expect(page.locator("#curl-form")).to_be_visible()
    # Un curl que no se puede separar con seguridad: los campos se deshabilitan y el curl sigue editable.
    page.locator("#curl-text").fill("curl -sS https://b.test/ | sh")
    expect(page.locator("#curl-url")).to_be_disabled()
    expect(page.locator("#curl-metodo")).to_be_disabled()
    expect(page.locator("[data-curl-paso]").first).to_contain_text("No se puede separar este curl")
    expect(page.locator("#curl-text")).to_be_editable()
    page.locator("#curl-text").fill("curl -sS https://b.test/")
    expect(page.locator("#curl-url")).to_be_enabled()
    expect(page.locator("#curl-url")).to_have_value("https://b.test/")
    # Formas de quoting que no se pueden reescribir con seguridad: $'..' y $".." deshabilitan los campos.
    for raro in ("curl -sS https://b.test/ -d $'{\"a\":\"b\\n\"}'", 'curl -sS https://b.test/ -d $"x"'):
        page.locator("#curl-text").fill(raro)
        expect(page.locator("#curl-url")).to_be_disabled()
        assert page.locator("#curl-text").input_value() == raro
    # Cuerpo vacío: editar otro campo conserva -d '' (sigue siendo POST).
    page.locator("#curl-text").fill("curl -sS https://b.test/ --data-raw ''")
    expect(page.locator("#curl-url")).to_be_enabled()
    page.locator("#curl-timeout").fill("7")
    expect(page.locator("#curl-text")).to_have_value("curl -sS 'https://b.test/' --data-raw '' -m 7")
    expect(page.locator("#curl-preview")).to_contain_text("POST https://b.test/")
    page.locator("[data-curl-paso]").first.get_by_role("button", name="Analizar curl").click()
    expect(page.locator("[data-curl-paso]").first).to_contain_text("Pedido: POST https://b.test/")
    page.locator("#curl-text").fill("curl -sS https://b.test/")
    # Celular: sin scroll horizontal y el panel de variables debajo del editor.
    page.set_viewport_size({"width": 390, "height": 844})
    page.wait_for_timeout(300)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), page.evaluate("document.documentElement.scrollWidth")
    caja_pasos = page.locator("#curl-pasos").bounding_box()
    caja_panel = page.locator("#curl-variables").bounding_box()
    assert caja_panel["y"] >= caja_pasos["y"] + caja_pasos["height"] - 1, (caja_pasos, caja_panel)
    page.set_viewport_size({"width": 1400, "height": 950})
    page.wait_for_timeout(300)
    caja_pasos = page.locator("#curl-pasos").bounding_box()
    caja_panel = page.locator("#curl-variables").bounding_box()
    assert caja_panel["x"] >= caja_pasos["x"] + caja_pasos["width"] - 1, (caja_pasos, caja_panel)
    page.locator("#curl-cancel").click()


def editar_de_plantilla(page, t, nueva, marcador=None, host=None):
    """«Editar» del catálogo abre el formulario nuevo a la vista, con foco, los datos de la prueba y su verificación."""
    botones = page.locator("#curl-list").get_by_role("button", name="Editar " + t["nombre"], exact=True)
    (botones.last if nueva else botones.first).click()
    formulario_a_la_vista(page, t["nombre"])
    expect(page.locator("#curl-form-title")).to_contain_text("Editar prueba")
    if nueva:
        expect(page.locator("#curl-form-title")).to_contain_text("nueva en")
    else:
        expect(page.locator("#curl-form-title")).not_to_contain_text("nueva en")
    p = t["prueba"]
    expect(page.locator("#curl-desc")).to_have_value(p["descripcion"])
    expect(page.locator("#curl-severity")).to_have_value(p["severidad"])
    if p.get("bloqueante"):
        expect(page.locator("#curl-bloqueante")).to_be_checked()
    else:
        expect(page.locator("#curl-bloqueante")).not_to_be_checked()
    if p.get("error_cuenta_incumplimiento"):
        expect(page.locator("#curl-error-cuenta")).to_be_checked()
    else:
        expect(page.locator("#curl-error-cuenta")).not_to_be_checked()
    expect(page.locator("[data-curl-paso]")).to_have_count(len(p["pasos"]))
    esperadas = sum(hojas(x["criterio"]) for x in p["pasos"])
    assert esperadas > 0, t["nombre"]
    expect(page.locator("#curl-form [data-curl-fila]")).to_have_count(esperadas)
    expect(page.locator("#curl-form [data-curl-fila]").first).to_be_visible()
    if marcador:
        expect(page.locator("#curl-text")).to_have_value(re.compile(marcador))
        expect(page.locator("#curl-form-result")).to_contain_text(marcador)
    verificar_editor_plantilla(page, t, host)


def fila_de(page, nombre):
    return page.locator("#curl-list tr").filter(has=page.get_by_role("cell", name=nombre, exact=True))


def ejecutar_desde_pantalla(page, nombre):
    fila_de(page, nombre).get_by_role("button", name="Ejecutar").click()
    expect(page.locator("#curl-run-result")).to_contain_text("«" + nombre + "»: resultado")
    return page.locator("#curl-run-result").inner_text()


def sin_sensibles(texto):
    for secreto in SECRETOS:
        assert secreto not in texto, "Se ve un valor sensible en la interfaz: " + secreto


def verificar_svg(svg, texto_hostil=False):
    """El SVG renderizado no tiene etiquetas activas ni atributos de eventos o enlaces, y se ve (tamaño mayor que cero)."""
    info = svg.evaluate("""s => ({
        peligrosos: s.querySelectorAll('script,foreignObject,iframe,object,embed,style,image,a,use,animate,set').length,
        atributos: [s, ...s.querySelectorAll('*')].flatMap(n => [...n.attributes].map(a => a.name))
                   .filter(a => /^on/i.test(a) || a === 'href' || a === 'xlink:href' || a === 'style'),
        espacio: s.namespaceURI, texto: s.textContent, ancho: s.getBoundingClientRect().width,
        alto: s.getBoundingClientRect().height})""")
    assert info["peligrosos"] == 0 and not info["atributos"], info
    assert info["espacio"] == "http://www.w3.org/2000/svg" and info["ancho"] > 0 and info["alto"] > 0, info
    if texto_hostil:
        # El marcado hostil se ve como texto: no se interpretó ni se perdió el pedido y la respuesta.
        assert "window.__xss=1" in info["texto"] and "http://127.0.0.1" in info["texto"] and "Content-Type" in info["texto"], info["texto"][:400]
    sin_sensibles(info["texto"])
    return info


def run(base, host, ids, env):
    errores, violaciones, dialogos = [], [], []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("CHROME_BIN", "/usr/bin/google-chrome"), headless=True,
                                    args=["--no-proxy-server"])
        contexto = ralentizar(browser.new_context(viewport={"width": 1400, "height": 950}))
        contexto.add_init_script(INICIO_CSP)
        page = contexto.new_page()
        instrumentar(page, errores, violaciones)
        # Esperas con margen: el Chrome de CI es lento y #curl-hosts-result o la navegación a veces tardan.
        expect.set_options(timeout=30_000)
        page.set_default_timeout(30_000)
        page.set_default_navigation_timeout(60_000)

        # La confirmación es el <dialog> propio de OMEGA: se anota su texto y se acepta.
        def dialogo(d):
            dialogos.append(d.locator("p").inner_text())
            d.locator("button.primary, button.danger").click()
        page.add_locator_handler(page.locator("dialog.confirmar"), dialogo)
        login(page, base, "admin", ADMIN, new_password=ADMIN_NUEVA)
        page.goto(base + "/v3#ajustes")
        page.locator("#settings-sections").get_by_role("button", name="Catálogo de repositorios", exact=True).click()
        path = ""
        for kind, name in (("institution", "Institución alta UI"), ("product", "Producto alta UI"),
                           ("component", "Componente alta UI"), ("repository", "Repositorio alta UI")):
            page.locator("#catalog-kind").select_option(kind)
            if kind != "institution":
                page.locator("#catalog-parent").select_option(label=path)
            page.locator("#catalog-name").fill(name)
            page.locator("#catalog-save").click()
            path = name if kind == "institution" else path + " / " + name
            expect(page.locator("#catalog-list")).to_contain_text(path)
        page.locator("#settings-sections").get_by_role("button", name="Pruebas cURL y OPA", exact=True).click()
        expect(page.locator("#curl-pl-node")).to_contain_text("Repositorio alta UI")
        # Sin pruebas cargadas, la lista muestra igual las 18 de SonarQube como «sin cargar».
        expect(page.locator("#curl-list h3").first).to_have_text("SonarQube (18)")
        expect(page.locator("#curl-list").get_by_role("button", name=re.compile("^Editar SonarQube"))).to_have_count(18)

        # Hosts globales: la pantalla pide confirmar los nuevos y la API no acepta agregarlos sin confirmación.
        sin_confirmar = page.request.post(base + "/api/curls/ajustes", headers={"X-OMEGA-CSRF": "1"},
                                          data={"hosts_permitidos": [host]})
        assert sin_confirmar.status == 400, sin_confirmar.status
        page.locator("#curl-hosts-form").locator("xpath=ancestor::details[1]").locator("summary").first.click()
        esperar_curls_listo(page)
        page.locator("#curl-hosts").fill(host)
        expect(page.locator("#curl-hosts")).to_have_value(host)
        page.locator("#curl-hosts-form button").click()
        expect(page.locator("#curl-hosts-result")).to_have_text("Guardado. Hosts permitidos: 1")
        assert host in dialogos[-1] and "todas las pruebas curl" in dialogos[-1], dialogos
        assert json.loads(page.request.get(base + "/api/curls/ajustes").body())["hosts_permitidos"] == [host]

        # Ya no hay variables manuales por nodo: ni sección en la pantalla ni rutas en la API.
        expect(page.locator("#curl-vars-catalogo")).to_have_count(0)
        expect(page.locator("#curl-var-node")).to_have_count(0)
        for metodo in ("get", "post"):
            r = getattr(page.request, metodo)(base + "/api/objetos/%s/curls-variables" % ids["producto_a"],
                                              **({"headers": {"X-OMEGA-CSRF": "1"}, "data": {}} if metodo == "post" else {}))
            assert r.status == 404, (metodo, r.status)
        vista = json.loads(page.request.get(base + "/api/objetos/" + ids["producto_a"] + "/curls-sistema").body())
        assert {f["nombre"] for f in vista["sistema"]} >= {"repo", "componente", "producto", "institucion", "url", "ruta", "rama",
                                                           "commit", "lenguaje", "lenguaje_sonar", "evaluacion", "fecha"}, vista
        assert all(f["valor"] is None for f in vista["sistema"] if f["estado"] == "secreto"), vista

        def valor_de(tabla, variable):
            return tabla.locator("tr", has=page.get_by_text(variable, exact=True)).locator("td").last

        # El editor de la prueba muestra las mismas variables, según el nodo elegido en «Se aplica a».
        page.locator("#curl-new").click()
        editor = page.locator("#curl-form-sistema")
        expect(editor).to_contain_text("Valor de ejemplo")
        page.locator("#curl-repo").select_option(label=page.locator("#curl-repo option", has_text="Producto alta UI").first.inner_text())
        expect(valor_de(editor, "institucion")).to_have_text("Institución alta UI")
        expect(valor_de(editor, "producto")).to_have_text("Producto alta UI")
        expect(valor_de(editor, "repo")).to_have_text("Repositorio alta UI")
        page.locator("#curl-repo").select_option(label=page.locator("#curl-repo option", has_text="Repositorio alta UI").first.inner_text())
        expect(valor_de(editor, "componente")).to_have_text("Componente alta UI")
        expect(editor.locator("input")).to_have_count(0)
        if len(sys.argv) > 1:
            page.locator("#curl-form").screenshot(path=str(Path(sys.argv[1]) / "variables-editor-prueba.png"))
        page.locator("#curl-cancel").click()
        expect(page.locator("#curl-form")).to_be_hidden()

        # Un curl con opciones o sintaxis prohibidas se rechaza al analizarlo y dice por qué.
        page.locator("#curl-new").click()
        page.locator("#curl-text").fill(f"curl http://{host}/json?branch=${{rama}}")
        analisis = page.locator("#curl-analysis")
        for curl, motivo in ((f"curl -o /tmp/x http://{host}/json", "La opción --output no se admite"),
                             (f"curl http://{host}/$(id)", "$(...)` no se admite"),
                             (f"curl http://{host}/`id`", "``...`` no se admite")):
            page.locator("#curl-text").fill(curl)
            page.locator("#curl-analyze").click()
            expect(analisis).to_contain_text("No se puede usar este curl: ")
            expect(analisis).to_contain_text(motivo)
        # Un curl válido: se muestra cómo lo interpretó OMEGA y la credencial queda tapada como marcador ${SECRETO:...}.
        page.locator("#curl-text").fill(f"curl -sS -X GET -H 'Authorization: Bearer {TOKEN}' http://{host}/perfil")
        page.locator("#curl-analyze").click()
        expect(analisis).to_contain_text(f"Pedido: GET http://{host}/perfil")
        expect(analisis).to_contain_text("Se reemplazaron las credenciales por marcas ${SECRETO:")
        expect(analisis).to_contain_text("cabecera Authorization")
        texto = page.locator("#curl-text").input_value()
        assert "${SECRETO:" in texto and TOKEN not in texto and TOKEN not in analisis.inner_text(), texto
        shot(page, "curls-01-analisis")
        # G7: una variable que no existe se rechaza al guardar, sin llegar al servidor ni viajar como texto literal.
        page.locator("#curl-name").fill("Variable desconocida")
        page.locator("#curl-repo").select_option(ids["repo_a"])
        page.locator("#curl-text").fill(f"curl http://{host}/${{ip}}")
        page.locator("#curl-form").get_by_role("button", name="Guardar prueba").click()
        expect(page.locator("#curl-form-result")).to_contain_text("La variable ${ip} no existe")
        expect(page.locator("#curl-form")).to_be_visible()
        page.locator("#curl-cancel").click()

        # Primera prueba de la instalación: avisa que hace falta abrir la red. Sin el secreto cargado, ejecutarla da error.
        crear_prueba(page, "Perfil con token", ids["repo_b"], f"curl -sS -H 'Authorization: Bearer {TOKEN}' http://{host}/perfil",
                     [("estado_igual", "", "200")])
        expect(page.locator("#curl-run-result")).to_contain_text("Primera prueba curl guardada")
        expect(page.locator("#curl-run-result")).to_contain_text("habilitar la red")
        expect(page.locator("#curl-list")).to_contain_text("Perfil con token")
        fila_de(page, "Perfil con token").get_by_role("button", name="Ejecutar").click()
        expect(page.locator("#curl-run-result")).to_contain_text("resultado 0 (mal)")
        expect(page.locator("#curl-run-result")).to_contain_text("no ejecutada")
        sin_sensibles(page.locator("#curl-list").inner_text() + page.locator("#curl-run").inner_text())
        # Las siguientes ya no repiten el aviso.
        crear_prueba(page, "Cumple", ids["repo_a"], f"curl -sS http://{host}/json",
                     [("estado_igual", "", "200"), ("cabecera_presente", "X-Powered-By", ""), ("json_igual", "$.data.n", "5")],
                     severidad="alta")
        expect(page.locator("#curl-run-result")).not_to_contain_text("Primera prueba")
        crear_prueba(page, "No cumple", ids["repo_a"], f"curl -sS http://{host}/json",
                     [("estado_igual", "", "500")], severidad="critica", bloqueante=True)
        expect(fila_de(page, "No cumple")).to_contain_text("Crítica · bloqueante")
        crear_prueba(page, "Filtra", ids["repo_a"], f"curl -sS http://{host}/filtra",
                     [("json_igual", "$.password", "nada"), ("cabecera_contiene", "X-Api-Key", "no-esta")])
        crear_prueba(page, "Hostil", ids["repo_a"], f"curl -sS -X POST -d x=1 http://{host}/hostil",
                     [("estado_igual", "", "200"), ("cuerpo_contiene", "", "NO-ESTA")], severidad="baja")

        # Ejecutar desde la pantalla: cumple (1), no cumple (0) con esperado y obtenido, y lo sensible tapado.
        assert "resultado 1 (bien)" in ejecutar_desde_pantalla(page, "Cumple")
        expect(fila_de(page, "Cumple")).to_contain_text("1 (bien)")
        assert "resultado 0 (mal)" in ejecutar_desde_pantalla(page, "No cumple")
        expect(page.locator("#curl-run")).to_contain_text("esperado:")
        expect(page.locator("#curl-run")).to_contain_text("obtenido:")
        expect(page.locator("#curl-run")).to_contain_text("No cumple · ")
        assert "resultado 0 (mal)" in ejecutar_desde_pantalla(page, "Filtra")
        expect(page.locator("#curl-run")).to_contain_text("obtenido:")
        sin_sensibles(page.locator("#curl-run").inner_text() + page.locator("#curl-list").inner_text())
        assert "resultado 0 (mal)" in ejecutar_desde_pantalla(page, "Hostil")
        expect(page.locator("#curl-run")).to_contain_text("obtenido:")
        assert page.evaluate("window.__xss") is None and not page.locator("#curl-run script, #curl-run img").count()
        shot(page, "curls-02-ejecucion")
        assert not violaciones_csp(page, violaciones), violaciones_csp(page, violaciones)

        # Evaluaciones sembradas por el camino real (el Core ejecuta las pruebas contra el servicio de prueba).
        evaluaciones = correr_codigo(SEMBRAR % {"ids": json.dumps(ids), "host": host, "capturas": CAPTURAS}, env)
        ev = {k: v["id"] for k, v in evaluaciones.items()}
        assert evaluaciones["a"]["resumen"] == {"pruebas": 4, "cumplen": 1, "no_cumplen": 3, "errores": 0}, evaluaciones["a"]
        assert evaluaciones["b"]["resumen"]["errores"] == 2, evaluaciones["b"]
        assert evaluaciones["c"]["resumen"]["cumplen"] == CAPTURAS, evaluaciones["c"]

        # Pestaña Ejecución: la captura se arma nodo por nodo y se muestra sin ejecutar nada del cuerpo hostil.
        page.goto(base + "/v3#live/" + ev["a"])
        page.locator("#run-tabs").get_by_role("tab", name="Ejecución").click()
        curls = page.locator("#run-curls")
        expect(curls).to_contain_text("Pruebas HTTP ad-hoc")
        for nombre, veredicto in (("Cumple", "Cumple"), ("No cumple", "No cumple"), ("Hostil", "No cumple")):
            expect(curls.locator("details.curl-resultado", has_text=nombre).first.locator("summary .run-badge")).to_have_text(veredicto)
        expect(curls.locator("details.curl-resultado").filter(has=page.locator("summary strong", has_text=re.compile("^No cumple$"))).locator("summary")).to_contain_text("Severidad crítica · BLOQUEANTE")
        tarjeta = curls.locator("details.curl-resultado").filter(has=page.locator("summary strong", has_text=re.compile("^Hostil$")))
        expect(tarjeta).to_contain_text("Esperado")
        tarjeta.get_by_role("button", name="Ver captura de la evidencia").click()
        svg = tarjeta.locator(".curl-captura svg")
        expect(svg).to_be_visible()
        verificar_svg(svg, texto_hostil=True)
        shot(page, "curls-03-captura-ejecucion")
        cumple = curls.locator("details.curl-resultado").filter(has=page.locator("summary strong", has_text=re.compile("^Cumple$")))
        cumple.locator("summary").click()
        cumple.get_by_role("button", name="Ver captura de la evidencia").click()
        verificar_svg(cumple.locator(".curl-captura svg"))
        sin_sensibles(curls.inner_text())
        assert page.evaluate("window.__xss") is None
        assert not violaciones_csp(page, violaciones), violaciones_csp(page, violaciones)

        # Informe HTML completo: tabla, criterio, veredicto y la captura como SVG en línea.
        informe = base + "/api/evaluations/" + ev["a"] + "/reports/tecnico?format=v3"
        page.goto(informe)
        seccion = page.locator("body")
        expect(seccion).to_contain_text("Pruebas HTTP ad-hoc")
        tabla = page.locator("table", has=page.locator("th", has_text="Veredicto")).filter(has_text="Hostil")
        expect(tabla.locator("tr", has_text="Cumple").first).to_contain_text("Todas las aserciones se cumplen")
        expect(tabla.locator("tr", has_text="No cumple").first).to_contain_text("esperado:")
        expect(tabla.locator("xpath=.//tr[(th|td)[1][normalize-space()='No cumple']]")).to_contain_text("Crítica · BLOQUEANTE")
        expect(tabla.locator("tr", has_text="Hostil")).to_contain_text("Baja")
        expect(tabla.locator("tr", has_text="Hostil")).to_contain_text("NO-ESTA")
        expect(page.locator("body")).not_to_contain_text("Capturas omitidas")
        page.locator("details.anexo-informe, details.tarjeta").filter(has=page.locator(":scope > summary", has_text=re.compile("^Pruebas HTTP ad-hoc$"))).first.evaluate("d => { d.open = true; }")
        resumen_captura = page.locator("summary", has_text="Captura de «Hostil»")
        resumen_captura.click()
        detalle = resumen_captura.locator("xpath=..")
        informe_svg = detalle.locator("svg")
        expect(informe_svg).to_be_visible()
        verificar_svg(informe_svg, texto_hostil=True)
        assert page.locator("details.tarjeta svg script, details.tarjeta svg foreignObject").count() == 0
        assert page.evaluate("window.__xss") is None
        html, texto = page.content(), page.inner_text("body")
        sin_sensibles(html + texto)
        assert "<script>window.__xss" not in html
        shot(page, "curls-04-informe")
        assert not violaciones_csp(page, violaciones), violaciones_csp(page, violaciones)

        # La ruta de la captura: SVG válido, con las cabeceras de seguridad, y es el mismo que ve el informe.
        prueba_hostil = [r for r in json.loads(page.request.get(base + "/api/evaluations/" + ev["a"] + "/curls").body())["resultados"]
                         if r["nombre"] == "Hostil"][0]["prueba_id"]
        ruta = page.request.get(base + "/api/evaluations/%s/curls/%s/captura.svg" % (ev["a"], prueba_hostil))
        assert ruta.status == 200, ruta.status
        cab = ruta.headers
        assert cab["content-type"].startswith("image/svg+xml") and cab["x-content-type-options"] == "nosniff", cab
        assert "sandbox" in cab["content-security-policy"] and "attachment" in cab["content-disposition"], cab
        assert ET.fromstring(ruta.body()).tag == "{http://www.w3.org/2000/svg}svg"
        assert page.evaluate("t => !new DOMParser().parseFromString(t, 'image/svg+xml').querySelector('parsererror')", ruta.text())
        sin_sensibles(ruta.text())
        raiz = ET.fromstring(ruta.body())
        assert {e.tag.rpartition("}")[2] for e in raiz.iter()} <= {"svg", "title", "rect", "line", "text"}
        assert not [a for e in raiz.iter() for a in e.attrib if a.lower().startswith("on") or "href" in a.lower()]
        assert page.request.get(base + "/api/evaluations/%s/curls/cu-%s/captura.svg" % (ev["a"], "0" * 20)).status == 404

        # Tope de capturas: las que no entran se avisan y siguen disponibles por la API.
        page.goto(base + "/api/evaluations/" + ev["c"] + "/reports/tecnico?format=v3")
        expect(page.locator("body")).to_contain_text("Capturas omitidas:")
        omitidas = int(re.search(r"Capturas omitidas:\s*(\d+) de " + str(CAPTURAS), page.locator("body").text_content())[1])
        assert 0 < omitidas < CAPTURAS, omitidas
        assert page.locator("summary", has_text="Captura de «").count() == CAPTURAS - omitidas, omitidas
        # Pruebas que no pudieron ejecutarse: el informe lo dice y no las cuenta como cumplidas.
        page.goto(base + "/api/evaluations/" + ev["b"] + "/reports/tecnico?format=v3")
        expect(page.locator("body")).to_contain_text("Pruebas HTTP sin ejecutar")
        expect(page.locator(".tarjeta.compacta", has_text="Pruebas HTTP sin ejecutar").locator(".metrica-valor")).to_have_text("2")
        expect(page.locator("body")).to_contain_text("Error: no se pudo ejecutar")
        shot(page, "curls-05-informe-sin-ejecutar")
        # Importar desde el catálogo: se eligen pruebas de la plantilla SonarQube, el nodo y el host; el host nuevo se confirma.
        # Cada una se crea como prueba independiente: el catálogo solo importa y se edita desde la lista.
        page.goto(base + "/v3#ajustes")
        page.locator("#settings-sections").get_by_role("button", name="Pruebas cURL y OPA", exact=True).click()
        esperar_curls_listo(page)
        expect(page.locator("#curl-insert optgroup[label='Del escaneo'] option")).to_have_count(8)
        page.locator("#curl-pl-node").select_option(ids["repo_c"])
        # Sin abrir ni elegir nada: 18 filas separadas «SonarQube 01..18», cada una con su Editar y su curl corto.
        expect(page.locator("#curl-list h3").first).to_have_text("SonarQube (18)")
        filas_pl = page.locator("#curl-list tr").filter(has_text=re.compile(r"SonarQube \d{2} ·"))
        expect(filas_pl).to_have_count(18)
        for i in range(18):
            fila = filas_pl.nth(i)
            expect(fila.get_by_role("cell", name=re.compile("^SonarQube %02d · " % (i + 1)))).to_be_visible()
            expect(fila.get_by_role("button", name=re.compile("^Editar SonarQube %02d" % (i + 1)))).to_be_visible()
            expect(fila).to_contain_text("Sin cargar")
            expect(fila).to_contain_text(re.compile(r"(GET|POST) /"))
        expect(filas_pl.nth(0)).to_contain_text("GET /api/authentication/validate")
        cajas = page.locator("#curl-list input[data-curl-pl]")
        total = cajas.count()
        assert total == 18, total
        expect(page.locator("#curl-list").get_by_role("button", name=re.compile("^Editar SonarQube"))).to_have_count(18)
        plantilla_api = json.loads(page.request.get(base + "/api/curls/plantillas").body())["plantillas"][0]
        pruebas_pl = plantilla_api["pruebas"]
        assert len(pruebas_pl) == 18 and plantilla_api["marcador"] == "SONAR_HOST", pruebas_pl
        # Caso «no cargada» y sin host: ninguna está en el nodo; cada Editar abre el formulario precargado con el marcador.
        for t in pruebas_pl:
            editar_de_plantilla(page, t, nueva=True, marcador="SONAR_HOST")
            page.locator("#curl-cancel").click()
        page.locator("#curl-list").get_by_role("button", name="Editar " + pruebas_pl[0]["nombre"], exact=True).last.click()
        page.locator("#curl-form").get_by_role("button", name="Guardar prueba").click()
        expect(page.locator("#curl-form-result")).to_contain_text("Reemplazá SONAR_HOST")
        expect(page.locator("#curl-form")).to_be_visible()
        page.locator("#curl-cancel").click()
        for malo in ('so"nar.test', "so\\nar.test"):
            page.locator("#curl-pl-host").fill(malo)
            page.locator("#curl-list").get_by_role("button", name="Editar " + pruebas_pl[0]["nombre"], exact=True).last.click()
            expect(page.locator("#curl-pl-result")).to_contain_text("host del servicio no es válido")
            expect(page.locator("#curl-form")).to_be_hidden()
        page.locator("#curl-pl-host").fill("")
        for i in range(3, 18):
            cajas.nth(i).uncheck()
        page.locator("#curl-pl-host").fill("sonar.ejemplo.test")
        antes = len(dialogos)
        page.locator("#curl-pl-cargar").click()
        expect(page.locator("#curl-pl-result")).to_contain_text("Cargadas 3")
        # Caso «no cargada» con host: el marcador se reemplaza y guardar crea la prueba en el nodo.
        nueva_pl = pruebas_pl[10]
        editar_de_plantilla(page, nueva_pl, nueva=True, host="sonar.ejemplo.test")
        expect(page.locator("#curl-text")).to_have_value(re.compile("sonar.ejemplo.test"))
        expect(page.locator("#curl-text")).not_to_have_value(re.compile("SONAR_HOST"))
        page.locator("#curl-cancel").click()
        assert "sonar.ejemplo.test" in dialogos[antes], dialogos[antes:]
        expect(page.locator("#curl-list")).to_contain_text("SonarQube 01 · Token válido")
        expect(page.locator("#curl-list")).to_contain_text("Cargada en")
        pendientes = page.locator("#curl-list input[data-curl-pl]:not(:disabled)").count()
        for caja in page.locator("#curl-list input[data-curl-pl]:not(:disabled)").all():
            caja.check()
        page.locator("#curl-pl-cargar").click()
        expect(page.locator("#curl-pl-result")).to_contain_text("Cargadas %d" % pendientes)
        sonar = page.locator("#curl-list tr").filter(has_text=re.compile(r"SonarQube \d{2}"))
        expect(sonar).to_have_count(18)
        # Las 18 filas tienen su propio Editar, Ejecutar y Borrar y traen la verificación cargada.
        for fila in sonar.all():
            for boton in ("Editar", "Ejecutar", "Borrar"):
                expect(fila.get_by_role("button", name=re.compile("^" + boton))).to_be_visible()
            expect(fila).to_contain_text(re.compile(r"\d+ condiciones"))
        # Caso «ya cargada»: cada Editar del catálogo abre la prueba del nodo (no una nueva), con su verificación.
        for t in pruebas_pl:
            editar_de_plantilla(page, t, nueva=False, host="sonar.ejemplo.test")
            expect(page.locator("#curl-form-title")).to_contain_text("revisión 1")
            page.locator("#curl-cancel").click()
        # Editar abre el formulario de esa prueba, a la vista y con foco, con su curl y su verificación.
        for fila in sonar.all():
            fila.get_by_role("button", name=re.compile("^Editar")).click()
            expect(page.locator("#curl-form")).to_be_visible()
            expect(page.locator("#curl-name")).to_be_focused()
            expect(page.locator("#curl-text")).not_to_have_value("")
            expect(page.locator("#curl-form-title")).to_be_in_viewport()
            expect(page.locator("[data-curl-paso]").first.locator("[data-curl-fila]").first).to_be_visible()
            page.locator("#curl-cancel").click()
        # Una prueba del catálogo se edita en el formulario: verificación, parámetros y guardado.
        edicion = "SonarQube 03 · Edición del servidor"
        fila_de(page, edicion).get_by_role("button", name="Editar").click()
        formulario_a_la_vista(page, edicion)
        expect(page.locator("#curl-desc")).to_have_value(re.compile("navigation/global"))
        expect(page.locator("#curl-conditions select").last).to_have_value("json_existe")
        expect(page.locator("#curl-severity")).to_have_value("baja")
        expect(page.locator("#curl-bloqueante")).not_to_be_checked()
        expect(page.locator("#curl-error-cuenta")).not_to_be_checked()
        agregar_condicion(page, page.locator("[data-curl-paso]").first, "tiempo_maximo", "", "5000")
        agregar_condicion(page, page.locator("[data-curl-paso]").first, "json_contiene", "$.edition", '"community"')
        page.locator("#curl-bloqueante").check()
        page.locator("#curl-error-cuenta").check()
        page.locator("#curl-severity").select_option("alta")
        page.locator("#curl-name").fill(edicion + " (ajustada)")
        page.locator("#curl-form").get_by_role("button", name="Guardar prueba").click()
        expect(page.locator("#curl-list")).to_contain_text(edicion + " (ajustada)")
        expect(fila_de(page, edicion + " (ajustada)")).to_contain_text("Alta · bloqueante · el error cuenta")
        editada = [r for r in json.loads(page.request.get(base + "/api/curls").body())["pruebas"]
                   if r["prueba"]["nombre"] == edicion + " (ajustada)"][0]
        assert (editada["revision"], editada["prueba"]["bloqueante"], editada["prueba"]["error_cuenta_incumplimiento"],
                editada["prueba"]["severidad"]) == (2, True, True, "alta"), editada
        assert {"tipo": "tiempo_maximo", "ms": 5000} in editada["prueba"]["pasos"][0]["criterio"]["de"], editada
        assert {"tipo": "json", "ruta": "$.edition", "contiene": "community"} in editada["prueba"]["pasos"][0]["criterio"]["de"], editada
        # Las otras 17 no se tocaron: cada una es independiente.
        assert all(r["revision"] == 1 for r in json.loads(page.request.get(base + "/api/curls").body())["pruebas"]
                   if r["prueba"]["nombre"].startswith("SonarQube") and r["id"] != editada["id"])
        # Las pruebas 13, 15 y 17 tienen dos pasos (el primero extrae la clave del perfil) y se editan en el formulario.
        dos_pasos = "SonarQube 13 · Reglas de seguridad activas en el perfil"
        fila_de(page, dos_pasos).get_by_role("button", name="Editar").click()
        formulario_a_la_vista(page, dos_pasos)
        expect(page.locator("[data-curl-paso]")).to_have_count(2)
        assert page.locator("[data-curl-paso]").first.locator("[data-curl-extraccion]").count() == 1
        page.locator("#curl-cancel").click()
        # El selector «Se aplica a» apunta a otro nodo: no cambia lo ya cargado ni abre formularios. Las 18 siguen siendo 18 filas
        # (una por prueba cargada, sin duplicar las «sin cargar») y cada Editar abre la prueba cargada. La 03 se renombró arriba:
        # deja de ser la de la plantilla, por eso vuelve a salir «sin cargar» y la renombrada queda entre las propias.
        page.locator("#curl-pl-node").select_option(ids["producto_a"])
        expect(page.locator("#curl-form")).to_be_hidden()
        expect(page.locator("#curl-list tr").filter(has_text=re.compile(r"SonarQube \d{2} ·"))).to_have_count(19)
        expect(page.locator("#curl-list tr").filter(has_text="Sin cargar")).to_have_count(1)
        for t in pruebas_pl[:2] + pruebas_pl[3:]:
            editar_de_plantilla(page, t, nueva=False, host="sonar.ejemplo.test")
            page.locator("#curl-cancel").click()
        page.locator("#curl-pl-node").select_option(ids["repo_c"])
        page.locator("#curl-pl-node").select_option(ids["repo_c"])
        # Una prueba de varios pasos se edita en el formulario; el JSON completo es la opción avanzada.
        multi = {"version": 1, "nombre": "Login de dos pasos", "severidad": "media", "hosts_permitidos": [host],
                 "pasos": [{"id": "uno", "curl": "curl -sS http://%s/json" % host, "criterio": {"tipo": "estado", "igual": 200}},
                           {"id": "dos", "curl": "curl -sS http://%s/json" % host, "criterio": {"tipo": "estado", "igual": 200}}]}
        r = page.request.post(base + "/api/objetos/" + ids["repo_c"] + "/curls", headers={"X-OMEGA-CSRF": "1"}, data={"prueba": multi})
        assert r.status in (200, 201), (r.status, r.text())
        id_multi = json.loads(r.body())["id"]
        page.locator("#settings-sections").get_by_role("button", name="Pruebas cURL y OPA", exact=True).click()  # recarga la lista
        esperar_curls_listo(page)
        page.locator("#curl-filter").fill("Login de dos pasos")
        page.locator("#curl-filter").dispatch_event("input")
        fila_multi = fila_de(page, "Login de dos pasos")
        expect(fila_multi.get_by_role("button", name=re.compile("^Editar"))).to_be_visible()
        fila_multi.get_by_role("button", name=re.compile("^Editar")).click()
        formulario_a_la_vista(page, "Login de dos pasos")
        expect(page.locator("[data-curl-paso]")).to_have_count(2)
        expect(page.locator("#curl-json")).to_be_hidden()
        page.locator("#curl-desc").fill("Dos pasos editados")
        segundo = page.locator("[data-curl-paso]").nth(1)
        agregar_condicion(page, segundo, "tiempo_maximo", "", "3000")
        page.locator("#curl-add-paso").click()
        expect(page.locator("[data-curl-paso]")).to_have_count(3)
        tercero = page.locator("[data-curl-paso]").nth(2)
        tercero.get_by_label("Comando curl (método, URL, cabeceras y cuerpo)").fill("curl -sS http://%s/json" % host)
        page.locator("#curl-form").get_by_role("button", name="Guardar prueba").click()
        expect(page.locator("#curl-run-result")).to_contain_text("Prueba «Login de dos pasos» guardada.")
        guardada = [x for x in json.loads(page.request.get(base + "/api/curls").body())["pruebas"] if x["id"] == id_multi][0]
        assert (guardada["revision"], guardada["prueba"]["descripcion"], [x["id"] for x in guardada["prueba"]["pasos"]]) == \
            (2, "Dos pasos editados", ["uno", "dos", "paso3"]), guardada
        # Opción avanzada: el mismo JSON, que la API valida; un JSON roto no se guarda ni se pierde lo escrito.
        fila_de(page, "Login de dos pasos").get_by_role("button", name=re.compile("^Editar")).click()
        page.locator("#curl-form").get_by_text("Opciones avanzadas").click()
        page.locator("#curl-json-abrir").click()
        expect(page.locator("#curl-json")).to_be_visible()
        expect(page.locator("#curl-simple")).to_be_hidden()
        assert json.loads(page.locator("#curl-json").input_value())["descripcion"] == "Dos pasos editados"
        page.locator("#curl-json").fill("{")
        page.locator("#curl-form").get_by_role("button", name="Guardar prueba").click()
        expect(page.locator("#curl-form-result")).to_contain_text("El JSON no es válido")
        page.locator("#curl-json-cerrar").click()
        expect(page.locator("#curl-form-result")).to_contain_text("El JSON no es válido")
        page.locator("#curl-json").fill(json.dumps({**guardada["prueba"], "descripcion": "Desde el JSON"}))
        page.locator("#curl-json-cerrar").click()
        expect(page.locator("#curl-simple")).to_be_visible()
        expect(page.locator("#curl-desc")).to_have_value("Desde el JSON")
        page.locator("#curl-cancel").click()
        # Un criterio que el formulario no representa (alguna condición de varias) se edita solo como JSON.
        raro = {**multi, "nombre": "Criterio con alternativas",
                "pasos": [{"id": "uno", "curl": "curl -sS http://%s/json" % host,
                           "criterio": {"tipo": "alguna", "de": [{"tipo": "estado", "igual": 200}, {"tipo": "estado", "igual": 201}]}}]}
        r = page.request.post(base + "/api/objetos/" + ids["repo_c"] + "/curls", headers={"X-OMEGA-CSRF": "1"}, data={"prueba": raro})
        assert r.status in (200, 201), (r.status, r.text())
        id_raro = json.loads(r.body())["id"]
        page.locator("#settings-sections").get_by_role("button", name="Pruebas cURL y OPA", exact=True).click()
        esperar_curls_listo(page)
        page.locator("#curl-filter").fill("Criterio con alternativas")
        page.locator("#curl-filter").dispatch_event("input")
        fila_de(page, "Criterio con alternativas").get_by_role("button", name=re.compile("^Editar")).click()
        expect(page.locator("#curl-json")).to_be_visible()
        expect(page.locator("#curl-json-cerrar")).to_be_hidden()
        page.locator("#curl-cancel").click()
        # No se dejan en el nodo: los pasos siguientes cuentan pruebas por nodo.
        for borrada in (id_multi, id_raro):
            rb = page.request.post(base + "/api/objetos/" + ids["repo_c"] + "/curls/" + borrada + "/borrar", headers={"X-OMEGA-CSRF": "1"}, data={})
            assert rb.status in (200, 204), (rb.status, rb.text())
        page.locator("#curl-filter").fill("")
        page.locator("#curl-filter").dispatch_event("input")
        shot(page, "curls-06-catalogo-de-pruebas")
        verificar_editor_peticion(page, base)
        page.goto("about:blank")  # salir de /v3#ajustes: ir a /v3 desde ahí no dispara una carga nueva
        logout_url = base + "/v3"
        page.goto(logout_url)
        logout(page)

        # Lector acotado al producto A: ve las pruebas y capturas de su alcance y nada de las del producto B.
        login(page, base, *LECTOR)
        r = page.request.get(base + "/api/evaluations/" + ev["a"] + "/curls")
        assert r.status == 200 and len(json.loads(r.body())["resultados"]) == 4
        assert page.request.get(base + "/api/evaluations/%s/curls/%s/captura.svg" % (ev["a"], prueba_hostil)).status == 200
        assert page.request.get(informe).status == 200
        prueba_b = json.loads(page.request.get(base + "/api/evaluations/" + ev["a"] + "/curls").body())["resultados"][0]["prueba_id"]
        for ruta_b in ("/api/evaluations/%s/curls" % ev["b"], "/api/evaluations/%s/curls/%s/captura.svg" % (ev["b"], prueba_b),
                       "/api/evaluations/%s/reports/tecnico?format=v3" % ev["b"], "/api/evaluations/%s/reports/tecnico" % ev["b"]):
            assert page.request.get(base + ruta_b).status == 403, ruta_b
        page.goto(base + "/v3#live/" + ev["a"])
        page.locator("#run-tabs").get_by_role("tab", name="Ejecución").click()
        expect(page.locator("#run-curls")).to_contain_text("Pruebas HTTP ad-hoc")
        page.goto(base + "/v3#live/" + ev["b"])
        page.reload()
        expect(page.locator("#run-curls")).to_be_empty()
        assert "Sin red" not in page.locator("body").inner_text() and "Perfil con token" not in page.locator("body").inner_text()
        assert page.request.get(base + "/api/curls").status == 403  # las pruebas y su configuración no son del lector
        shot(page, "curls-06-lector")
        assert not errores, errores
        assert not violaciones_csp(page, violaciones), violaciones_csp(page, violaciones)
        browser.close()


if __name__ == "__main__":
    main()
