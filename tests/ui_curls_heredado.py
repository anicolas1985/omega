"""E2E de interfaz: una base con datos de versiones viejas de las pruebas curl, abierta con el código nuevo.

Uso: python3 tests/ui_curls_heredado.py [directorio-de-capturas]
Reproduce lo que hay en un entorno ya desplegado: tabla curl_variables con valores, pruebas sin verificación ni campos nuevos,
severidad «info», pasos sin id, criterios en formato viejo, la plantilla SonarQube vieja cargada en varios nodos, un nodo sin
evaluaciones y filas ilegibles. Con la base en la versión 9 de migraciones, el Core arranca, migra y la pantalla de Ajustes →
«Pruebas cURL y OPA» tiene que mostrar las 18 pruebas SonarQube con «Editar», el panel de variables con valores y crear el
ejemplo, sin errores de JavaScript ni de red, y pidiendo los archivos de la interfaz con `?v=`.
"""
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from playwright.sync_api import expect, sync_playwright

from ui_e2e import ADMIN, ADMIN_NUEVA, ROOT, free_port, login, shot, ralentizar

SEMBRAR = """
import json
from omega import data, auth, avisos, catalog, informes_guardados, migraciones
from omega.curls import almacen, importar
data.initialize(); auth.initialize(); informes_guardados.initialize(); avisos.initialize()
inst = catalog.add("institution", "Banco")
prod = catalog.add("product", "Home Banking", inst["id"])
comp = catalog.add("component", "API de pagos", prod["id"])
repo = catalog.add("repository", "pagos-api", comp["id"])
catalog.add("repository", "cobros-api", comp["id"])
vacio = catalog.add("product", "Producto vacio", inst["id"])  # sin repositorios ni evaluaciones
almacen.guardar_hosts_globales(["sonar.banco.local", "api.banco.local"])
for nodo in (repo["id"], comp["id"], prod["id"]):
    assert importar.importar("sonarqube", nodo, "sonar.banco.local")["creadas"] == 18
with data.connect() as con:
    # Formato viejo de la plantilla: un solo paso por prueba y ninguno de los campos de verificación.
    for f in con.execute("SELECT id, revision, prueba FROM curl_pruebas").fetchall():
        p = json.loads(f["prueba"])
        p["pasos"] = p["pasos"][:1]
        p.pop("bloqueante", None); p.pop("error_cuenta_incumplimiento", None)
        con.execute("UPDATE curl_pruebas SET prueba=? WHERE id=? AND revision=?", (json.dumps(p), f["id"], f["revision"]))
    # La tabla de variables manuales por nodo, ya eliminada por el código nuevo (la migración 10 la migra y la borra).
    con.execute("CREATE TABLE curl_variables(objeto TEXT NOT NULL, nombre TEXT NOT NULL, valor TEXT NOT NULL, PRIMARY KEY(objeto, nombre))")
    con.executemany("INSERT INTO curl_variables VALUES(?,?,?)", [
        (inst["id"], "ip_servicio", "10.0.0.5"), (comp["id"], "puerto", "8443"), (repo["id"], "ip_servicio", "10.9.9.9"),
        (inst["id"], "token_sonar", "abcdef0123456789abcdef0123456789")])
    propia = {"version": 1, "hosts_permitidos": ["api.banco.local"], "severidad": "info", "variables": {"ip_servicio": "", "puerto": ""},
              "catalogo": ["ip_servicio", "puerto"],
              "pasos": [{"id": "a", "curl": "curl 'https://api.banco.local/salud?ip=${ip_servicio}&p=${puerto}'",
                         "criterio": {"tipo": "estado", "igual": 200}}]}
    raras = [
        dict(propia, nombre="Propia institucion"),
        dict(propia, nombre="Propia componente"),
        {"version": 1, "nombre": "Sin id de paso", "hosts_permitidos": ["api.banco.local"],
         "pasos": [{"curl": "curl https://api.banco.local/x", "criterio": {"tipo": "estado", "igual": 200}}]},
        {"nombre": "Criterio texto", "pasos": [{"id": "a", "curl": "curl https://api.banco.local/", "criterio": "estado==200"}]},
        {"nombre": "Pasos raros", "pasos": [None, {"curl": 5}]},
        {"nombre": "Sin pasos"},
        {"pasos": "x"},
    ]
    destinos = [inst["id"], comp["id"], vacio["id"]] + [repo["id"]] * 4
    for i, (p, objeto) in enumerate(zip(raras, destinos)):
        con.execute("INSERT INTO curl_pruebas(id,revision,objeto,prueba,creada,creada_por) VALUES(?,?,?,?,?,?)",
                    ("cu-%020x" % i, 1, objeto, json.dumps(p), "2025-01-01T00:00:00+00:00", "viejo"))
    con.execute("PRAGMA user_version=9")  # versión del código anterior: el Core nuevo corre la migración 10 al arrancar
assert migraciones.version(data.connect().__enter__()) == 9
"""


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        secret = tmp / "admin-password"
        secret.write_text(ADMIN)
        port = free_port()
        env = dict(os.environ, OMEGA_DATA=str(tmp / "datos"), OMEGA_BOOTSTRAP_ADMIN_FILE=str(secret), PYTHONPATH=str(ROOT),
                   OMEGA_INTELIGENCIA_FONDO="0", OMEGA_PORT=str(port), OMEGA_RELEASE="e2e1234")
        subprocess.check_call([sys.executable, "-c", SEMBRAR], env=env, cwd=ROOT, stdout=subprocess.DEVNULL)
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
            run(base)
        finally:
            core.terminate()
            core.wait(10)
    print("UI curls heredado: lista de 18 SonarQube con Editar, variables y ejemplo con datos de versiones viejas, sin errores")


def run(base):
    errores, red, assets = [], [], []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("CHROME_BIN", "/usr/bin/google-chrome"), headless=True,
                                    args=["--no-proxy-server"])
        page = ralentizar(browser.new_page(viewport={"width": 1400, "height": 950}))
        page.add_locator_handler(page.locator("dialog.confirmar"), lambda d: d.locator("button.primary, button.danger").click())
        page.on("pageerror", lambda e: errores.append("pageerror: " + str(e)))
        page.on("console", lambda m: errores.append(m.text) if m.type == "error" and not m.text.startswith("Failed to load resource") else None)
        page.on("response", lambda r: red.append(f"{r.status} {r.url}") if r.status >= 400 and not r.url.endswith("/api/session") else None)
        page.on("request", lambda r: assets.append(r.url) if "/v3/" in r.url and r.url.split("?")[0].endswith((".js", ".css")) else None)
        page.goto(base + "/v3", wait_until="domcontentloaded")
        login(page, base, "admin", ADMIN, new_password=ADMIN_NUEVA)
        page.goto(base + "/v3#ajustes")
        page.locator("#settings-sections").get_by_role("button", name="Pruebas cURL y OPA", exact=True).click()

        # Migración: la variable manual que se pudo escribir literal ya no existe y el resto queda en los avisos.
        expect(page.locator("#curl-avisos")).to_contain_text("Migración de variables manuales")
        lista = page.locator("#curl-list")
        expect(lista.locator("h3").first).to_have_text("SonarQube (18)")
        shot(page, "heredado-01-pantalla")
        # Cada «SonarQube NN» en su fila, cargada en tres nodos: 54 filas con Editar, y las 18 distintas.
        filas = lista.locator("tr", has_text="SonarQube ")
        assert filas.count() == 54, filas.count()
        nombres = {n.split(" · ")[0] for n in lista.locator("tr td:nth-child(2)").all_inner_texts() if n.startswith("SonarQube ")}
        assert len(nombres) == 18, sorted(nombres)
        for i in range(filas.count()):
            expect(filas.nth(i).get_by_role("button", name="Editar")).to_be_visible()
        # Las pruebas propias y las de datos raros se listan; las ilegibles avisan en su fila y siguen teniendo Editar.
        expect(lista).to_contain_text("Pruebas propias")
        for nombre in ("Propia institucion", "Sin id de paso", "Criterio texto", "Pasos raros", "Sin pasos"):
            expect(lista.locator("tr", has_text=nombre).first.get_by_role("button", name="Editar")).to_be_visible()

        # Editar una de SonarQube en el repositorio: el formulario abre y el panel de variables trae valores.
        lista.locator("tr", has_text="SonarQube 04").filter(has_text="Cargada en Repositorio").get_by_role("button", name="Editar").click()
        expect(page.locator("#curl-form")).to_be_visible()
        sistema = page.locator("#curl-form-sistema")
        expect(sistema).to_contain_text("Valor de ejemplo")
        expect(sistema).to_contain_text("Home Banking")
        expect(sistema).to_contain_text("pagos-api")
        shot(page, "heredado-02-editor")
        page.get_by_role("button", name="Cancelar").click()
        # Editar una con el paso sin id: abre con un id completado, no con «undefined».
        lista.locator("tr", has_text="Sin id de paso").get_by_role("button", name="Editar").click()
        expect(page.locator("#curl-form")).to_be_visible()
        assert page.locator("#curl-pasos input").first.input_value() == "paso1"
        page.get_by_role("button", name="Cancelar").click()
        # Un nodo sin repositorios: el editor también abre y el panel de variables responde.
        lista.locator("tr", has_text="Propia institucion").get_by_role("button", name="Editar").click()
        expect(page.locator("#curl-form-sistema")).to_contain_text("Valor de ejemplo")
        page.get_by_role("button", name="Cancelar").click()

        # Crear prueba de ejemplo: lo hace (con la confirmación del host) y lo dice a la vista; una segunda vez no duplica.
        page.locator("#curl-example").click()
        expect(page.locator("#curl-run-result")).to_contain_text("Creada «Ejemplo: example.com responde»")
        expect(lista).to_contain_text("Ejemplo: example.com responde")
        page.locator("#curl-example").click()
        expect(page.locator("#curl-run-result")).to_contain_text("ya está cargada")
        assert lista.locator("tr", has_text="Ejemplo: example.com responde").count() == 1
        shot(page, "heredado-03-ejemplo")

        # Los archivos de la interfaz se piden con la versión: una versión nueva nunca usa un JS viejo de la caché.
        assert assets and all("?v=e2e1234" in a for a in assets), assets
        assert not errores, errores
        assert not red, red
        browser.close()


if __name__ == "__main__":
    main()
