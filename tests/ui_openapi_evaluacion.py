"""Swagger de una evaluación, autenticación y contrato persistido, contra el Core local."""
import os
import subprocess
import sys
from unittest.mock import patch
from playwright.sync_api import sync_playwright, expect
import ui_e2e



preparar_base = ui_e2e.prepare


def preparar_contrato(datadir, secret):
    _, historica = preparar_base(datadir, secret)
    code = """
import io, json, zipfile
from omega import data
spec = {
    "openapi": "3.0.3", "info": {"title": "Clientes", "version": "1"},
    "components": {"schemas": {"Cliente": {"type": "object", "properties": {"email": {"type": "string"}}}}},
    "paths": {"/clientes": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/Cliente"}}}}, "responses": {"201": {"description": "Creado"}}}}}
}
archive = io.BytesIO()
with zipfile.ZipFile(archive, "w") as z:
    z.writestr("openapi.json", json.dumps(spec))
input_id = data.store_input(archive.getvalue())
print(data.create(input_id, "normal"))
"""
    eid = subprocess.check_output([sys.executable, "-c", code], cwd=ui_e2e.ROOT,
                                  env=dict(os.environ, OMEGA_DATA=str(datadir)), text=True).strip()
    return [eid, historica]

def run(base, eid, _datadir, _historica):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get('CHROME_BIN', '/usr/bin/google-chrome'), headless=True)
        page = ui_e2e.ralentizar(browser.new_page())
        errores = []  # un error de JavaScript sin atrapar corta el render: la prueba tiene que fallar
        page.on('pageerror', lambda e: errores.append(str(e)))
        ui_e2e.login(page, base, 'admin', ui_e2e.ADMIN, 'clave-nueva-swagger-prueba')
        requests = []
        page.on('request', lambda r: requests.append(r.url))
        page.goto(base + '/v3/api?evaluacion=' + eid)
        expect(page.locator('.omega-api')).to_contain_text('Contrato de evaluación')
        expect(page.locator('.swagger-ui .info .title')).to_be_visible()
        assert any('/api/evaluations/' + eid + '/reports/tecnico?format=openapi' in r for r in requests)
        assert all(r.startswith(base + '/') for r in requests), requests
        operacion = page.locator('.opblock').filter(has_text='/clientes')
        operacion.locator('.opblock-summary').click()
        expect(operacion).to_contain_text('x-omega-datos')
        expect(page.locator('section.models')).to_contain_text('Cliente')
        response = page.request.get(base + '/api/evaluations/' + eid + '/reports/tecnico?format=openapi')
        assert response.ok
        datos = response.json()['paths']['/clientes']['post']['x-omega-datos']
        assert datos['campos'][0]['campo'] == 'email'
        assert datos['campos'][0]['origen'] == 'declarado'
        assert page.get_by_role('button', name='Try it out').count() == 0
        page.goto(base + '/v3/api?evaluacion=invalida')
        expect(page.locator('#swagger')).to_have_text('Identificador de evaluación inválido')
        assert not errores, errores
        browser.close()


if __name__ == '__main__':
    with patch.object(ui_e2e, 'run', run), patch.object(ui_e2e, 'prepare', preparar_contrato):
        ui_e2e.main()
