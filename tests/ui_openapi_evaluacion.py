"""Swagger de una evaluación, autenticación y contrato persistido, contra el Core local."""
import os
from unittest.mock import patch
from playwright.sync_api import sync_playwright, expect
import ui_e2e


def run(base, eid, _datadir):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get('CHROME_BIN', '/usr/bin/google-chrome'), headless=True)
        page = browser.new_page()
        ui_e2e.login(page, base, 'admin', ui_e2e.ADMIN, 'clave-nueva-swagger-prueba')
        requests = []
        page.on('request', lambda r: requests.append(r.url))
        page.goto(base + '/v3/api?evaluacion=' + eid)
        expect(page.locator('.omega-api')).to_contain_text('Contrato de evaluación')
        expect(page.locator('.swagger-ui .info .title')).to_be_visible()
        assert any('/api/evaluations/' + eid + '/reports/tecnico?format=openapi' in r for r in requests)
        assert all(r.startswith(base + '/') for r in requests), requests
        assert page.get_by_role('button', name='Try it out').count() == 0
        page.goto(base + '/v3/api?evaluacion=invalida')
        expect(page.locator('#swagger')).to_have_text('Identificador de evaluación inválido')
        browser.close()


if __name__ == '__main__':
    with patch.object(ui_e2e, 'run', run):
        ui_e2e.main()
