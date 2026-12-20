import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from omega import data, analisis
from omega.web.informe import endpoints, contrato


class ContratosAuditados(unittest.TestCase):
    def test_pasada_fallida_no_es_cobertura_completa(self):
        with tempfile.TemporaryDirectory() as root, patch.object(data, 'ROOT', Path(root)):
            data.initialize()
            eid = data.create('demo', 'normal', motors=['semgrep'])
            artifact = {'version':'2.1.0','runs':[{'tool':{'driver':{'name':'Semgrep'}},'results':[],
                'properties':{'omegaPasadas':{'semgrep':'ok','opengrep':'failed'}}}]}
            data.store_result(eid, 'semgrep', json.dumps(artifact).encode())
            data.set_state(eid, 'succeeded')
            self.assertEqual(analisis.analyze(eid, enrich=False)['status'], 'parcial')

    def test_contrato_conserva_seguridad_y_datos_declarados(self):
        spec = {'openapi':'3.0.3','security':[{'bearer':[]}],
            'components':{'securitySchemes':{'bearer':{'type':'http','scheme':'bearer'}}},
            'paths':{'/privado':{'post':{'requestBody':{'content':{'application/json':{'schema':{'type':'object'}}}},
                'responses':{'201':{'description':'Creado'}}}}, '/publico':{'get':{'security':[], 'responses':{'200':{'description':'OK'}}}}}}
        eps = endpoints.extraer_de_openapi_json(spec, 'openapi.json')
        doc, _ = contrato.construir('demo', 'abc', eps, [])
        self.assertEqual(doc['paths']['/privado']['post']['security'], [{'bearer':[]}])
        self.assertEqual(doc['paths']['/publico']['get']['security'], [])
        self.assertIn('requestBody', doc['paths']['/privado']['post'])
        self.assertIn('bearer', doc['components']['securitySchemes'])

    def test_contrato_persiste_sin_zip(self):
        import io, zipfile
        from omega import reporting
        from omega.web import report
        with tempfile.TemporaryDirectory() as root, patch.object(data, 'ROOT', Path(root)):
            data.initialize()
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('app.py', '@app.get("/salud")\ndef salud(): return {}')
            input_id = data.store_input(archive.getvalue())
            eid = data.create(input_id, 'normal', motors=['semgrep'])
            before = report.openapi_evaluacion(reporting.report(eid, 'tecnico'))
            (data.ROOT / 'inputs' / (input_id + '.zip')).unlink()
            after = report.openapi_evaluacion(reporting.report(eid, 'tecnico'))
            self.assertEqual(before, after)
            self.assertIn('/salud', after['paths'])

    def test_yaml_conserva_security(self):
        eps = endpoints.extraer_de_openapi_yaml('openapi: 3.0.3\nsecurity: [{bearer: []}]\npaths:\n  /privado:\n    get:\n      responses: {}\n', 'openapi.yaml')
        doc, _ = contrato.construir('demo', '', eps, [])
        self.assertEqual(doc['paths']['/privado']['get']['security'], [{'bearer':[]}])

    def test_yaml_alias_no_se_expande(self):
        with self.assertRaises(ValueError):
            endpoints.extraer_de_openapi_yaml('a: &a [1]\nb: *a', 'openapi.yaml')

    def test_parametro_de_operacion_reemplaza_el_de_ruta(self):
        spec = {'openapi': '3.1.0', 'paths': {'/x': {
            'parameters': [{'name': 'q', 'in': 'query', 'schema': {'type': 'string'}}],
            'get': {'parameters': [{'name': 'q', 'in': 'query', 'schema': {'type': 'integer'}}]}}}}
        doc, _ = contrato.construir('demo', '', endpoints.extraer_de_openapi_json(spec, 'openapi.json'), [])
        self.assertEqual(doc['openapi'], '3.1.0')
        self.assertEqual(len(doc['paths']['/x']['get']['parameters']), 1)
        self.assertEqual(doc['paths']['/x']['get']['parameters'][0]['schema']['type'], 'integer')
