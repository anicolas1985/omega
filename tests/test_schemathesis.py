"""schemathesis en el pod DAST (especificación v1 §7): fallas del JUnit sin cuerpos de respuesta."""
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(RAIZ / "motores/dast"), str(RAIZ / "motores/adicionales")]
import schemathesis_omega  # noqa: E402

JUNIT = """<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="schemathesis">
<testcase name="GET /salud"/>
<testcase name="GET /items/{id}"><failure type="failure" message="ST101, ST103">1. Test Case ID: x

- ST101 Server error

- ST103 Undocumented status code

[500] Internal Server Error:

    `token=secreto-del-servidor`
</failure></testcase></testsuite></testsuites>"""


class SchemathesisTest(unittest.TestCase):
    def test_fallas_por_chequeo_sin_cuerpo(self):
        h = schemathesis_omega.hallazgos_junit(JUNIT, "api/openapi.yaml")
        self.assertEqual([(x["rule"], x["severity"], x["message"]) for x in h],
                         [("schemathesis/ST101", "media", "GET /items/{id} · Server error"),
                          ("schemathesis/ST103", "baja", "GET /items/{id} · Undocumented status code")])
        self.assertNotIn("secreto", repr(h))
        self.assertEqual({x["operation"] for x in h}, {"GET /items/{id}"})

    def test_sin_especificacion_queda_skipped(self):
        r = schemathesis_omega.correr(RAIZ / "prueba/repo-demo/app", "http://127.0.0.1:8080", Path("/tmp"))
        self.assertEqual(r["skipped"], schemathesis_omega.openapi.SIN_SPEC)


if __name__ == "__main__":
    unittest.main()
