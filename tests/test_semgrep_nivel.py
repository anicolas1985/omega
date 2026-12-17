"""La severidad de un hallazgo de Semgrep sale del SARIF: del resultado o, si falta, de su regla."""
import json
import tempfile
import unittest
from pathlib import Path

from omega import auth, data, reporting


def sarif(*reglas):
    """reglas: (id, nivel de la regla, nivel del resultado o None). Imita el SARIF real de Semgrep."""
    return json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Semgrep OSS", "rules": [
            {"id": rid, "defaultConfiguration": {"level": en_regla}, "help": {"text": "ayuda " + rid}}
            for rid, en_regla, _ in reglas]}},
        "results": [
            {"ruleId": rid, "message": {"text": "m"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "A%d.java" % i},
                                                 "region": {"startLine": 3}}}],
             **({"level": en_resultado} if en_resultado else {})}
            for i, (rid, _, en_resultado) in enumerate(reglas)]}]}).encode()


class BaseSemgrep(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = data.ROOT
        data.ROOT = Path(self.temp.name)
        data.initialize()
        auth.BOOTSTRAP_FILE = Path(self.temp.name) / "sin-alta"
        auth.initialize()

    def tearDown(self):
        data.ROOT = self.original
        self.temp.cleanup()


class NivelSemgrep(BaseSemgrep):
    def severidades(self, contenido):
        eid = data.create("demo", "normal")
        data.store_result(eid, "semgrep", contenido)
        return {f["rule"]: f["severity"] for f in reporting.analyze(eid, enrich=False)["findings"]}

    def test_sin_nivel_en_el_resultado_se_usa_el_de_la_regla(self):
        r = self.severidades(sarif(("omega-grave", "error", None), ("omega-media", "warning", None),
                                   ("omega-nota", "note", None)))
        self.assertEqual(r, {"omega-grave": "alta", "omega-media": "media", "omega-nota": "informativa"})

    def test_el_nivel_del_resultado_manda_sobre_el_de_la_regla(self):
        r = self.severidades(sarif(("omega-a", "warning", "error"), ("omega-b", "error", "note")))
        self.assertEqual(r, {"omega-a": "alta", "omega-b": "informativa"})

    def test_sin_ningun_nivel_queda_en_media_como_antes(self):
        contenido = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"rules": []}}, "results": [
            {"ruleId": "x", "message": {"text": "m"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "A.java"}, "region": {"startLine": 1}}}]}]}]}).encode()
        self.assertEqual(self.severidades(contenido), {"x": "media"})

    def test_un_nivel_desconocido_en_la_regla_no_rompe_el_analisis(self):
        r = self.severidades(sarif(("omega-raro", "banana", None)))
        self.assertEqual(r, {"omega-raro": "indeterminada"})


def sarif_con_confianza(*reglas):
    """reglas: (id, nivel de la regla, etiquetas de la regla). Imita `metadata.confidence: LOW` de Semgrep."""
    return json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Semgrep OSS", "rules": [
            {"id": rid, "defaultConfiguration": {"level": nivel}, "properties": {"tags": etiquetas}}
            for rid, nivel, etiquetas in reglas]}},
        "results": [
            {"ruleId": rid, "message": {"text": "m"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "B%d.java" % i},
                                                 "region": {"startLine": 4}}}]}
            for i, (rid, _, _) in enumerate(reglas)]}]}).encode()


class ConfianzaSemgrep(BaseSemgrep):
    def analizar(self, contenido):
        eid = data.create("demo", "normal")
        data.store_result(eid, "semgrep", contenido)
        return {f["rule"]: f for f in reporting.analyze(eid)["findings"]}

    def test_una_heuristica_de_confianza_baja_no_pasa_de_p3_aunque_su_nivel_sea_error(self):
        r = self.analizar(sarif_con_confianza(("omega-firme", "error", ["CWE-89"]),
                                              ("omega-heuristica", "error", ["CWE-862", "LOW CONFIDENCE"])))
        self.assertEqual((r["omega-firme"]["severity"], r["omega-firme"]["priority"]), ("alta", "P2"))
        self.assertEqual((r["omega-heuristica"]["severity"], r["omega-heuristica"]["priority"]), ("alta", "P3"))
        self.assertEqual(r["omega-heuristica"]["confianza"], "baja")
        self.assertNotIn("confianza", r["omega-firme"])

    def test_una_regla_media_conserva_p3_con_o_sin_confianza_baja(self):
        r = self.analizar(sarif_con_confianza(("omega-a", "warning", []), ("omega-b", "warning", ["LOW CONFIDENCE"])))
        self.assertEqual({r["omega-a"]["priority"], r["omega-b"]["priority"]}, {"P3"})

    def test_etiquetas_ausentes_o_mal_formadas_no_rompen_el_analisis(self):
        contenido = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"rules": [
            {"id": "x", "defaultConfiguration": {"level": "error"}, "properties": {"tags": None}},
            {"id": "y", "defaultConfiguration": {"level": "error"}, "properties": "raro"}]}}, "results": [
            {"ruleId": rid, "message": {"text": "m"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": rid + ".java"}, "region": {"startLine": 1}}}]} for rid in ("x", "y")]}]}).encode()
        self.assertEqual({f["priority"] for f in self.analizar(contenido).values()}, {"P2"})


if __name__ == "__main__":
    unittest.main()
