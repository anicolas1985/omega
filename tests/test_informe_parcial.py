import unittest

from omega import approvals


class InformeParcial(unittest.TestCase):
    def test_cancelada_con_evidencia_se_puede_informar(self):
        self.assertTrue(approvals.reportable({"state": "cancelled", "artifacts": [{"motor": "semgrep"}]}))

    def test_cancelada_sin_evidencia_no_se_informa(self):
        self.assertFalse(approvals.reportable({"state": "cancelled", "artifacts": []}))

    def test_en_curso_no_se_informa(self):
        self.assertFalse(approvals.reportable({"state": "running", "artifacts": [{"motor": "semgrep"}]}))

    def test_parcial_y_finalizada_se_informan(self):
        for estado in ("partial", "succeeded"):
            self.assertTrue(approvals.reportable({"state": estado, "artifacts": []}))


if __name__ == "__main__":
    unittest.main()
