"""Dependencias vulnerables: una fila por CVE, paquete y versión, aunque varios motores la reporten."""
import unittest

from omega import analisis


def hallazgo(motor, cve, paquete, version, severidad, ruta="pom.xml", fixed="", descripcion=""):
    return {"engine": motor, "rule": cve, "package": paquete, "installed": version,
            "severity": severidad, "path": ruta, "line": None, "fixed": fixed,
            "description": descripcion, "priority": "pendiente_contexto",
            "id": motor + "-" + cve + "-" + paquete}


class DeduplicacionSca(unittest.TestCase):
    def test_un_cve_reportado_por_tres_motores_es_una_fila(self):
        entrada = [
            hallazgo("trivy", "CVE-2024-1", "libx", "1.0", "alta", fixed="1.1"),
            hallazgo("osv", "CVE-2024-1", "libx", "1.0", "alta"),
            hallazgo("grype", "CVE-2024-1", "libx", "1.0", "critica"),
        ]
        salida = analisis.unir_sca(entrada)
        self.assertEqual(len(salida), 1)
        fila = salida[0]
        self.assertEqual(fila["motores"], ["grype", "osv", "trivy"])
        self.assertEqual(fila["severity"], "critica")
        self.assertEqual(fila["fixed"], "1.1")

    def test_el_id_no_depende_del_motor_ni_del_orden(self):
        a = analisis.unir_sca([hallazgo("trivy", "CVE-2024-1", "libx", "1.0", "alta"),
                               hallazgo("osv", "CVE-2024-1", "libx", "1.0", "alta")])
        b = analisis.unir_sca([hallazgo("osv", "CVE-2024-1", "libx", "1.0", "alta"),
                               hallazgo("trivy", "CVE-2024-1", "libx", "1.0", "alta")])
        self.assertEqual(a[0]["id"], b[0]["id"])

    def test_versiones_distintas_no_se_unen(self):
        salida = analisis.unir_sca([hallazgo("trivy", "CVE-2024-1", "libx", "1.0", "alta"),
                                    hallazgo("trivy", "CVE-2024-1", "libx", "2.0", "alta")])
        self.assertEqual(len(salida), 2)

    def test_hallazgos_sin_paquete_no_se_unen(self):
        sin_paquete = [dict(hallazgo("semgrep", "R1", "", "", "alta")), dict(hallazgo("semgrep", "R1", "", "", "alta"))]
        for f in sin_paquete:
            f["package"] = ""
        salida = analisis.unir_sca(sin_paquete)
        self.assertEqual(len(salida), 2)

    def test_motores_que_no_son_sca_no_cambian(self):
        codigo = hallazgo("semgrep", "R1", "libx", "1.0", "media")
        salida = analisis.unir_sca([codigo, hallazgo("trivy", "CVE-2024-1", "libx", "1.0", "alta")])
        self.assertIn(codigo, salida)

    def test_rutas_distintas_se_conservan_en_la_fila(self):
        salida = analisis.unir_sca([hallazgo("trivy", "CVE-2024-1", "libx", "1.0", "alta", ruta="a/pom.xml"),
                                    hallazgo("osv", "CVE-2024-1", "libx", "1.0", "alta", ruta="b/pom.xml")])
        self.assertEqual(len(salida), 1)
        self.assertEqual(salida[0]["rutas"], ["a/pom.xml", "b/pom.xml"])


if __name__ == "__main__":
    unittest.main()
