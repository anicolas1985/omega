"""El informe une SCA repetido entre herramientas sin perder detalle ni tocar los hallazgos crudos."""
import copy
import unittest

from omega.web import report


def crudo(engine="trivy", rule="CVE-2024-0001", path="package-lock.json", package="lodash", installed="4.17.0",
          severity="alta", priority="P2", capability="SCA", **extra):
    return {"id": engine + rule + path, "engine": engine, "capability": capability, "rule": rule, "path": path,
            "line": None, "package": package, "installed": installed, "severity": severity,
            "priority": priority, "message": "Vulnerabilidad en " + package, "cve": rule, **extra}


def unir(crudos):
    return report.unir_sca([report.finding(f) for f in crudos], crudos)


class UnirSca(unittest.TestCase):
    def test_une_el_mismo_paquete_version_y_archivo_de_dos_motores(self):
        crudos = [crudo("trivy"), crudo("osv")]
        hs, miembros = unir(crudos)
        self.assertEqual(len(hs), 1)
        self.assertEqual(hs[0].herramientas, ("trivy", "osv"))
        self.assertEqual(miembros, [crudos])

    def test_conserva_la_severidad_y_prioridad_mas_altas(self):
        hs, _ = unir([crudo("trivy", severity="media", priority="P3"), crudo("grype", severity="critica", priority="P1")])
        self.assertEqual(hs[0].severidad, "critica")
        self.assertEqual(hs[0].prioridad, "P1")

    def test_conserva_version_corregida_kev_y_epss_de_cualquier_miembro(self):
        hs, _ = unir([crudo("trivy"), crudo("osv", fixed="4.17.21", en_kev=True, epss=0.4)])
        self.assertEqual(hs[0].version_corregida, "4.17.21")
        self.assertTrue(hs[0].en_kev)
        self.assertEqual(hs[0].epss, 0.4)

    def test_no_une_el_mismo_cve_en_archivos_distintos(self):
        hs, _ = unir([crudo("trivy", path="a/package-lock.json"), crudo("osv", path="b/package-lock.json")])
        self.assertEqual(len(hs), 2)

    def test_no_une_versiones_ni_cves_distintos(self):
        self.assertEqual(len(unir([crudo(installed="4.17.0"), crudo("osv", installed="4.17.1")])[0]), 2)
        self.assertEqual(len(unir([crudo(rule="CVE-2024-0001"), crudo("osv", rule="CVE-2024-0002")])[0]), 2)

    def test_no_une_sca_sin_paquete(self):
        hs, _ = unir([crudo("trivy", package=""), crudo("osv", package="")])
        self.assertEqual(len(hs), 2)

    def test_no_une_hallazgos_que_no_son_sca(self):
        sast = dict(capability="SAST", rule="omega-xss", path="src/a.js", package="", installed="", cve="")
        hs, _ = unir([crudo("semgrep", **sast), crudo("opengrep", **sast)])
        self.assertEqual(len(hs), 2)

    def test_no_modifica_los_hallazgos_crudos_y_conserva_el_orden(self):
        crudos = [crudo("trivy"), crudo("trivy", rule="CVE-2024-0009", package="axios"), crudo("osv")]
        antes = copy.deepcopy(crudos)
        hs, miembros = unir(crudos)
        self.assertEqual(crudos, antes)
        self.assertEqual([h.paquete for h in hs], ["lodash", "axios"])
        self.assertEqual([len(m) for m in miembros], [2, 1])


if __name__ == "__main__":
    unittest.main()
