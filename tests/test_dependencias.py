"""Plan de dependencias: solo se instala con versiones fijadas y sin scripts de instalación."""
import unittest

from omega import dependencias as d


class Plan(unittest.TestCase):
    def test_npm_exige_lockfile_y_no_ejecuta_scripts(self):
        p = d.plan_dependencias(["package.json", "package-lock.json"])
        self.assertEqual(p["gestor"], "npm")
        self.assertIn("--ignore-scripts", p["comando"])
        self.assertEqual(p["hosts"], ["registry.npmjs.org"])

    def test_npm_sin_lockfile_queda_sin_plan(self):
        self.assertIn("sin package-lock", d.plan_dependencias(["package.json"])["sin_plan"])

    def test_pip_solo_con_todas_las_versiones_fijadas(self):
        ok = d.plan_dependencias(["requirements.txt"], "flask==3.0.3\n# comentario\nrequests[socks]==2.32.3\n")
        self.assertEqual(ok["gestor"], "pip")
        self.assertIn("--only-binary=:all:", ok["comando"])
        sin_fijar = d.plan_dependencias(["requirements.txt"], "flask>=3\n")
        self.assertIn("==", sin_fijar["sin_plan"])

    def test_maven_y_desconocido(self):
        self.assertEqual(d.plan_dependencias(["pom.xml"])["gestor"], "maven")
        self.assertIn("sin_plan", d.plan_dependencias(["README.md"]))

    def test_los_hosts_son_exactos_y_sin_comodines(self):
        for hosts in d.HOSTS.values():
            for h in hosts:
                self.assertNotIn("*", h)
                self.assertNotIn("/", h)


if __name__ == "__main__":
    unittest.main()
