import unittest

from omega.kube import explicar


class Diagnostico(unittest.TestCase):
    def test_timeout_del_comando_se_explica(self):
        texto = explicar(["job:failed:BackoffLimitExceeded", "scan:Error:exit124"])
        self.assertTrue(texto.startswith("Cortado por el plazo (timeout) del comando del control"))
        self.assertIn("BackoffLimitExceeded", texto)  # se conserva el dato técnico

    def test_memoria_y_plazo_del_job(self):
        self.assertTrue(explicar(["scan:OOMKilled:exit137"]).startswith("Sin memoria"))
        self.assertTrue(explicar(["job:failed:DeadlineExceeded"]).startswith("Superó el tiempo máximo"))

    def test_error_generico_y_sin_datos(self):
        self.assertTrue(explicar(["scan:Error:exit2"]).startswith("La herramienta terminó con error"))
        self.assertEqual(explicar([]), "no_pod_status")


class ClaseKubernetes(unittest.TestCase):
    def test_el_worker_solo_usa_metodos_que_existen(self):
        """Evita que un método quede fuera de la clase por un error de indentación."""
        import re
        from pathlib import Path
        from omega.kube import Kubernetes
        codigo = (Path(__file__).resolve().parents[1] / "omega" / "worker.py").read_text()
        usados = set(re.findall(r"\bkube\.([a-z_]+)\(", codigo))
        self.assertTrue(usados)
        self.assertEqual(usados - set(dir(Kubernetes)), set())


if __name__ == "__main__":
    unittest.main()
