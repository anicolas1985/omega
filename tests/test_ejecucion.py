import os
import tempfile
from dataclasses import replace
import time
import unittest
from pathlib import Path

from escaner.carriles import Carril
from escaner.copia import quitar_enlaces_externos
from escaner.ejecucion import crear_entorno, ejecutar_carril, ejecutar_en_paralelo, evaluar_estado
from escaner.modelo import ResultadoCarril


def carril_sh(nombre: str, script: str, salida: Path, timeout: int = 30, **extra) -> Carril:
    return Carril(nombre, ("sh", "-c", script), salida, timeout, **extra)


class Ejecucion(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.entorno = crear_entorno(None, {"PATH": "/usr/bin:/bin", "HOME": str(self.dir)}, self.dir, verbose=False)

    def test_ok_y_entorno_limpio(self):
        os.environ["SECRETO_DEL_PADRE"] = "x"
        try:
            salida = self.dir / "out.txt"
            script = f'echo "${{SECRETO_DEL_PADRE:-limpio}}" > "{salida}"; echo log >&2'
            resultado = ejecutar_carril(carril_sh("eco", script, salida), self.entorno)
        finally:
            del os.environ["SECRETO_DEL_PADRE"]
        self.assertEqual(resultado.estado, "ok")
        self.assertEqual(salida.read_text().strip(), "limpio")
        self.assertIn("log", (self.dir / "eco.log").read_text())

    def test_timeout_mata_al_grupo(self):
        inicio = time.monotonic()
        resultado = ejecutar_carril(carril_sh("lento", "sleep 30 & sleep 30", self.dir / "nada", timeout=1), self.entorno)
        self.assertEqual(resultado.estado, "timeout")
        self.assertLess(time.monotonic() - inicio, 15)

    def test_limite_de_tamano_de_salida(self):
        entorno = replace(self.entorno, limite_salida=4096)
        salida = self.dir / "grande"
        resultado = ejecutar_carril(carril_sh("grande", f'head -c 100000 /dev/zero > "{salida}"', salida), entorno)
        self.assertEqual(resultado.estado, "fallo")
        self.assertIn("límite de tamaño", resultado.motivo)
        self.assertLessEqual(salida.stat().st_size, 4096)

    def test_log_recortado(self):
        entorno = replace(self.entorno, limite_log=1000)
        ejecutar_carril(carril_sh("ruidoso", "head -c 50000 /dev/zero | tr '\\0' 'a'; exit 0", self.dir / "x"), entorno)
        log = (self.dir / "ruidoso.log").read_text()
        self.assertLess(len(log), 1500)
        self.assertIn("salida recortada", log)

    def test_binario_inexistente(self):
        resultado = ejecutar_carril(Carril("fantasma", ("no-existe-xyz",), self.dir / "x", 10), self.entorno)
        self.assertEqual(resultado.estado, "fallo")

    def test_estados(self):
        salida = self.dir / "s"
        carril = Carril("c", ("x",), salida, 10, codigos_ok=frozenset({0, 1}))
        self.assertEqual(evaluar_estado(carril, 0, False)[0], "parcial")
        salida.write_text("{}")
        self.assertEqual(evaluar_estado(carril, 1, False)[0], "ok")
        self.assertEqual(evaluar_estado(carril, 2, False)[0], "parcial")
        self.assertEqual(evaluar_estado(carril, -9, False)[0], "fallo")
        self.assertEqual(evaluar_estado(carril, None, True)[0], "timeout")


class Paralelo(unittest.TestCase):
    def test_orden_y_encadenamiento(self):
        orden = []

        def ejecutar(carril):
            orden.append(carril.nombre)
            return ResultadoCarril(carril.nombre, "ok")

        base = Path("/tmp")
        cdxgen = Carril("cdxgen", ("x",), base, 10)
        osv = Carril("osv", ("x",), base, 10)
        trivy_sca = Carril("trivy-sca", ("x",), base, 10)

        def al_terminar(carril, resultado):
            return [trivy_sca] if carril.nombre == "cdxgen" else []

        resultados = ejecutar_en_paralelo([osv, cdxgen], ejecutar, 1, 0, al_terminar, informar=lambda _: None)
        self.assertEqual(orden, ["cdxgen", "osv", "trivy-sca"])
        self.assertEqual(len(resultados), 3)

    def test_paralelo_invalido(self):
        with self.assertRaises(ValueError):
            ejecutar_en_paralelo([], lambda c: None, 0, 0, lambda c, r: [])


class Copia(unittest.TestCase):
    def test_quita_enlaces_que_salen(self):
        raiz = Path(tempfile.mkdtemp())
        (raiz / "dentro.txt").write_text("x")
        (raiz / "ok").symlink_to("dentro.txt")
        (raiz / "afuera").symlink_to("/etc/passwd")
        (raiz / "sube").symlink_to("../../..")
        self.assertEqual(quitar_enlaces_externos(raiz), 2)
        self.assertTrue((raiz / "ok").is_symlink())
        self.assertFalse((raiz / "afuera").exists() or (raiz / "afuera").is_symlink())


if __name__ == "__main__":
    unittest.main()
