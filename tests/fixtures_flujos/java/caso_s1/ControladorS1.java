// Seguro: consulta parametrizada en el repositorio
package demo.casos1;

import java.sql.ResultSet;
import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ControladorS1 {
    private final ServicioS1 servicio = new ServicioS1();

    @GetMapping("/cuentas/s1")
    public ResultSet listar(@RequestParam String nombre) throws SQLException {
        return servicio.buscar(nombre);
    }
}
