// Seguro: el servicio convierte a entero antes de consultar
package demo.casos2;

import java.sql.ResultSet;
import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ControladorS2 {
    private final ServicioS2 servicio = new ServicioS2();

    @GetMapping("/cuentas/s2")
    public ResultSet listar(@RequestParam String id) throws SQLException {
        return servicio.buscar(id);
    }
}
