// Dos niveles de servicio entre el controlador y el repositorio
package demo.casov3;

import java.sql.ResultSet;
import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ControladorV3 {
    private final ServicioV3 servicio = new ServicioV3();

    @GetMapping("/cuentas/v3")
    public ResultSet listar(@RequestParam String nombre) throws SQLException {
        return servicio.buscar(nombre);
    }
}
