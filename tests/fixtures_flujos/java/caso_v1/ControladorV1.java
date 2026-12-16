// Passthrough directo: parametro HTTP -> servicio -> repositorio con concatenacion
package demo.casov1;

import java.sql.ResultSet;
import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ControladorV1 {
    private final ServicioV1 servicio = new ServicioV1();

    @GetMapping("/cuentas/v1")
    public ResultSet listar(@RequestParam String nombre) throws SQLException {
        return servicio.buscar(nombre);
    }
}
