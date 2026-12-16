// El servicio transforma el valor (trim y armado) pero no lo sanea
package demo.casov2;

import java.sql.ResultSet;
import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ControladorV2 {
    private final ServicioV2 servicio = new ServicioV2();

    @GetMapping("/cuentas/v2")
    public ResultSet listar(@RequestParam String nombre) throws SQLException {
        return servicio.buscar(nombre);
    }
}
