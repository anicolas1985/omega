// Seguro: el valor que llega al repositorio es constante, no viene del usuario
package demo.casos3;

import java.sql.ResultSet;
import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ControladorS3 {
    private final ServicioS3 servicio = new ServicioS3();

    @GetMapping("/cuentas/s3")
    public ResultSet listar(@RequestParam String nombre) throws SQLException {
        return servicio.buscar(nombre);
    }
}
