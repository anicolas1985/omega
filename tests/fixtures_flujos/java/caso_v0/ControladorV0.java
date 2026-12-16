// Control: fuente y sumidero en el mismo metodo. Todo motor deberia detectarlo.
package demo.casov0;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ControladorV0 {
    private Connection con;

    @GetMapping("/cuentas/v0")
    public ResultSet listar(@RequestParam String nombre) throws SQLException {
        return con.createStatement().executeQuery("SELECT * FROM cuentas WHERE nombre = '" + nombre + "'");
    }
}
