package demo.casov1;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class RepositorioV1 {
    private Connection con;

    public ResultSet porNombre(String nombre) throws SQLException {
        return con.createStatement().executeQuery("SELECT * FROM cuentas WHERE nombre = '" + nombre + "'");
    }
}
