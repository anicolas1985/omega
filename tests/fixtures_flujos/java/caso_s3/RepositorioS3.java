package demo.casos3;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class RepositorioS3 {
    private Connection con;

    public ResultSet porNombre(String nombre) throws SQLException {
        return con.createStatement().executeQuery("SELECT * FROM cuentas WHERE nombre = '" + nombre + "'");
    }
}
