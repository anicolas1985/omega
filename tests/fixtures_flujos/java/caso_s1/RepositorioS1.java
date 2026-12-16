package demo.casos1;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class RepositorioS1 {
    private Connection con;

    public ResultSet porNombre(String nombre) throws SQLException {
        PreparedStatement ps = con.prepareStatement("SELECT * FROM cuentas WHERE nombre = ?");
        ps.setString(1, nombre);
        return ps.executeQuery();
    }
}
