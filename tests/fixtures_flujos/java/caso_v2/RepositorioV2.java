package demo.casov2;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class RepositorioV2 {
    private Connection con;

    public ResultSet porPrefijo(String prefijo) throws SQLException {
        String sql = String.format("SELECT * FROM cuentas WHERE nombre LIKE '%s'", prefijo);
        return con.createStatement().executeQuery(sql);
    }
}
