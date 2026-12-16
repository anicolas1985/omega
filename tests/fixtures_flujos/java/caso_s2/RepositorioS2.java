package demo.casos2;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class RepositorioS2 {
    private Connection con;

    public ResultSet porId(long id) throws SQLException {
        return con.createStatement().executeQuery("SELECT * FROM cuentas WHERE id = " + id);
    }
}
