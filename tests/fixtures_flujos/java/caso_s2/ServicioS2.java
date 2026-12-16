package demo.casos2;

import java.sql.ResultSet;
import java.sql.SQLException;

public class ServicioS2 {
    private final RepositorioS2 repo = new RepositorioS2();

    public ResultSet buscar(String id) throws SQLException {
        long numero = Long.parseLong(id);
        return repo.porId(numero);
    }
}
