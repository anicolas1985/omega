package demo.casos3;

import java.sql.ResultSet;
import java.sql.SQLException;

public class ServicioS3 {
    private final RepositorioS3 repo = new RepositorioS3();

    public ResultSet buscar(String nombre) throws SQLException {
        return repo.porNombre("admin");
    }
}
