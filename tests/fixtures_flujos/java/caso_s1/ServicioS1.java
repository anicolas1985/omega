package demo.casos1;

import java.sql.ResultSet;
import java.sql.SQLException;

public class ServicioS1 {
    private final RepositorioS1 repo = new RepositorioS1();

    public ResultSet buscar(String nombre) throws SQLException {
        return repo.porNombre(nombre);
    }
}
