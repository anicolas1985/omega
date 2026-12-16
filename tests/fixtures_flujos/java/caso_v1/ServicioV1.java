package demo.casov1;

import java.sql.ResultSet;
import java.sql.SQLException;

public class ServicioV1 {
    private final RepositorioV1 repo = new RepositorioV1();

    public ResultSet buscar(String nombre) throws SQLException {
        return repo.porNombre(nombre);
    }
}
