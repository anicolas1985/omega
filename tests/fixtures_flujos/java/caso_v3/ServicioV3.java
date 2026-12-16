package demo.casov3;

import java.sql.ResultSet;
import java.sql.SQLException;

public class ServicioV3 {
    private final RepositorioV3 repo = new RepositorioV3();

    public ResultSet buscar(String nombre) throws SQLException {
        return interno(nombre);
    }

    private ResultSet interno(String valor) throws SQLException {
        return repo.porNombre(valor);
    }
}
