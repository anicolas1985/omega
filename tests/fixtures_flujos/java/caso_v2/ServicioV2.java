package demo.casov2;

import java.sql.ResultSet;
import java.sql.SQLException;

public class ServicioV2 {
    private final RepositorioV2 repo = new RepositorioV2();

    public ResultSet buscar(String nombre) throws SQLException {
        String filtro = nombre.trim() + "%";
        return repo.porPrefijo(filtro);
    }
}
