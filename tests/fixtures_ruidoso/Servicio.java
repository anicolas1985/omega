import java.sql.Statement;
import org.springframework.stereotype.Service;

@Service
class ServicioClientes {
    // Parametro publico concatenado a SQL.
    public void buscar(Statement st, String nombre) throws Exception {
        st.executeQuery("SELECT * FROM clientes WHERE nombre = '" + nombre + "'"); // ESPERA omega-ruidoso-java-parametro-publico-sql
    }

    public void porId(Statement st, String id) throws Exception {
        int n = Integer.parseInt(id);
        st.executeQuery("SELECT * FROM clientes WHERE id = " + n);
    }

    private void interno(Statement st, String nombre) throws Exception {
        st.executeQuery("SELECT * FROM clientes WHERE nombre = '" + nombre + "'");
    }
}
// --- SEGURO
