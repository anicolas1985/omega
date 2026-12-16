using Microsoft.Data.SqlClient;

public class ClientesService
{
    public void Buscar(SqlConnection cn, string nombre)
    {
        var cmd = new SqlCommand("SELECT * FROM Clientes WHERE Nombre = '" + nombre + "'", cn); // ESPERA omega-ruidoso-csharp-parametro-publico-sql
    }

    public void PorId(SqlConnection cn, string id)
    {
        var n = int.Parse(id);
        var cmd = new SqlCommand("SELECT * FROM Clientes WHERE Id = " + n, cn);
    }
}
// --- SEGURO
