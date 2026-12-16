using System.Data.Common;
using System.Data.SqlClient;

namespace Demo.CasoS1;

public class RepositorioS1
{
    private readonly SqlConnection _con = new();

    public DbDataReader PorNombre(string nombre)
    {
        var cmd = _con.CreateCommand();
        cmd.CommandText = "SELECT * FROM cuentas WHERE nombre = @nombre";
        cmd.Parameters.Add(new SqlParameter("@nombre", nombre));
        return cmd.ExecuteReader();
    }
}
