using System.Data.Common;
using System.Data.SqlClient;

namespace Demo.CasoS3;

public class RepositorioS3
{
    private readonly SqlConnection _con = new();

    public DbDataReader PorNombre(string nombre)
    {
        var cmd = _con.CreateCommand();
        cmd.CommandText = "SELECT * FROM cuentas WHERE nombre = '" + nombre + "'";
        return cmd.ExecuteReader();
    }
}
