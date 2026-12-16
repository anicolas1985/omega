using System.Data.Common;
using System.Data.SqlClient;

namespace Demo.CasoV2;

public class RepositorioV2
{
    private readonly SqlConnection _con = new();

    public DbDataReader PorPrefijo(string prefijo)
    {
        var cmd = _con.CreateCommand();
        cmd.CommandText = $"SELECT * FROM cuentas WHERE nombre LIKE '{prefijo}'";
        return cmd.ExecuteReader();
    }
}
