using System.Data.Common;
using System.Data.SqlClient;

namespace Demo.CasoS2;

public class RepositorioS2
{
    private readonly SqlConnection _con = new();

    public DbDataReader PorId(long id)
    {
        var cmd = _con.CreateCommand();
        cmd.CommandText = "SELECT * FROM cuentas WHERE id = " + id;
        return cmd.ExecuteReader();
    }
}
