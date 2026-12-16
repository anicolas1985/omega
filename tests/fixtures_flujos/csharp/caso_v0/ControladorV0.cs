// Control: fuente y sumidero en el mismo metodo. Todo motor deberia detectarlo.
using System.Data.Common;
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

namespace Demo.CasoV0;

[ApiController]
[Route("cuentas/v0")]
public class ControladorV0 : ControllerBase
{
    private readonly SqlConnection _con = new();

    [HttpGet]
    public DbDataReader Listar([FromQuery] string nombre)
    {
        var cmd = _con.CreateCommand();
        cmd.CommandText = "SELECT * FROM cuentas WHERE nombre = '" + nombre + "'";
        return cmd.ExecuteReader();
    }
}
