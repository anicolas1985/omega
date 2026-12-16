// Passthrough directo: parametro HTTP, servicio y repositorio con concatenacion
using System.Data.Common;
using Microsoft.AspNetCore.Mvc;

namespace Demo.CasoV1;

[ApiController]
[Route("cuentas/v1")]
public class ControladorV1 : ControllerBase
{
    private readonly ServicioV1 _servicio = new();

    [HttpGet]
    public DbDataReader Listar([FromQuery] string nombre)
    {
        return _servicio.Buscar(nombre);
    }
}
