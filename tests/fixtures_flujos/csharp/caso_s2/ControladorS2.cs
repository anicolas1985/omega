// Seguro: el servicio convierte a entero antes de consultar
using System.Data.Common;
using Microsoft.AspNetCore.Mvc;

namespace Demo.CasoS2;

[ApiController]
[Route("cuentas/s2")]
public class ControladorS2 : ControllerBase
{
    private readonly ServicioS2 _servicio = new();

    [HttpGet]
    public DbDataReader Listar([FromQuery] string id)
    {
        return _servicio.Buscar(id);
    }
}
