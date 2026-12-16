// El servicio transforma el valor (trim y armado) pero no lo sanea
using System.Data.Common;
using Microsoft.AspNetCore.Mvc;

namespace Demo.CasoV2;

[ApiController]
[Route("cuentas/v2")]
public class ControladorV2 : ControllerBase
{
    private readonly ServicioV2 _servicio = new();

    [HttpGet]
    public DbDataReader Listar([FromQuery] string nombre)
    {
        return _servicio.Buscar(nombre);
    }
}
