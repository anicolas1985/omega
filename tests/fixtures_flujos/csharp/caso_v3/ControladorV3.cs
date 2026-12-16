// Dos niveles de servicio entre el controlador y el repositorio
using System.Data.Common;
using Microsoft.AspNetCore.Mvc;

namespace Demo.CasoV3;

[ApiController]
[Route("cuentas/v3")]
public class ControladorV3 : ControllerBase
{
    private readonly ServicioV3 _servicio = new();

    [HttpGet]
    public DbDataReader Listar([FromQuery] string nombre)
    {
        return _servicio.Buscar(nombre);
    }
}
