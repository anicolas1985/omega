// Seguro: consulta parametrizada en el repositorio
using System.Data.Common;
using Microsoft.AspNetCore.Mvc;

namespace Demo.CasoS1;

[ApiController]
[Route("cuentas/s1")]
public class ControladorS1 : ControllerBase
{
    private readonly ServicioS1 _servicio = new();

    [HttpGet]
    public DbDataReader Listar([FromQuery] string nombre)
    {
        return _servicio.Buscar(nombre);
    }
}
