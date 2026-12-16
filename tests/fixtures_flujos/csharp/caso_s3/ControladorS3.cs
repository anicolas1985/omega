// Seguro: el valor que llega al repositorio es constante, no viene del usuario
using System.Data.Common;
using Microsoft.AspNetCore.Mvc;

namespace Demo.CasoS3;

[ApiController]
[Route("cuentas/s3")]
public class ControladorS3 : ControllerBase
{
    private readonly ServicioS3 _servicio = new();

    [HttpGet]
    public DbDataReader Listar([FromQuery] string nombre)
    {
        return _servicio.Buscar(nombre);
    }
}
