using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/[controller]")]
public class PedidosController : ControllerBase
{
    // ruleid: omega-auth-csharp-controlador-sin-autorizacion
    [HttpGet]
    public IActionResult Listar() { return Ok(); }

    // ruleid: omega-auth-csharp-controlador-sin-autorizacion
    [HttpPost("crear")]
    public IActionResult Crear() { return Ok(); }

    // ruleid: omega-auth-csharp-allowanonymous
    [AllowAnonymous]
    [HttpGet("publico")]
    public IActionResult Publico() { return Ok(); }
}

// ruleid: omega-auth-csharp-allowanonymous
[AllowAnonymous]
[Route("salud")]
public class SaludController : ControllerBase
{
    [HttpGet]
    public IActionResult Estado() { return Ok(); }
}
