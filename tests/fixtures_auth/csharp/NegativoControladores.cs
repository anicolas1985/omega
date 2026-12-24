using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[Authorize]
[ApiController]
[Route("api/[controller]")]
public class ClientesController : ControllerBase
{
    // ok: omega-auth-csharp-controlador-sin-autorizacion
    [HttpGet]
    public IActionResult Listar() { return Ok(); }
}

[ApiController]
[Route("api/[controller]")]
public class ReportesController : ControllerBase
{
    // ok: omega-auth-csharp-controlador-sin-autorizacion
    [Authorize(Roles = "admin")]
    [HttpGet]
    public IActionResult Listar() { return Ok(); }

    // ok: omega-auth-csharp-controlador-sin-autorizacion
    [AllowAnonymous]
    [HttpGet("abierto")]
    public IActionResult Abierto() { return Ok(); }

    // ok: omega-auth-csharp-allowanonymous
    [Authorize]
    [HttpPost]
    public IActionResult Crear() { return Ok(); }
}

[ApiController]
[Route("api/[controller]")]
public class HeredaController : BaseAutorizadoController
{
    // ok: omega-auth-csharp-controlador-sin-autorizacion
    [HttpGet]
    public IActionResult Listar() { return Ok(); }
}
