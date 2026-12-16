using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/cuentas")]
public class CuentasController : ControllerBase
{
    private readonly AppDb _db;

    // authz ausente
    [HttpDelete("{id}")] // ESPERA omega-negocio-csharp-authz-ausente
    public async Task<IActionResult> Borrar(int id) { return Ok(); }

    [HttpPut("{id}")] // ESPERA omega-negocio-csharp-authz-ausente
    public async Task<IActionResult> Editar(int id, CuentaDto d) { return Ok(); }

    [AllowAnonymous] // ESPERA omega-negocio-csharp-anonimo-sensible
    [HttpPost("admin/reiniciar")]
    public IActionResult ReiniciarAdmin() { return Ok(); }

    // IDOR
    [HttpGet("{id}")]
    public async Task<IActionResult> Ver(int id)
    {
        var c = await _db.Cuentas.FindAsync(id); // ESPERA omega-negocio-csharp-idor
        return Ok(c);
    }

    // mass assignment
    [HttpPost]
    public async Task<IActionResult> Alta([FromBody] UsuarioEntity u) { return Ok(); } // ESPERA omega-negocio-csharp-mass-assignment

    [HttpPost("perfil")]
    public async Task<IActionResult> Perfil(int id)
    {
        var u = new Usuario();
        await TryUpdateModelAsync(u); // ESPERA omega-negocio-csharp-mass-assignment
        return Ok();
    }

    // precio del cliente
    [HttpPost("orden")]
    public IActionResult Orden([FromBody] OrdenDto dto)
    {
        var item = new Item { Precio = dto.Precio }; // ESPERA omega-negocio-csharp-precio-cliente
        return Ok(item);
    }

    [HttpPost("cobrar")]
    public IActionResult Cobrar([FromQuery] decimal monto) { return Ok(); } // ESPERA omega-negocio-csharp-precio-cliente

    // carrera
    [Authorize]
    [HttpPost("retirar")]
    public async Task<IActionResult> Retirar(int id, decimal n)
    {
        var c = await _db.Cuentas.FirstAsync();
        if (c.Saldo >= n) // ESPERA omega-negocio-csharp-carrera
        {
            c.Saldo -= n;
            await _db.SaveChangesAsync();
        }
        return Ok();
    }

    // salto de estado
    [Authorize]
    [HttpPost("estado")]
    public async Task<IActionResult> Estado([FromBody] EstadoDto e)
    {
        var o = await _db.Ordenes.FirstAsync();
        o.Estado = e.Estado; // ESPERA omega-negocio-csharp-salto-estado
        await _db.SaveChangesAsync();
        return Ok();
    }

    // JWT
    void Jwt(JwtBearerOptions o)
    {
        var k = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("clave-fija-de-firma-0123456789abcdef")); // ESPERA omega-negocio-csharp-jwt-secreto-fijo
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = false, // ESPERA omega-csharp-jwt-validacion-deshabilitada
            RequireSignedTokens = false, // ESPERA omega-csharp-jwt-validacion-deshabilitada
        };
        var cred = new SigningCredentials(k, SecurityAlgorithms.None); // ESPERA omega-negocio-csharp-jwt-alg-none
    }
}

public static class Rutas
{
    public static void Mapear(WebApplication app)
    {
        app.MapDelete("/cuentas/{id}", (int id) => Results.Ok()); // ESPERA omega-negocio-csharp-authz-ausente
        app.MapPut("/cuentas/{id}", (int id) => Results.Ok()).WithName("editar"); // ESPERA omega-negocio-csharp-authz-ausente
        // --- SEGURO
        app.MapDelete("/seguro/{id}", (int id) => Results.Ok()).RequireAuthorization();
        app.MapPut("/seguro2/{id}", (int id) => Results.Ok()).WithName("x").RequireAuthorization("Admin");
        var grupo = app.MapGroup("/g").RequireAuthorization();
    }
}

[Authorize(Roles = "Admin")]
[ApiController]
public class SeguraController : ControllerBase
{
    private readonly AppDb _db;

    [HttpDelete("{id}")]
    public IActionResult BorrarSeguro(int id) { return Ok(); }

    [HttpGet("{id}")]
    public async Task<IActionResult> VerMia(int id)
    {
        var uid = User.FindFirst("sub")!.Value;
        var c = await _db.Cuentas.FindAsync(id);
        if (c.Duenio != uid) return Forbid();
        return Ok(c);
    }

    [HttpPost]
    public async Task<IActionResult> AltaSegura([FromBody] UsuarioDto u) { return Ok(); }

    [HttpPost("perfil")]
    public async Task<IActionResult> PerfilSeguro()
    {
        var u = new Usuario();
        await TryUpdateModelAsync(u, "", x => x.Nombre, x => x.Email);
        return Ok();
    }

    [HttpPost("orden")]
    public IActionResult OrdenSegura([FromBody] OrdenDto dto)
    {
        var item = new Item { Precio = _catalogo.PrecioDe(dto.ProductoId) };
        return Ok(item);
    }

    [HttpPost("retirar")]
    public async Task<IActionResult> RetirarSeguro(int id, decimal n)
    {
        await using var tx = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var c = await _db.Cuentas.FirstAsync();
        if (c.Saldo >= n)
        {
            c.Saldo -= n;
            await _db.SaveChangesAsync();
        }
        return Ok();
    }

    [HttpPost("estado")]
    public async Task<IActionResult> EstadoSeguro([FromBody] EstadoDto e)
    {
        var o = await _db.Ordenes.FirstAsync();
        if (o.Estado != EstadoOrden.Creada) return BadRequest();
        o.Estado = EstadoOrden.Pagada;
        return Ok();
    }

    void JwtSeguro(IConfiguration cfg, JwtBearerOptions o)
    {
        var k = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(cfg["Jwt:Clave"]));
        o.TokenValidationParameters = new TokenValidationParameters { ValidateIssuerSigningKey = true, RequireSignedTokens = true };
    }
}
