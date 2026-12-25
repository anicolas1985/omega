var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// ok: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapGet("/productos", () => "ok").RequireAuthorization();

// ok: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapPost("/productos", () => "ok").WithName("crear").RequireAuthorization("admin");

// ok: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapPut("/productos", () => "ok").RequireAuthorization().WithName("editar");

var grupo = app.MapGroup("/api").RequireAuthorization();
// ok: omega-auth-csharp-minimal-api-sin-autorizacion
grupo.MapDelete("/{id}", (int id) => "ok");

// ok: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapGroup("/otro").RequireAuthorization().MapPatch("/{id}", (int id) => "ok");

app.Run();

var api = app.MapGroup("api/orders").HasApiVersion(1.0).RequireAuthorization();
// ok: omega-auth-csharp-minimal-api-sin-autorizacion
api.MapGet("/", () => "ok");

var privado = app.MapGroup("api/privado");
privado.RequireAuthorization();
// ok: omega-auth-csharp-minimal-api-sin-autorizacion
privado.MapGet("/", () => "ok");

// ok: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapPost("api/items", [Authorize(Roles = "admin")] async (int id) => "ok");
