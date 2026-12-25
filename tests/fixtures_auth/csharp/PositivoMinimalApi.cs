var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthorization(o => { o.AddPolicy("admin", p => p.RequireRole("admin")); });
var app = builder.Build();

// ruleid: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapGet("/productos", () => "ok");

// ruleid: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapPost("/productos", () => "ok").WithName("crear");

var abierto = app.MapGroup("/abierto");
// ruleid: omega-auth-csharp-minimal-api-sin-autorizacion
abierto.MapDelete("/{id}", (int id) => "ok");

app.MapGet("/seguro", [Authorize(Roles = "admin")] () => "ok");

// ruleid: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapPut("/abierto", () => "ok");

app.Run();
