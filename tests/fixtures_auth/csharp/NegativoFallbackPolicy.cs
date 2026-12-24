var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthorization(o =>
{
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
});
var app = builder.Build();

// ok: omega-auth-csharp-minimal-api-sin-autorizacion
app.MapGet("/productos", () => "ok");

app.Run();
